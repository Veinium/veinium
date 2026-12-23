package consensus

import (
	"bytes"
	"errors"
	"testing"

	"vein/core/types"
	"vein/pow/equihash"
)

// zcashCommitCoinbase builds a v1 parent coinbase committing to vein: in a zero-value OP_RETURN output, or
// (inScriptSig) in the input script, where Zcash-family parents no longer read it.
func zcashCommitCoinbase(vein types.Hash, inScriptSig bool) *types.Tx {
	commit := PushData(BuildAuxCommitment(vein, 1, 0))
	ss := BIP34HeightScript(1000000)
	outs := []types.TxOut{{Value: 1, ScriptPubKey: []byte{0x51}}}
	if inScriptSig {
		ss = append(ss, commit...)
	} else {
		outs = append(outs, types.TxOut{Value: 0, ScriptPubKey: append([]byte{opReturn}, commit...)})
	}
	return &types.Tx{Version: 1, Inputs: []types.TxIn{{Prev: types.OutPoint{Index: 0xFFFFFFFF}, ScriptSig: ss,
		Sequence: 0xFFFFFFFF}}, Outputs: outs}
}

func zcashAuxFor(t *testing.T, hdrRaw []byte, cb *types.Tx) *types.AuxPow {
	t.Helper()
	h := append([]byte(nil), hdrRaw...)
	id := cb.TxID()
	copy(h[36:68], id[:])
	return &types.AuxPow{ParentHeader: h, ParentCoinbase: cb.Bytes(), CoinbaseBranch: []types.Hash{},
		ChainBranch: []types.Hash{}, ChainIndex: ExpectedChainIndex(0, VeinChainID, 1), ParentChainTag: tag("ZEC")}
}

// A real Zcash block with a v5/v6 coinbase keeps its txid, merkle root, header hash and Equihash solution when
// its coinbase input script is rewritten. A commitment written there must not link the block to Veinium.
func TestZcashScriptSigCommitmentIsNotAccepted(t *testing.T) {
	ids := AuxIDs{ChainID: VeinChainID}
	vein := h32("forged-veinium-block")
	commit := PushData(BuildAuxCommitment(vein, 1, 0))
	tested := map[uint32]bool{}
	for _, b := range loadZcashBlocks(t) {
		if b.RawBlock == "" || b.Coin != "ZEC" {
			continue
		}
		hdr, txs, err := equihash.ParseZcashBlock(mustHexT(t, b.RawBlock))
		if err != nil {
			t.Fatal(err)
		}
		cb := txs[0]
		if cb.Version < 5 {
			continue
		}
		ss := cb.Inputs[0].ScriptSig
		i := bytes.Index(cb.Raw, ss)
		if i < 1 || int(cb.Raw[i-1]) != len(ss) {
			t.Fatalf("%d: coinbase script not located", b.Height)
		}
		ns := append(append([]byte{}, ss[:int(ss[0])+1]...), commit...)
		raw := append([]byte{}, cb.Raw[:i-1]...)
		raw = append(append(append(raw, byte(len(ns))), ns...), cb.Raw[i+len(ss):]...)
		forged, err := equihash.ParseZcashTx(raw)
		if err != nil {
			t.Fatal(err)
		}
		if forged.TxID() != cb.TxID() {
			t.Fatalf("%d: v%d txid changed with the input script; the premise of this test is gone", b.Height, cb.Version)
		}
		aux := &types.AuxPow{ParentHeader: hdr.Raw, ParentCoinbase: raw,
			CoinbaseBranch: types.MerkleBranch(displayHashes(t, b.TxIDs...), 0), ChainBranch: []types.Hash{},
			ChainIndex: ExpectedChainIndex(0, VeinChainID, 1), ParentChainTag: tag("ZEC")}
		if err := (zcashParent{}).CheckLink(types.AlgoEquihash200, aux, vein, ids); !errors.Is(err, ErrAuxNoMagic) {
			t.Fatalf("%d v%d: rewritten input script: got %v, want ErrAuxNoMagic", b.Height, cb.Version, err)
		}
		tested[cb.Version] = true
	}
	if !tested[5] || !tested[6] {
		t.Fatalf("need a v5 and a v6 real coinbase, tested %v", tested)
	}
}

func TestZcashCommitmentOutputRules(t *testing.T) {
	ids := AuxIDs{ChainID: VeinChainID}
	var raw string
	for _, b := range loadZcashBlocks(t) {
		if b.Coin == "ZEC" && b.Height == 1000000 {
			raw = b.RawBlock
		}
	}
	hdr, _, err := equihash.ParseZcashBlock(mustHexT(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	vein := h32("veinium-block")
	link := func(cb *types.Tx) error {
		return (zcashParent{}).CheckLink(types.AlgoEquihash200, zcashAuxFor(t, hdr.Raw, cb), vein, ids)
	}
	if err := link(zcashCommitCoinbase(vein, false)); err != nil {
		t.Fatalf("OP_RETURN output: %v", err)
	}
	if err := link(zcashCommitCoinbase(vein, true)); !errors.Is(err, ErrAuxNoMagic) {
		t.Fatalf("input script only: %v", err)
	}
	cb := zcashCommitCoinbase(vein, false)
	cb.Outputs[1].Value = 1
	if err := link(cb); !errors.Is(err, ErrAuxZcashCommitOutput) {
		t.Fatalf("non-zero value: %v", err)
	}
	cb = zcashCommitCoinbase(vein, false)
	cb.Outputs[1].ScriptPubKey = cb.Outputs[1].ScriptPubKey[1:] // no OP_RETURN
	if err := link(cb); !errors.Is(err, ErrAuxZcashCommitOutput) {
		t.Fatalf("not OP_RETURN: %v", err)
	}
	cb = zcashCommitCoinbase(vein, false)
	cb.Outputs = append(cb.Outputs, cb.Outputs[1])
	if err := link(cb); !errors.Is(err, ErrAuxMultipleMagic) {
		t.Fatalf("two commitment outputs: %v", err)
	}
	cb = zcashCommitCoinbase(vein, false)
	cb.Outputs[1].ScriptPubKey = append(cb.Outputs[1].ScriptPubKey, PushData(BuildAuxCommitment(vein, 1, 0))...)
	if err := link(cb); !errors.Is(err, ErrAuxMultipleMagic) {
		t.Fatalf("two commitments in one output: %v", err)
	}
	// A commitment in both places: only the output counts.
	cb = zcashCommitCoinbase(h32("other"), true)
	cb.Outputs = append(cb.Outputs, zcashCommitCoinbase(vein, false).Outputs[1])
	if err := link(cb); err != nil {
		t.Fatalf("output commitment with an unrelated input-script commitment: %v", err)
	}
}

func TestZcashParentTimeWindow(t *testing.T) {
	var raw string
	for _, b := range loadZcashBlocks(t) {
		if b.Coin == "ZEC" && b.Height == 3683303 {
			raw = b.RawBlock
		}
	}
	hdr, txs, err := equihash.ParseZcashBlock(mustHexT(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	aux := &types.AuxPow{ParentHeader: hdr.Raw, ParentCoinbase: txs[0].Raw, ParentChainTag: tag("ZEC")}
	for _, c := range []struct {
		d  int64
		ok bool
	}{{0, true}, {MaxZcashParentDrift, true}, {-MaxZcashParentDrift, true}, {MaxZcashParentDrift + 1, false},
		{-MaxZcashParentDrift - 1, false}, {86400 * 30, false}} {
		h := &types.Header{Time: uint32(int64(hdr.Time) + c.d)}
		err := checkZcashContext(h, aux)
		if c.ok && err != nil || !c.ok && !errors.Is(err, ErrAuxParentTime) {
			t.Fatalf("drift %d: %v", c.d, err)
		}
	}
}
