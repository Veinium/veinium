package consensus

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strings"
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

// zcashFull runs the context-free link check and then the current contextual rules (output commitment, time
// window) with the Veinium header dated like the parent.
func zcashFull(algo int, aux *types.AuxPow, vein types.Hash) error {
	if err := (zcashParent{}).CheckLink(algo, aux, vein, AuxIDs{ChainID: VeinChainID}); err != nil {
		return err
	}
	zh, err := equihash.ParseZcashHeader(aux.ParentHeader)
	if err != nil {
		return err
	}
	return checkZcashContext(&types.Header{Time: zh.Time}, aux, nil, nil)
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
		if err := zcashFull(types.AlgoEquihash200, aux, vein); !errors.Is(err, ErrAuxNoMagic) {
			t.Fatalf("%d v%d: rewritten input script: got %v, want ErrAuxNoMagic", b.Height, cb.Version, err)
		}
		// Below the activation height the old form is still read (public testnet history), from it never.
		par := &Params{ZcashOutputCommitHeight: 100}
		hdrT := &types.Header{Time: hdr.Time}
		if err := (zcashParent{}).CheckLink(types.AlgoEquihash200, aux, vein, ids); err != nil {
			t.Fatalf("%d: old form, link: %v", b.Height, err)
		}
		if err := checkZcashContext(hdrT, aux, &BlockIndex{Height: 98}, par); err != nil {
			t.Fatalf("%d: old form at height 99: %v", b.Height, err)
		}
		if err := checkZcashContext(hdrT, aux, &BlockIndex{Height: 99}, par); !errors.Is(err, ErrAuxNoMagic) {
			t.Fatalf("%d: old form at height 100: %v", b.Height, err)
		}
		tested[cb.Version] = true
	}
	if !tested[5] || !tested[6] {
		t.Fatalf("need a v5 and a v6 real coinbase, tested %v", tested)
	}
}

func TestZcashCommitmentOutputRules(t *testing.T) {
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
		return zcashFull(types.AlgoEquihash200, zcashAuxFor(t, hdr.Raw, cb), vein)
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
		if b.Coin == "ZEC" && b.Height == 1000000 {
			raw = b.RawBlock
		}
	}
	hdr, _, err := equihash.ParseZcashBlock(mustHexT(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	aux := zcashAuxFor(t, hdr.Raw, zcashCommitCoinbase(h32("veinium-block"), false))
	for _, c := range []struct {
		d  int64
		ok bool
	}{{0, true}, {MaxZcashParentDrift, true}, {-MaxZcashParentDrift, true}, {MaxZcashParentDrift + 1, false},
		{-MaxZcashParentDrift - 1, false}, {86400 * 30, false}} {
		h := &types.Header{Time: uint32(int64(hdr.Time) + c.d)}
		err := checkZcashContext(h, aux, nil, nil)
		if c.ok && err != nil || !c.ok && !errors.Is(err, ErrAuxParentTime) {
			t.Fatalf("drift %d: %v", c.d, err)
		}
		// Below the activation height the window does not apply.
		if err := checkZcashContext(h, aux, &BlockIndex{Height: 5}, &Params{ZcashOutputCommitHeight: 100}); err != nil {
			t.Fatalf("drift %d below activation: %v", c.d, err)
		}
	}
}

func TestZcashOutputCommitHeights(t *testing.T) {
	if MainNetParams().ZcashOutputCommitHeight != 0 || RegTestParams().ZcashOutputCommitHeight != 0 {
		t.Fatal("mainnet and regtest apply the output commitment rule from genesis")
	}
	if h := TestNetParams().ZcashOutputCommitHeight; h != TestNetZcashOutputCommitHeight || h <= 3276 {
		t.Fatalf("testnet activation %d must be above its equihash144 block at 3276", h)
	}
}

// The public testnet has one equihash144 block mined before the output rule (height 3276, BitcoinZ parent, v4
// coinbase, commitment in the input script). It must stay valid at its height under the testnet parameters, and
// it shows why the rule needs an activation height: applied from genesis, the rule refuses it.
func TestTestnetBlock3276StaysValid(t *testing.T) {
	raw, err := os.ReadFile("testdata/testnet_block_3276.hex")
	if err != nil {
		t.Fatal(err)
	}
	bb, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := types.DeserializeBlock(bytes.NewReader(bb))
	if err != nil {
		t.Fatal(err)
	}
	h := b.Header
	if h.Hash().String() != "35cbc53986554e9b65ca348f76e649fb153d4b091c4e7a7a58561c8a8984edbd" || h.Algo() != types.AlgoEquihash144 {
		t.Fatalf("fixture: %s %s", h.Hash(), types.AlgoName(h.Algo()))
	}
	p := TestNetParams()
	prev := &BlockIndex{Height: 3275}
	if err := (zcashParent{}).CheckLink(h.Algo(), b.AuxPow, h.Hash(), p.AuxIDs()); err != nil {
		t.Fatalf("link: %v", err)
	}
	if err := checkZcashContext(&h, b.AuxPow, prev, p); err != nil {
		t.Fatalf("context at its height: %v", err)
	}
	p.ZcashOutputCommitHeight = 0
	if err := checkZcashContext(&h, b.AuxPow, prev, p); !errors.Is(err, ErrAuxNoMagic) {
		t.Fatalf("with the rule from genesis: %v", err)
	}
}
