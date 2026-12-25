package consensus

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow/equihash"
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

// veinHeader is a Veinium equihash200 AuxPoW header dated t; its hash is what a parent must commit to.
func veinHeader(t uint32) *types.Header {
	h := &types.Header{Version: 1 | types.VersionAuxPow, Time: t, Bits: 0x2007ffff}
	h.SetAlgo(types.AlgoEquihash200)
	return h
}

// zcashAt runs the context-free link check and then the contextual rule at the given height, with the rule
// starting at height 100.
func zcashAt(h *types.Header, aux *types.AuxPow, height int64) error {
	p := &Params{ChainID: VeinChainID, ZcashOutputCommitHeight: 100}
	if err := (zcashParent{}).CheckLink(h.Algo(), aux, h.Hash(), p.AuxIDs()); err != nil {
		return err
	}
	return checkZcashContext(h, aux, &BlockIndex{Height: height - 1}, p)
}

func zec1M(t *testing.T) *equihash.ZcashHeader {
	t.Helper()
	for _, b := range loadZcashBlocks(t) {
		if b.Coin == "ZEC" && b.Height == 1000000 {
			hdr, _, err := equihash.ParseZcashBlock(mustHexT(t, b.RawBlock))
			if err != nil {
				t.Fatal(err)
			}
			return hdr
		}
	}
	t.Fatal("no ZEC 1000000 fixture")
	return nil
}

// A real Zcash block with a v5/v6 coinbase keeps its txid, merkle root, header hash and Equihash solution when
// its coinbase input script is rewritten. From the activation height a commitment written there must not link
// the block to Veinium; below it, it still does (that is the form testnet15 accepts).
func TestZcashScriptSigCommitmentIsNotAccepted(t *testing.T) {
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
		vh := veinHeader(hdr.Time)
		commit := PushData(BuildAuxCommitment(vh.Hash(), 1, 0))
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
		if err := zcashAt(vh, aux, 100); !errors.Is(err, ErrAuxNoMagic) {
			t.Fatalf("%d v%d: rewritten input script at the activation height: got %v, want ErrAuxNoMagic", b.Height, cb.Version, err)
		}
		if err := checkZcashContext(vh, aux, nil, nil); !errors.Is(err, ErrAuxNoMagic) {
			t.Fatalf("%d v%d: rewritten input script under current rules: %v", b.Height, cb.Version, err)
		}
		if err := zcashAt(vh, aux, 99); err != nil {
			t.Fatalf("%d: old form below the activation height: %v", b.Height, err)
		}
		tested[cb.Version] = true
	}
	if !tested[5] || !tested[6] {
		t.Fatalf("need a v5 and a v6 real coinbase, tested %v", tested)
	}
}

func TestZcashCommitmentOutputRules(t *testing.T) {
	hdr := zec1M(t)
	vh := veinHeader(hdr.Time)
	vein := vh.Hash()
	at := func(cb *types.Tx, height int64) error { return zcashAt(vh, zcashAuxFor(t, hdr.Raw, cb), height) }
	type tc struct {
		name        string
		cb          *types.Tx
		below, from error // expected verdict below / from the activation height (nil = accepted)
	}
	nonZero := zcashCommitCoinbase(vein, false)
	nonZero.Outputs[1].Value = 1
	noOpReturn := zcashCommitCoinbase(vein, false)
	noOpReturn.Outputs[1].ScriptPubKey = noOpReturn.Outputs[1].ScriptPubKey[1:]
	twoOutputs := zcashCommitCoinbase(vein, false)
	twoOutputs.Outputs = append(twoOutputs.Outputs, twoOutputs.Outputs[1])
	twoInOne := zcashCommitCoinbase(vein, false)
	twoInOne.Outputs[1].ScriptPubKey = append(twoInOne.Outputs[1].ScriptPubKey, PushData(BuildAuxCommitment(vein, 1, 0))...)
	both := zcashCommitCoinbase(vein, true)
	both.Outputs = append(both.Outputs, zcashCommitCoinbase(vein, false).Outputs[1])
	// Valid input-script commitment plus a malformed output one: testnet15 reads only the input script.
	inPlusBadOut := zcashCommitCoinbase(vein, true)
	inPlusBadOut.Outputs = append(inPlusBadOut.Outputs, nonZero.Outputs[1])
	otherIn := zcashCommitCoinbase(h32("other"), true)
	otherIn.Outputs = append(otherIn.Outputs, zcashCommitCoinbase(vein, false).Outputs[1])
	for _, c := range []tc{
		{"output only", zcashCommitCoinbase(vein, false), ErrAuxNoMagic, nil},
		{"input script only", zcashCommitCoinbase(vein, true), nil, ErrAuxNoMagic},
		{"both forms", both, nil, nil},
		{"non-zero value output", nonZero, ErrAuxZcashCommitOutput, ErrAuxZcashCommitOutput},
		{"output without OP_RETURN", noOpReturn, ErrAuxZcashCommitOutput, ErrAuxZcashCommitOutput},
		{"two commitment outputs", twoOutputs, ErrAuxMultipleMagic, ErrAuxMultipleMagic},
		{"two commitments in one output", twoInOne, ErrAuxMultipleMagic, ErrAuxMultipleMagic},
		{"valid input script, malformed output", inPlusBadOut, nil, ErrAuxZcashCommitOutput},
		{"output for this block, input script for another", otherIn, ErrAuxRootMismatch, nil},
	} {
		for _, hc := range []struct {
			height int64
			want   error
		}{{99, c.below}, {100, c.from}} {
			err := at(c.cb, hc.height)
			if hc.want == nil && err != nil || hc.want != nil && !errors.Is(err, hc.want) {
				t.Errorf("%s at height %d: got %v, want %v", c.name, hc.height, err, hc.want)
			}
		}
	}
}

func TestZcashParentTimeWindow(t *testing.T) {
	hdr := zec1M(t)
	for _, c := range []struct {
		d  int64
		ok bool
	}{{0, true}, {MaxZcashParentDrift, true}, {-MaxZcashParentDrift, true}, {MaxZcashParentDrift + 1, false},
		{-MaxZcashParentDrift - 1, false}, {86400 * 30, false}} {
		vh := veinHeader(uint32(int64(hdr.Time) + c.d))
		both := zcashCommitCoinbase(vh.Hash(), true)
		both.Outputs = append(both.Outputs, zcashCommitCoinbase(vh.Hash(), false).Outputs[1])
		aux := zcashAuxFor(t, hdr.Raw, both)
		err := zcashAt(vh, aux, 100)
		if c.ok && err != nil || !c.ok && !errors.Is(err, ErrAuxParentTime) {
			t.Fatalf("drift %d: %v", c.d, err)
		}
		if err := checkZcashContext(vh, aux, nil, nil); c.ok != (err == nil) {
			t.Fatalf("drift %d under current rules: %v", c.d, err)
		}
		// Below the activation height the window does not apply.
		if err := zcashAt(vh, aux, 99); err != nil {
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
