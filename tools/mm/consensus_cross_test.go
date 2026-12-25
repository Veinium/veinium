package mm

import (
	"bytes"
	"context"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
)

// The tools are written independently of consensus/; these tests pin both implementations together.

func TestCrossExpectedIndexAndCommitment(t *testing.T) {
	if VeinChainID != consensus.VeinChainID || consensus.MainNetParams().ChainID != VeinChainID {
		t.Fatalf("chain id mismatch: tools %#x consensus %#x", VeinChainID, consensus.VeinChainID)
	}
	for _, nonce := range []uint32{0, 1, 42, 0xdeadbeef, 0xffffffff} {
		for h := uint(0); h <= 8; h++ {
			if ExpectedIndex(nonce, VeinChainID, h) != consensus.ExpectedChainIndex(nonce, consensus.VeinChainID, 1<<h) {
				t.Fatalf("expected index differs nonce=%d h=%d", nonce, h)
			}
		}
	}
	root := h("root")
	if !bytes.Equal(Commitment(root, 8, 77), consensus.BuildAuxCommitment(root, 8, 77)) {
		t.Fatal("commitment layout differs from consensus")
	}
	for _, n := range []int64{1000, 128, 840000} {
		got, ok := consensus.ParseBIP34Height(BIP34Push(n))
		if !ok || got != n {
			t.Fatalf("consensus cannot parse our BIP34 push of %d", n)
		}
	}
}

// Our AuxPow must pass consensus.CheckAuxPowHeader for every simulated algo (bitcoin80 + kawpow formats) on regtest.
func TestCrossConsensusAcceptsOurAuxPow(t *testing.T) {
	p := consensus.RegTestParams()
	for _, algo := range []int{types.AlgoSHA256D, types.AlgoScrypt, types.AlgoKawPow, types.AlgoX11, types.AlgoGroestl,
		types.AlgoSHA512256D, types.AlgoSkein, types.AlgoQubit, types.AlgoOdocrypt, types.AlgoFiroPow} {
		hd := types.Header{Version: 0x20000000 | types.VersionAuxPow, PrevBlock: h("prev"), MerkleRoot: h("mr"),
			Time: 1797379300, Bits: p.PowLimitBits[algo]}
		hd.SetAlgo(algo)
		vh := hd.Hash()
		target := CompactToBig(hd.Bits)
		for _, others := range [][]AuxChain{nil, {{0x0001, h("dummy")}}} {
			job := &Job{Algo: algo, VeinHash: vh, Bits: hd.Bits, Target: target, Others: others}
			w, err := BuildWork(job, WorkParams{ParentHeight: 2000, ParentPrev: h("pp"), ParentTag: TagFromString("X"),
				ParentBits: 0x1d00ffff, Time: 1797379300, ExtraNonce: []byte{1, 2, 3, 4, 5, 6, 7, 8}, ExtraTxs: 5, MerkleNonce: 3})
			if err != nil {
				t.Fatal(err)
			}
			ok, _, _, err := w.Grind(context.Background(), target, 0, 1000)
			if err != nil || !ok {
				t.Fatal("grind", err)
			}
			ap, _ := w.AuxPow()
			back, _ := types.DeserializeAuxPow(bytes.NewReader(ap.Bytes()))
			if err := consensus.CheckAuxPowHeader(&hd, back, p); err != nil {
				t.Fatalf("%s others=%d: consensus rejects our auxpow: %v", types.AlgoName(algo), len(others), err)
			}
			ph, pp, pheight := consensus.ParentInfo(back, algo)
			if ph != ParentBlockHash(algo, back.ParentHeader) || pp != h("pp") || pheight != 2000 {
				t.Fatalf("%s: registry view differs: height %d", types.AlgoName(algo), pheight)
			}
		}
	}
}
