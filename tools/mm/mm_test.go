package mm

import (
	"bytes"
	"context"
	"math/big"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

func h(s string) types.Hash { return types.DoubleSHA256([]byte(s)) }

func TestCompactRoundTrip(t *testing.T) {
	for _, bits := range []uint32{0x1d00ffff, 0x207fffff, 0x1e0fffff, 0x1b0404cb, 0x03123456} {
		if got := BigToCompact(CompactToBig(bits)); got != bits {
			t.Fatalf("bits %08x -> %08x", bits, got)
		}
	}
	if CompactToBig(0x1d00ffff).Text(16) != "ffff0000000000000000000000000000000000000000000000000000" {
		t.Fatal("difficulty-1 target")
	}
	if CompactToBig(0x01803456).Sign() != 0 {
		t.Fatal("negative compact must be 0")
	}
}

func TestExpectedIndexNamecoinVector(t *testing.T) {
	// Recomputed by hand from Namecoin's getExpectedIndex with uint32 wrap-around.
	cases := []struct {
		nonce, id uint32
		h         uint
	}{{0, 0x564E, 0}, {0, 0x564E, 1}, {7, 0x564E, 3}, {0xffffffff, 1, 5}, {123456, 0x564E, 16}}
	for _, c := range cases {
		r := c.nonce*1103515245 + 12345
		r += c.id
		r = r*1103515245 + 12345
		want := r % (1 << c.h)
		if got := ExpectedIndex(c.nonce, c.id, c.h); got != want {
			t.Fatalf("%+v: %d != %d", c, got, want)
		}
	}
	if ExpectedIndex(99, VeinChainID, 0) != 0 {
		t.Fatal("height 0 must give slot 0")
	}
}

func TestMerkleBranchMatchesRoot(t *testing.T) {
	for n := 1; n <= 9; n++ {
		var hs []types.Hash
		for i := 0; i < n; i++ {
			hs = append(hs, h(string(rune('a'+i))))
		}
		root := types.MerkleRoot(hs)
		for i := 0; i < n; i++ {
			if got := types.MerkleBranchRoot(hs[i], MerkleBranch(hs, i), uint32(i)); got != root {
				t.Fatalf("n=%d i=%d branch root mismatch", n, i)
			}
		}
	}
}

func TestChainTreeTwoChains(t *testing.T) {
	vein, other := h("vein"), h("other")
	for start := uint32(0); start < 200; start += 13 {
		tr, err := BuildChainTree([]AuxChain{{VeinChainID, vein}, {0x0001, other}}, start)
		if err != nil {
			t.Fatal(err)
		}
		if tr.Height < 1 {
			t.Fatal("two chains need height >= 1")
		}
		for _, c := range []AuxChain{{VeinChainID, vein}, {0x0001, other}} {
			br, idx, err := tr.Branch(c.ChainID)
			if err != nil {
				t.Fatal(err)
			}
			if idx != ExpectedIndex(tr.Nonce, c.ChainID, tr.Height) {
				t.Fatal("slot is not the expected index")
			}
			if len(br) != int(tr.Height) {
				t.Fatal("branch length != height")
			}
			if types.MerkleBranchRoot(c.BlockHash, br, idx) != tr.Root {
				t.Fatal("branch does not reach root")
			}
		}
	}
	single, err := BuildChainTree([]AuxChain{{VeinChainID, vein}}, 5)
	if err != nil || single.Height != 0 || single.Root != vein || single.Size() != 1 {
		t.Fatal("single chain tree must be the block hash itself")
	}
	if _, err := BuildChainTree([]AuxChain{{1, vein}, {1, other}}, 0); err == nil {
		t.Fatal("duplicate chain ids must fail")
	}
}

func TestCommitmentRoundTrip(t *testing.T) {
	root := h("root")
	c := Commitment(root, 4, 0xdeadbeef)
	if len(c) != 44 || !bytes.Equal(c[:4], MergedMagic) {
		t.Fatal("layout")
	}
	// root is stored byte-reversed (display order)
	if c[4] != root[31] || c[35] != root[0] {
		t.Fatal("root must be byte-reversed")
	}
	script := append([]byte{0x03, 1, 2, 3}, PushData(c)...)
	r, size, nonce, err := ParseCommitment(script)
	if err != nil || r != root || size != 4 || nonce != 0xdeadbeef {
		t.Fatalf("parse: %v", err)
	}
	if _, _, _, err := ParseCommitment(append(script, c...)); err == nil {
		t.Fatal("two magics must be rejected")
	}
}

func TestBIP34(t *testing.T) {
	for _, n := range []int64{0, 1, 16, 17, 127, 128, 255, 256, 1000, 32767, 32768, 8388608, 840000} {
		got, ok := ParseBIP34Height(BIP34Push(n))
		if !ok || got != n {
			t.Fatalf("height %d -> %d %v", n, got, ok)
		}
	}
	if !bytes.Equal(BIP34Push(128), []byte{0x02, 0x80, 0x00}) {
		t.Fatal("128 must need a sign byte")
	}
}

func buildSolved(t *testing.T, algo int, others []AuxChain, extraTxs int) (*Work, *Job) {
	t.Helper()
	target := CompactToBig(0x207fffff) // regtest-like: ~1/2 of hashes pass
	job := &Job{Algo: algo, VeinHash: h("vein-block"), Bits: 0x207fffff, Target: target, Others: others}
	w, err := BuildWork(job, WorkParams{ParentHeight: 1234, ParentPrev: h("prev"), ParentTag: TagFromString("BTC-0"),
		ParentBits: 0x1d00ffff, Time: 1700000000, ExtraNonce: []byte{1, 2, 3, 4, 5, 6, 7, 8}, ExtraTxs: extraTxs,
		PoolTag: "/test/", MerkleNonce: 42})
	if err != nil {
		t.Fatal(err)
	}
	ok, _, _, err := w.Grind(context.Background(), target, 0, 1000)
	if err != nil || !ok {
		t.Fatalf("grind: %v %v", ok, err)
	}
	return w, job
}

func TestAuxPowRoundTripAndVerify(t *testing.T) {
	for _, algo := range []int{types.AlgoSHA256D, types.AlgoScrypt} {
		for _, extra := range []int{0, 1, 4, 7} {
			for _, others := range [][]AuxChain{nil, {{0x0001, h("dummy")}}, {{0x0001, h("d1")}, {0x0062, h("d2")}}} {
				w, job := buildSolved(t, algo, others, extra)
				ap, err := w.AuxPow()
				if err != nil {
					t.Fatal(err)
				}
				raw := ap.Bytes()
				back, err := types.DeserializeAuxPow(bytes.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(back.Bytes(), raw) {
					t.Fatal("auxpow does not round-trip")
				}
				if err := VerifyAuxPow(back, job.VeinHash, algo, job.Target); err != nil {
					t.Fatalf("algo %d extra %d others %d: %v", algo, extra, len(others), err)
				}
				// The block hash must be bound: a different Veinium hash fails.
				if VerifyAuxPow(back, h("other-block"), algo, job.Target) == nil {
					t.Fatal("verify accepted a foreign Veinium hash")
				}
				// Tampering with the coinbase breaks the merkle link.
				bad := *back
				bad.ParentCoinbase = append([]byte(nil), back.ParentCoinbase...)
				bad.ParentCoinbase[len(bad.ParentCoinbase)-5] ^= 1
				if VerifyAuxPow(&bad, job.VeinHash, algo, nil) == nil {
					t.Fatal("tampered coinbase accepted")
				}
				// A wrong chain index fails (when the tree has more than one slot).
				if len(back.ChainBranch) > 0 {
					bad2 := *back
					bad2.ChainIndex ^= 1
					if VerifyAuxPow(&bad2, job.VeinHash, algo, nil) == nil {
						t.Fatal("wrong chain index accepted")
					}
				}
				// Parent height recoverable via BIP34 (registry path).
				cb, _ := types.DeserializeTx(bytes.NewReader(back.ParentCoinbase))
				if ht, ok := ParseBIP34Height(cb.Inputs[0].ScriptSig); !ok || ht != 1234 {
					t.Fatal("BIP34 parent height lost")
				}
			}
		}
	}
}

func TestBlockWithAuxPowRoundTrip(t *testing.T) {
	w, _ := buildSolved(t, types.AlgoSHA256D, []AuxChain{{1, h("x")}}, 3)
	ap, _ := w.AuxPow()
	hd := types.Header{Version: types.VersionAuxPow}
	hd.SetAlgo(types.AlgoSHA256D)
	b := &types.Block{Header: hd, AuxPow: ap, Txs: []*types.Tx{BuildParentCoinbase(CoinbaseParams{Height: 5})}}
	back, err := types.DeserializeBlock(bytes.NewReader(b.Bytes()))
	if err != nil || back.AuxPow == nil || !bytes.Equal(back.AuxPow.Bytes(), ap.Bytes()) {
		t.Fatalf("block round trip: %v", err)
	}
}

func TestParentReorgRewind(t *testing.T) {
	p := NewParentChain("LTC-0", types.AlgoScrypt, 1000)
	var hs []types.Hash
	for i := 0; i < 5; i++ {
		ht, prev := p.Next()
		hh := h(string(rune('A' + i)))
		if !p.Advance(ht, prev, hh) {
			t.Fatal("advance")
		}
		hs = append(hs, hh)
	}
	if p.Advance(1003, h("x"), h("y")) {
		t.Fatal("stale advance accepted")
	}
	fork, err := p.Rewind(3)
	if err != nil || fork != 1002 {
		t.Fatalf("rewind %d %v", fork, err)
	}
	ht, prev := p.Next()
	if ht != 1003 || prev != hs[1] {
		t.Fatal("rewind tip")
	}
}

func TestMeetsTarget(t *testing.T) {
	var z types.Hash
	if !MeetsTarget(z, big.NewInt(1)) {
		t.Fatal("zero hash meets any target")
	}
	var hi types.Hash
	hi[31] = 0xff
	if MeetsTarget(hi, CompactToBig(0x1d00ffff)) {
		t.Fatal("high hash met diff-1 target")
	}
}
