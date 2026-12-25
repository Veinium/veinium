package mm

import (
	"context"
	"testing"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow"
)

// The tools' parent PoW must agree with pow.Hash (what the node validates with).
func TestParentPoWMatchesPowPackage(t *testing.T) {
	for _, algo := range []int{types.AlgoSHA256D, types.AlgoScrypt} {
		w, _ := buildSolved(t, algo, nil, 2)
		a, err := ParentPoWHash(algo, w.Header)
		if err != nil {
			t.Fatal(err)
		}
		b, err := pow.Hash(algo, w.Header)
		if err != nil || a != b {
			t.Fatalf("algo %d: tools %s != pow %s (%v)", algo, a, b, err)
		}
	}
}

func TestKawPowParentSolveAndVerify(t *testing.T) {
	if testing.Short() {
		t.Skip("kawpow light cache build")
	}
	target := CompactToBig(0x207fffff)
	job := &Job{Algo: types.AlgoKawPow, VeinHash: h("vein-kawpow"), Bits: 0x207fffff, Target: target,
		Others: []AuxChain{{0x0001, h("dummy")}}}
	w, err := BuildWork(job, WorkParams{ParentHeight: 1500, ParentPrev: h("rvn-prev"), ParentTag: TagFromString("RVN"),
		ParentBits: 0x1d00ffff, Time: 1700000000, ExtraNonce: []byte{9, 9, 9, 9}, ExtraTxs: 2, MerkleNonce: 7})
	if err != nil {
		t.Fatal(err)
	}
	ok, _, _, err := w.Grind(context.Background(), target, 1, 64)
	if err != nil || !ok {
		t.Fatalf("grind %v %v", ok, err)
	}
	if len(w.Header) != KawPowHeaderLen {
		t.Fatal("kawpow header must be 124 bytes")
	}
	ph, err := pow.Hash(types.AlgoKawPow, w.Header)
	if err != nil {
		t.Fatalf("pow.Hash rejects our kawpow header: %v", err)
	}
	if !MeetsTarget(ph, target) {
		t.Fatal("pow.Hash result above target")
	}
	ap, _ := w.AuxPow()
	if err := VerifyAuxPow(ap, job.VeinHash, types.AlgoKawPow, target); err != nil {
		t.Fatal(err)
	}
}
