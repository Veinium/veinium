package chain_test

import (
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/mining"
)

// TestAuxPowTwoProofsSameVerdict: the block hash does not cover the AuxPoW, so one block can carry two valid
// proofs with different kawpow parent heights. Two nodes that each received one of them must still agree on every
// later block. With the retired epoch rules (which read the parent height recorded from the proof) node B refused
// block Z here and the chain split (internal review, 2026-12-21).
func TestAuxPowTwoProofsSameVerdict(t *testing.T) {
	clk := testutil.NewClock()
	a := testutil.OpenChain(t, t.TempDir(), clk)
	b := testutil.OpenChain(t, t.TempDir(), clk)
	defer a.Close()
	defer b.Close()
	both := func(blk *types.Block) {
		t.Helper()
		for i, c := range []*chain.Chain{a, b} {
			if err := c.ProcessBlock(blk); err != nil {
				t.Fatalf("chain %d height %d: %v", i, c.Height()+1, err)
			}
		}
	}
	direct := func(n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			both(testutil.BuildBlock(t, a, nil, clk, testutil.AlgoFor(a.Height()+1), false, testutil.OpScript))
		}
	}
	kaw := func() (*types.Block, *mining.Template) {
		t.Helper()
		clk.Advance(testutil.BlockStep)
		tpl, err := mining.NewTemplate(a, nil, types.AlgoKawPow, true, testutil.OpScript)
		if err != nil {
			t.Fatal(err)
		}
		return tpl.Block, tpl
	}
	proof := func(blk *types.Block, tpl *mining.Template, epoch int) *types.AuxPow {
		t.Helper()
		x, err := mining.FakeParentAuxPow(blk.Hash(), types.AlgoKawPow, tpl.Target, "RVN", int64(epoch*consensus.KawPowEpochLength+1), 1<<22)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	direct(2)
	for _, e := range []int{0, 5, 10, 15, 20, 25, 30, 35} {
		blk, tpl := kaw()
		blk.AuxPow = proof(blk, tpl, e)
		both(blk)
		direct(1)
	}
	direct(121)
	// One block, two valid proofs.
	x, tpl := kaw()
	p1, p2 := proof(x, tpl, 35), proof(x, tpl, 60)
	xa, xb := *x, *x
	xa.AuxPow, xb.AuxPow = p1, p2
	if xa.Hash() != xb.Hash() {
		t.Fatal("hash differs")
	}
	if err := a.ProcessBlock(&xa); err != nil {
		t.Fatalf("A: %v", err)
	}
	if err := b.ProcessBlock(&xb); err != nil {
		t.Fatalf("B: %v", err)
	}
	if a.Tip().Hash != b.Tip().Hash {
		t.Fatal("tips differ after X")
	}
	// The other proof is ignored once the hash is known.
	t.Logf("A given proof 2: %v ; B given proof 1: %v", a.ProcessBlock(&xb), b.ProcessBlock(&xa))
	direct(1)
	z, ztpl := kaw()
	z.AuxPow = proof(z, ztpl, 80)
	ea, eb := a.ProcessBlock(z), b.ProcessBlock(z)
	t.Logf("far epoch block Z: A=%v ; B=%v", ea, eb)
	t.Logf("tips: A height %d %s ; B height %d %s", a.Height(), a.Tip().Hash, b.Height(), b.Tip().Hash)
	if ea != nil || eb != nil || a.Tip().Hash != b.Tip().Hash {
		t.Fatalf("consensus split: same blocks, different verdicts (A=%v, B=%v)", ea, eb)
	}
}
