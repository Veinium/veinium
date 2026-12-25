package chain_test

import (
	"testing"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/mining"
)

// End-to-end regression tests for GHSA-6v9g-vm28-hgqf, adapted from the proofs of concept sent by senastor
// (TestFiroPowLockoutEndToEnd and TestFiroPowTwoProofsSplitEndToEnd). Below FiroPowMinParentFrom (regtest takes
// the same branch as the public testnet below height 5000) the firopow parent epoch must not depend on the parent
// height recorded for an earlier firopow block: the block hash does not cover the AuxPoW, so that value differs
// from node to node.

const firoEpochLen = 1300 // pow.FiroPowEpochLength

func firoAuxBlock(t *testing.T, c *chain.Chain, clk *testutil.Clock, epoch int) *types.Block {
	t.Helper()
	clk.Advance(testutil.BlockStep)
	tpl, err := mining.NewTemplate(c, nil, types.AlgoFiroPow, true, testutil.OpScript)
	if err != nil {
		t.Fatal(err)
	}
	blk := tpl.Block
	blk.AuxPow = firoProof(t, blk, tpl, epoch)
	return blk
}

func firoProof(t *testing.T, blk *types.Block, tpl *mining.Template, epoch int) *types.AuxPow {
	t.Helper()
	aux, err := mining.FakeParentAuxPow(blk.Hash(), types.AlgoFiroPow, tpl.Target, "FIRO",
		int64(epoch*firoEpochLen+1), 1<<22)
	if err != nil {
		t.Fatalf("fake firopow parent at epoch %d: %v", epoch, err)
	}
	return aux
}

// Two blocks at epochs 652 and 654 used to move the recorded epoch away from 650 and shut honest Firo parents
// (always epoch 650) out.
func TestFiroPowNoLockoutEndToEnd(t *testing.T) {
	clk := testutil.NewClock()
	c := testutil.OpenChain(t, t.TempDir(), clk)
	defer c.Close()
	for i := 0; i < 3; i++ {
		testutil.Mine(t, c, nil, clk, testutil.AlgoFor(c.Height()+1), false, testutil.OpScript)
	}
	for _, e := range []int{650, 652, 654, 650} {
		if err := c.ProcessBlock(firoAuxBlock(t, c, clk, e)); err != nil {
			t.Fatalf("height %d: firopow parent at epoch %d refused: %v", c.Height()+1, e, err)
		}
	}
}

// One block with two valid proofs (epochs 648 and 652) used to make two nodes disagree on the next block.
func TestFiroPowTwoProofsSameVerdictEndToEnd(t *testing.T) {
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
	for i := 0; i < 2; i++ {
		both(testutil.BuildBlock(t, a, nil, clk, testutil.AlgoFor(a.Height()+1), false, testutil.OpScript))
	}
	both(firoAuxBlock(t, a, clk, 650))
	both(testutil.BuildBlock(t, a, nil, clk, testutil.AlgoFor(a.Height()+1), false, testutil.OpScript))

	clk.Advance(testutil.BlockStep)
	tpl, err := mining.NewTemplate(a, nil, types.AlgoFiroPow, true, testutil.OpScript)
	if err != nil {
		t.Fatal(err)
	}
	xa, xb := *tpl.Block, *tpl.Block
	xa.AuxPow, xb.AuxPow = firoProof(t, tpl.Block, tpl, 648), firoProof(t, tpl.Block, tpl, 652)
	if xa.Hash() != xb.Hash() {
		t.Fatal("the block hash must not cover the AuxPoW")
	}
	if err := a.ProcessBlock(&xa); err != nil {
		t.Fatalf("node A, proof at epoch 648: %v", err)
	}
	if err := b.ProcessBlock(&xb); err != nil {
		t.Fatalf("node B, proof at epoch 652: %v", err)
	}
	// Every later block gets the same verdict on both nodes, whatever its epoch.
	for _, e := range []int{654, 650} { // each new epoch builds a light cache: keep the list short
		z := firoAuxBlock(t, a, clk, e)
		ea, eb := a.ProcessBlock(z), b.ProcessBlock(z)
		if ea != nil || eb != nil {
			t.Fatalf("epoch %d: node A %v, node B %v", e, ea, eb)
		}
		if a.Tip().Hash != b.Tip().Hash {
			t.Fatalf("epoch %d: tips differ", e)
		}
	}
}
