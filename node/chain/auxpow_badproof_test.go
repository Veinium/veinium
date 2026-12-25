package chain_test

import (
	"errors"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/pow/randomx"
)

// TestBadSecondProofDoesNotInvalidateBlock: the block hash does not cover the AuxPoW. A miner with two proofs for
// one block (one valid, one whose parent timestamp is outside the window but whose PoW is fine) must not be able
// to make a node mark the block itself invalid: other nodes accept it with the valid proof, so that node would
// leave the network's chain (internal review, 2026-12-21).
func TestBadSecondProofDoesNotInvalidateBlock(t *testing.T) {
	testutil.InstallFakeRandomX(t)
	clk := testutil.NewClock()
	c := testutil.OpenChain(t, t.TempDir(), clk)
	defer c.Close()
	p := c.Params()
	testutil.MineN(t, c, nil, clk, 10, testutil.OpScript)
	clk.Advance(600)
	seed := seedKey("K1")
	good := testutil.RandomXBlock(t, p, c.Tip(), testutil.RandomXSpec{Seed: seed, MoneroHeight: 3_000_000})
	h := good.Hash()
	target, err := consensus.TargetFromBits(good.Header.Bits)
	if err != nil {
		t.Fatal(err)
	}
	// Second proof for the same block: valid PoW, parent timestamp three hours off.
	var bad *types.AuxPow
	for nonce := uint32(0); nonce < 1<<16 && bad == nil; nonce++ {
		a := consensus.BuildMoneroAuxPow(h, seed, 3_000_000, uint64(good.Header.Time)+3*3600, nonce, "XMR")
		sd, txCount, hdr, err := consensus.MoneroAuxParts(a)
		if err != nil {
			t.Fatal(err)
		}
		hb, _, err := randomx.ParentHashingBlob(hdr, a.ParentCoinbase, nil, uint64(txCount))
		if err != nil {
			t.Fatal(err)
		}
		if randomx.MeetsTarget(testutil.PureHash(sd[:], hb), target) {
			bad = a
		}
	}
	if bad == nil {
		t.Fatal("no second proof")
	}
	// 1. Valid proof, mutated body: the header is indexed, the body refused.
	mut := *good
	mut.Txs = append(append([]*types.Tx(nil), good.Txs...), good.Txs[0])
	if err := c.ProcessBlock(&mut); err == nil {
		t.Fatal("mutated body accepted")
	}
	// 2. Real body, second proof: refused, but the block must stay acceptable.
	second := *good
	second.AuxPow = bad
	err = c.ProcessBlock(&second)
	if err == nil || errors.Is(err, chain.ErrKnownInvalid) {
		t.Fatalf("second proof: %v", err)
	}
	if chain.BanScore(err) != 100 {
		t.Fatalf("second proof: ban %d", chain.BanScore(err))
	}
	// 3. The block as the rest of the network has it.
	if err := c.ProcessBlock(good); err != nil {
		t.Fatalf("the valid block was poisoned: %v", err)
	}
	if c.Tip().Hash != h {
		t.Fatal("valid block not connected")
	}
}
