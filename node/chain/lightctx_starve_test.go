package chain_test

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/mining"
	"github.com/Veinium/veinium/pow"
)

// Light-cache budget starvation (private report GHSA-2jxp-w4gf-v8jh, 2026-12-24).
//
// A node is kept from verifying ONE valid kawpow block K (parent epoch not cached) by fakes that take every
// light-cache build token first. Its tip moves to a competing block H, so K is a side branch from then on, and
// all the majority's later blocks descend from K. After FinalityDepth blocks on H the node makes its own branch
// final and refuses the heavier majority chain for good.
//
// The scenario runs at chain level, in one process. The KAWPOW light caches are process-wide, so two steps stand
// in for "the victim is another machine": the pins the majority chain set are dropped, and K's epoch is pushed
// out of the LRU by filler builds before the victim sees K.
//
// Blocks alternate SHA256D and Groestl (algoForHeight): two hardware families, as finality requires.
//
// starveScenario returns the victim, the majority tip and K. attack=false is the control: same K, H and majority
// blocks, no fakes.
func starveScenario(t *testing.T, attack bool) (victim *chain.Chain, vclk *testutil.Clock, majorityTip types.Hash, kHash types.Hash, hHash types.Hash) {
	t.Helper()
	const kEpoch = 40
	epoch := 60 // every fake names its own, never-used epoch
	next := func() int { epoch++; return epoch }

	clk := testutil.NewClock()
	v := testutil.OpenChain(t, t.TempDir(), clk)
	t.Cleanup(func() { v.Close() })
	var common []*types.Block
	mineV := func() *types.Block {
		b := testutil.BuildBlock(t, v, nil, clk, algoForHeight(v.Height()+1), false, testutil.OpScript)
		if err := v.ProcessBlock(b); err != nil {
			t.Fatalf("victim block %d: %v", v.Height()+1, err)
		}
		return b
	}
	common = append(common, mineV(), mineV())
	var sideFakes, tipFakes []*types.Block
	if attack {
		for i := 0; i < chain.LightSideBuildBurst; i++ { // built on height 2: side branch once height 3 exists
			sideFakes = append(sideFakes, fakeKawpowBlock(t, v, clk, next(), 1))
		}
	}
	common = append(common, mineV())
	if attack {
		for i := 0; i < chain.LightBestBuildBurst; i++ {
			tipFakes = append(tipFakes, fakeKawpowBlock(t, v, clk, next(), 1))
		}
	}
	// H: an ordinary block at height 4, for the victim.
	H := testutil.BuildBlock(t, v, nil, clk, algoForHeight(v.Height()+1), false, testutil.OpScript)

	// The majority: K (valid kawpow, real work, parent at kEpoch) at height 4, then 16 blocks on top.
	a := testutil.OpenChain(t, t.TempDir(), clk)
	for _, b := range common {
		if err := a.ProcessBlock(b); err != nil {
			t.Fatalf("majority, common block: %v", err)
		}
	}
	clk.Advance(testutil.BlockStep)
	tpl, err := mining.NewTemplate(a, nil, types.AlgoKawPow, true, testutil.OpScript)
	if err != nil {
		t.Fatal(err)
	}
	K := tpl.Block
	if K.AuxPow, err = mining.FakeParentAuxPow(K.Hash(), types.AlgoKawPow, tpl.Target, "RVN", kEpoch*consensus.KawPowEpochLength+1, 1<<22); err != nil {
		t.Fatal(err)
	}
	if err := a.ProcessBlock(K); err != nil {
		t.Fatalf("majority rejects K: %v", err)
	}
	majority := []*types.Block{K}
	for i := 0; i < 16; i++ {
		b := testutil.BuildBlock(t, a, nil, clk, algoForHeight(a.Height()+1), false, testutil.OpScript)
		if err := a.ProcessBlock(b); err != nil {
			t.Fatalf("majority block: %v", err)
		}
		majority = append(majority, b)
	}
	majTip, majWeight := a.Tip().Hash, a.Tip().Weight
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	// "Another machine": no pin from the majority chain, K's epoch not cached.
	pow.PinLightEpochs(types.AlgoKawPow, nil)
	filler := make([]byte, pow.KawPowHeaderLen)
	for e := 0; e < 9; e++ {
		binary.LittleEndian.PutUint32(filler[80:84], uint32((20+e)*consensus.KawPowEpochLength+1))
		pow.BuildLightContext(types.AlgoKawPow, filler)
	}
	if _, needed := pow.LightContextNeeded(types.AlgoKawPow, K.AuxPow.ParentHeader); !needed {
		t.Fatal("setup: K's epoch is still cached")
	}

	if attack {
		// 1. Both budgets spent by fakes (each costs its sender a ban: the attack needs many source addresses).
		for i, f := range append(sideFakes, tipFakes...) {
			if err := v.ProcessBlock(f); chain.BanScore(err) < 100 {
				t.Fatalf("budget fake %d: want a ban-100 rejection after a build, got %v", i, err)
			}
		}
		if s := v.LightStats(); s.BestTokens != 0 || s.SideTokens != 0 {
			t.Fatalf("budgets not spent: %+v", s)
		}
	}
	// 2. K reaches the victim.
	errK := v.ProcessBlock(K)
	if attack && !errors.Is(errK, chain.ErrLightDeferred) {
		t.Fatalf("K under attack: want ErrLightDeferred, got %v", errK)
	}
	if !attack && errK != nil {
		t.Fatalf("control: K rejected: %v", errK)
	}
	// 3. H reaches the victim.
	errH := v.ProcessBlock(H)
	t.Logf("after K (%v) and H (%v): victim tip height %d, on H=%v", errK, errH, v.Height(), v.Tip().Hash == H.Hash())
	if attack {
		if v.Tip().Hash != H.Hash() {
			t.Fatalf("victim tip is not H: %v", errH)
		}
		// 4. The waiting queue filled with fakes: K, the oldest entry, is pushed out.
		for i := 0; i < 16; i++ {
			_ = v.ProcessBlock(fakeKawpowBlock(t, v, clk, next(), 1))
		}
		// 5. The victim's side goes on mining; the attacker takes each new token first; honest peers keep offering K.
		accepted := false
		for round := 0; round < 14; round++ {
			side := fakeKawpowBlock(t, v, clk, next(), 1) // on the current tip: a side branch after the next block
			mineV()
			_ = v.ProcessBlock(side)
			_ = v.ProcessBlock(fakeKawpowBlock(t, v, clk, next(), 1))
			_ = v.ProcessBlock(fakeKawpowBlock(t, v, clk, next(), 1))
			if err := v.ProcessBlock(K); err == nil || errors.Is(err, chain.ErrDuplicate) {
				accepted = true
			}
		}
		s := v.LightStats()
		lf := v.LastFinal()
		lfh := int64(-1)
		if lf != nil {
			lfh = lf.Height
		}
		t.Logf("after 14 victim blocks: height %d, last final %d, K accepted meanwhile=%v, builds side %d best %d, bad PoW after build %d, deferred %d (dropped %d)",
			v.Height(), lfh, accepted, s.SideBranchBuilds, s.BestChainBuilds, s.BadPowAfterBuild, s.Deferred, s.DeferredDropped)
	}
	// 6. The attack is over: an hour passes, the queue is retried, honest peers send the whole majority chain.
	clk.Advance(3600)
	v.RetryDeferredRandomX()
	var firstErr error
	ok := 0
	for _, b := range majority {
		if err := v.ProcessBlock(b); err == nil || errors.Is(err, chain.ErrDuplicate) {
			ok++
		} else if firstErr == nil {
			firstErr = err
		}
	}
	t.Logf("majority chain offered after the attack: %d/%d blocks taken, first error: %v; victim height %d weight %v, majority weight %v",
		ok, len(majority), firstErr, v.Height(), v.Tip().Weight, majWeight)
	return v, clk, majTip, K.Hash(), H.Hash()
}

// TestLightBudgetStarvationControl: without fakes the victim follows the majority chain built on K.
func TestLightBudgetStarvationControl(t *testing.T) {
	skipUnderRace(t)
	v, _, majTip, _, _ := starveScenario(t, false)
	if v.Tip().Hash != majTip {
		t.Fatalf("control: the victim is not on the majority chain (height %d)", v.Height())
	}
}

// TestLightBudgetStarvationSplit: with the budgets starved the victim must still end on the heavier majority chain
// once the attack stops. On 1.0.0-testnet16 it does not: its own branch is final.
func TestLightBudgetStarvationSplit(t *testing.T) {
	skipUnderRace(t)
	v, clk, majTip, kHash, hHash := starveScenario(t, true)
	if v.Tip().Hash != majTip {
		onH := v.AtHeight(4) != nil && v.AtHeight(4).Hash == hHash
		t.Fatalf("PERMANENT SPLIT: the victim stays on its own branch (block 4 is H=%v, K known=%v) and refuses the heavier majority chain",
			onH, v.HaveBlock(kHash) != nil)
	}
	// The hold ends: what is left of the queue expires, an hour later finality settles on the majority chain.
	clk.Advance(chain.LightDeferredTTL + 1)
	v.RetryDeferredRandomX()
	clk.Advance(chain.FinalityHoldAfterDeferral + chain.LightDeferredTTL + 1)
	v.RetryDeferredRandomX()
	clk.Advance(chain.FinalityHoldAfterDeferral + 1)
	if err := v.ProcessBlock(testutil.BuildBlock(t, v, nil, clk, algoForHeight(v.Height()+1), false, testutil.OpScript)); err != nil {
		t.Fatal(err)
	}
	held, _ := v.FinalityHeld()
	lf := v.LastFinal()
	if held || lf == nil || v.AtHeight(4).Hash != kHash {
		t.Fatalf("after the hold: held=%v, last final %v, block 4 is K=%v", held, lf, v.AtHeight(4).Hash == kHash)
	}
	t.Logf("after the hold: last final block %d, on the majority chain", lf.Height)

}

// TestFinalityHoldSurvivesRestart: a node restarted while blocks wait unverified must not settle its branch at
// start-up (finality is derived from the applied tip when the chain loads).
func TestFinalityHoldSurvivesRestart(t *testing.T) {
	skipUnderRace(t)
	clk := testutil.NewClock()
	clk.Set(time.Now().Unix()) // the saved hold is compared with the wall clock while the chain loads
	dir := t.TempDir()
	c := testutil.OpenChain(t, dir, clk)
	mine := func(n int) {
		for i := 0; i < n; i++ {
			if err := c.ProcessBlock(testutil.BuildBlock(t, c, nil, clk, algoForHeight(c.Height()+1), false, testutil.OpScript)); err != nil {
				t.Fatal(err)
			}
		}
	}
	mine(3)
	for i := 0; i < chain.LightBestBuildBurst; i++ {
		if err := c.ProcessBlock(fakeKawpowBlock(t, c, clk, 300+i, 1)); chain.BanScore(err) < 100 {
			t.Fatalf("fake %d: %v", i, err)
		}
	}
	if err := c.ProcessBlock(fakeKawpowBlock(t, c, clk, 310, 1)); !errors.Is(err, chain.ErrLightDeferred) {
		t.Fatalf("want a deferred block, got %v", err)
	}
	mine(1) // the hold is saved when an applied block finds it
	if held, _ := c.FinalityHeld(); !held {
		t.Fatal("no hold with a block waiting unverified")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c = testutil.OpenChain(t, dir, clk)
	defer c.Close()
	if held, _ := c.FinalityHeld(); !held {
		t.Fatal("the hold was lost by the restart")
	}
	mine(14)
	if lf := c.LastFinal(); lf != nil {
		t.Fatalf("finality advanced to %d during the hold", lf.Height)
	}
	clk.Advance(chain.FinalityHoldAfterDeferral + 1)
	mine(1)
	if lf := c.LastFinal(); lf == nil {
		t.Fatal("finality did not resume after the hold")
	}
}
