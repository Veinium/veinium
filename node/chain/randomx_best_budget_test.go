package chain_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
)

// Forged blocks on the best chain, each with a new seed key and a failing PoW, cost their sender no work. Each one
// used to build a 256 MiB cache with no global limit (report of 2026-12-22). Now a bucket bounds the builds.
func TestRandomXBestChainBuildBudget(t *testing.T) {
	fake := testutil.InstallFakeRandomX(t)
	clk := testutil.NewClock()
	c := testutil.OpenChain(t, t.TempDir(), clk)
	defer c.Close()
	p := c.Params()
	testutil.MineN(t, c, nil, clk, 10, testutil.OpScript)
	tip := c.Tip()
	clk.Advance(600)
	forged := func(i int) error {
		b := testutil.RandomXBlock(t, p, tip, testutil.RandomXSpec{
			Seed: seedKey(fmt.Sprintf("junk-%d", i)), MoneroHeight: 3_000_000, TimeOffset: uint32(i), BadPow: true})
		if _, class := c.ClassifyRandomX(b); class != chain.RandomXBestChain {
			t.Fatalf("block %d class %v", i, class)
		}
		return c.ProcessBlock(b)
	}
	for i := 0; i < chain.RandomXBestBuildBurst; i++ {
		if err := forged(i); err == nil || chain.BanScore(err) != 100 {
			t.Fatalf("forged block %d: %v (ban %d), want a full ban after the build", i, err, chain.BanScore(err))
		}
	}
	if n := fake.CacheBuilds(); n != chain.RandomXBestBuildBurst {
		t.Fatalf("%d cache builds, want %d", n, chain.RandomXBestBuildBurst)
	}
	for i := 10; i < 30; i++ { // twenty more: no build, no ban
		if err := forged(i); !errors.Is(err, chain.ErrRandomXDeferred) || chain.BanScore(err) != 0 {
			t.Fatalf("forged block %d over budget: %v (ban %d)", i, err, chain.BanScore(err))
		}
	}
	if n := fake.CacheBuilds(); n != chain.RandomXBestBuildBurst {
		t.Fatalf("%d cache builds after the budget was spent", n)
	}
	if st := c.RandomXStats(); st.BestChainTokens != 0 || st.Deferred == 0 || st.Deferred > 8 {
		t.Fatalf("stats: %+v", st)
	}
	if c.Tip() != tip {
		t.Fatal("tip moved")
	}
	// An honest block with a new key still gets through once a token is back.
	clk.Advance(chain.RandomXBestBuildInterval)
	c.RetryDeferredRandomX() // one deferred forged block takes the token and fails
	clk.Advance(chain.RandomXBestBuildInterval * 10)
	c.RetryDeferredRandomX()
	clk.Advance(chain.RandomXBestBuildInterval * 10)
	good := testutil.RandomXBlock(t, p, c.Tip(), testutil.RandomXSpec{Seed: seedKey("honest"), MoneroHeight: 3_000_000, TimeOffset: 99})
	if err := c.ProcessBlock(good); err != nil {
		t.Fatalf("honest block with a new key: %v", err)
	}
	if c.Tip().Hash != good.Hash() {
		t.Fatal("honest block not connected")
	}
}
