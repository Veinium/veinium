package chain_test

import (
	"errors"
	"strings"
	"testing"

	"vein/core/types"
	"vein/node/chain"
	"vein/node/internal/testutil"
)

func seedKey(s string) types.Hash { return types.DoubleSHA256([]byte("rx-seed-" + s)) }

// RandomX node DoS policy (rule B): unrestricted builds on the best chain, token bucket (burst 2, 1 per 10 min) and a
// bounded deferred queue for side branches, a full ban when the PoW fails after a build, and the stats.
func TestRandomXSeedCachePolicy(t *testing.T) {
	fake := testutil.InstallFakeRandomX(t)
	clk := testutil.NewClock()
	c := testutil.OpenChain(t, t.TempDir(), clk)
	defer c.Close()
	p := c.Params()
	testutil.MineN(t, c, nil, clk, 10, testutil.OpScript)
	fork := c.Tip()
	clk.Advance(600)
	const h0 = 3_000_000

	// Best chain: unknown key K1 is built at once.
	r1 := testutil.RandomXBlock(t, p, fork, testutil.RandomXSpec{Seed: seedKey("K1"), MoneroHeight: h0})
	if _, class := c.ClassifyRandomX(r1); class != chain.RandomXBestChain {
		t.Fatalf("r1 class %v", class)
	}
	if err := c.ProcessBlock(r1); err != nil {
		t.Fatal(err)
	}
	if c.Tip().Hash != r1.Hash() || fake.CacheBuilds() != 1 {
		t.Fatalf("r1 not connected (builds %d)", fake.CacheBuilds())
	}
	st := c.RandomXStats()
	if st.BestChainBuilds != 1 || st.SideBranchBuilds != 0 || st.CacheBuilds != 1 || st.Tokens != chain.RandomXSideBuildBurst {
		t.Fatalf("stats after r1: %+v", st)
	}

	// Side branch (competing with r1 at the same height): two unknown keys use the burst, the third is deferred.
	side := func(key string, off uint32) *types.Block {
		return testutil.RandomXBlock(t, p, fork, testutil.RandomXSpec{Seed: seedKey(key), MoneroHeight: h0, TimeOffset: off})
	}
	s2, s3, s4 := side("K2", 1), side("K3", 2), side("K4", 3)
	for _, b := range []*types.Block{s2, s3} {
		if _, class := c.ClassifyRandomX(b); class != chain.RandomXSideBranch {
			t.Fatalf("class %v, want side-branch", class)
		}
		if err := c.ProcessBlock(b); err != nil {
			t.Fatal(err)
		}
	}
	err := c.ProcessBlock(s4)
	if !errors.Is(err, chain.ErrRandomXDeferred) || chain.BanScore(err) != 0 {
		t.Fatalf("s4: %v (ban %d)", err, chain.BanScore(err))
	}
	if fake.CacheBuilds() != 3 || c.Get(s4.Hash()) != nil {
		t.Fatalf("deferred block did RandomX work (builds %d)", fake.CacheBuilds())
	}
	st = c.RandomXStats()
	if st.SideBranchBuilds != 2 || st.Deferred != 1 || st.DeferredTotal != 1 || st.Tokens != 0 {
		t.Fatalf("stats after burst: %+v", st)
	}
	// A side block whose key is already cached needs no token.
	if err := c.ProcessBlock(side("K2", 4)); err != nil {
		t.Fatalf("cached key: %v", err)
	}
	// Duplicate deferral does not grow the queue.
	if err := c.ProcessBlock(s4); !errors.Is(err, chain.ErrRandomXDeferred) || c.RandomXStats().Deferred != 1 {
		t.Fatalf("re-deferral: %v", err)
	}

	// 10 minutes later one token is back: the deferred block is built and stored.
	clk.Advance(chain.RandomXSideBuildInterval)
	c.RetryDeferredRandomX()
	if idx := c.HaveBlock(s4.Hash()); idx == nil {
		t.Fatal("deferred block not processed after refill")
	}
	st = c.RandomXStats()
	if st.Deferred != 0 || st.SideBranchBuilds != 3 || fake.CacheBuilds() != 4 {
		t.Fatalf("stats after retry: %+v builds %d", st, fake.CacheBuilds())
	}

	// No token: a deferred block expires after RandomXDeferredTTL without any RandomX work.
	s5 := side("K5", 5)
	if err := c.ProcessBlock(s5); !errors.Is(err, chain.ErrRandomXDeferred) {
		t.Fatalf("s5: %v", err)
	}
	clk.Advance(chain.RandomXDeferredTTL + 1)
	c.RetryDeferredRandomX()
	st = c.RandomXStats()
	if st.Deferred != 0 || st.DeferredDropped != 1 || c.Get(s5.Hash()) != nil || fake.CacheBuilds() != 4 {
		t.Fatalf("expiry: %+v", st)
	}

	// Best chain, next seed epoch, bad PoW: the cache is built, then the block costs the peer a full ban.
	clk.Set(int64(c.Tip().Header.Time) + 60)
	bad := testutil.RandomXBlock(t, p, c.Tip(), testutil.RandomXSpec{Seed: seedKey("K6"), MoneroHeight: h0 + 2048, BadPow: true})
	err = c.ProcessBlock(bad)
	if chain.BanScore(err) != 100 || !strings.Contains(err.Error(), "after a RandomX seed cache build") {
		t.Fatalf("bad pow: %v (ban %d)", err, chain.BanScore(err))
	}
	if st = c.RandomXStats(); st.BadPowAfterBuild != 1 || fake.CacheBuilds() != 5 {
		t.Fatalf("bad pow stats: %+v", st)
	}

	// Seed-epoch rule A: another key in K1's epoch on the main chain is refused before any RandomX work.
	clk.Advance(60)
	wrong := testutil.RandomXBlock(t, p, c.Tip(), testutil.RandomXSpec{Seed: seedKey("K7"), MoneroHeight: h0})
	err = c.ProcessBlock(wrong)
	if chain.BanScore(err) != 100 || !strings.Contains(err.Error(), "seed key") || fake.CacheBuilds() != 5 {
		t.Fatalf("rule A: %v (builds %d)", err, fake.CacheBuilds())
	}
}
