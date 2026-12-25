package chain_test

import (
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/mining"
	"github.com/Veinium/veinium/pow"
)

// fakeKawpowBlock returns a kawpow block on the tip whose parent names epoch and passes every cheap check (AuxPoW
// link, cheap final hash from the supplied mix) but carries a made-up mix: only the full light verification, after
// the epoch's cache is built, rejects it. This is the audit A1 attack block. Its PoW costs keccak hashing only.
func fakeKawpowBlock(t *testing.T, c *chain.Chain, clk *testutil.Clock, epoch int, advance int64) *types.Block {
	t.Helper()
	clk.Advance(advance)
	tpl, err := mining.NewTemplate(c, nil, types.AlgoKawPow, true, testutil.OpScript)
	if err != nil {
		t.Fatal(err)
	}
	blk := tpl.Block
	// A real proof at epoch 0 (resident, cheap), then the parent height moved to epoch and the nonce reground for
	// the cheap stage only: the mix stays the epoch-0 one, so it is wrong for epoch.
	x, err := mining.FakeParentAuxPow(blk.Hash(), types.AlgoKawPow, tpl.Target, "RVN", 1, 1<<22)
	if err != nil {
		t.Fatal(err)
	}
	h := x.ParentHeader
	binary.LittleEndian.PutUint32(h[80:84], uint32(epoch*consensus.KawPowEpochLength+1))
	for n := uint64(1); ; n++ {
		binary.LittleEndian.PutUint64(h[84:92], n)
		if pow.CheapPowOK(types.AlgoKawPow, h, tpl.Target) {
			break
		}
	}
	blk.AuxPow = x
	return blk
}

// TestLightCacheFakeBlocks (audit A1): a fake kawpow block naming a new epoch must not freeze the node, must cost
// the peer a ban, and fakes beyond the build budget must be deferred without any light-cache work.
func TestLightCacheFakeBlocks(t *testing.T) {
	clk := testutil.NewClock()
	c := testutil.OpenChain(t, t.TempDir(), clk)
	defer c.Close()
	for i := 0; i < 3; i++ {
		if err := c.ProcessBlock(testutil.BuildBlock(t, c, nil, clk, testutil.AlgoFor(c.Height()+1), false, testutil.OpScript)); err != nil {
			t.Fatal(err)
		}
	}
	// Fake 1: extends the tip, unknown epoch 160 (no other test uses epochs 160-170). While the cache builds, the chain must answer.
	fake := fakeKawpowBlock(t, c, clk, 160, testutil.BlockStep)
	if _, needed := pow.LightContextNeeded(types.AlgoKawPow, fake.AuxPow.ParentHeader); !needed {
		t.Fatal("setup: epoch 160 is already resident (another test built it): pick an unused epoch")
	}
	var done atomic.Bool
	worstCh := make(chan time.Duration, 1)
	go func() {
		var w time.Duration
		for !done.Load() {
			t0 := time.Now()
			_ = c.Tip()
			_ = c.Height()
			w = max(w, time.Since(t0))
			time.Sleep(5 * time.Millisecond)
		}
		worstCh <- w
	}()
	t0 := time.Now()
	err := c.ProcessBlock(fake)
	total := time.Since(t0)
	done.Store(true)
	worst := <-worstCh
	t.Logf("fake epoch 160: ProcessBlock %v (cache build outside the lock), worst chain-read latency meanwhile %v, err=%v",
		total, worst, err)
	if err == nil || chain.BanScore(err) < 100 {
		t.Fatalf("fake block: want a ban-100 rejection, got %v (score %d)", err, chain.BanScore(err))
	}
	if worst > 500*time.Millisecond {
		t.Fatalf("the chain lock was held during the build: chain reads waited %v", worst)
	}
	if s := c.LightStats(); s.BestChainBuilds != 1 || s.BadPowAfterBuild != 1 {
		t.Fatalf("stats after fake 1: %+v", s)
	}
	// Fakes 2..4 (sent within seconds) take the remaining best-chain tokens; fake 5 is deferred at once, with no
	// build and no ban. A sustained attacker gets one build per LightBestBuildInterval, outside the chain lock.
	for i := 2; i <= chain.LightBestBuildBurst; i++ {
		if err := c.ProcessBlock(fakeKawpowBlock(t, c, clk, 160+i, 1)); chain.BanScore(err) < 100 {
			t.Fatalf("fake %d: %v", i, err)
		}
	}
	builds := pow.LightContextBuilds()
	t1 := time.Now()
	err = c.ProcessBlock(fakeKawpowBlock(t, c, clk, 170, 1))
	d := time.Since(t1)
	t.Logf("fake beyond the budget: %v in %v", err, d)
	if !errors.Is(err, chain.ErrLightDeferred) || chain.BanScore(err) != 0 {
		t.Fatalf("over budget: want ErrLightDeferred (score 0), got %v", err)
	}
	if pow.LightContextBuilds() != builds {
		t.Fatal("a deferred block built a light cache")
	}
	if s := c.LightStats(); s.Deferred != 1 || s.BestTokens != 0 {
		t.Fatalf("stats: %+v", s)
	}
	// An honest kawpow block whose epoch is resident is not affected by the spent budget.
	clk.Advance(testutil.BlockStep)
	tpl, err := mining.NewTemplate(c, nil, types.AlgoKawPow, true, testutil.OpScript)
	if err != nil {
		t.Fatal(err)
	}
	x, err := mining.FakeParentAuxPow(tpl.Block.Hash(), types.AlgoKawPow, tpl.Target, "RVN", 1, 1<<22)
	if err != nil {
		t.Fatal(err)
	}
	tpl.Block.AuxPow = x
	if err := c.ProcessBlock(tpl.Block); err != nil {
		t.Fatalf("honest kawpow block at a resident epoch: %v", err)
	}
	// Tokens come back with time; the deferred fake is retried (built once, rejected, logged).
	clk.Advance(chain.LightBestBuildInterval + 1)
	c.RetryDeferredRandomX()
	if s := c.LightStats(); s.Deferred != 0 || s.BadPowAfterBuild != chain.LightBestBuildBurst+1 {
		t.Fatalf("after retry: %+v", s)
	}
}
