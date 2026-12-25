package chain_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
)

// lockProbe is the fake RandomX backend plus a probe: on each Hash it checks from another goroutine whether the
// chain lock can be taken (OrphanStats takes the read lock), i.e. whether ProcessBlock is hashing under c.mu.
type lockProbe struct {
	*testutil.FakeRandomX
	mu     sync.Mutex
	c      *chain.Chain
	calls  int
	locked int
}

func (l *lockProbe) Hash(key, input []byte) [32]byte {
	l.mu.Lock()
	c := l.c
	l.mu.Unlock()
	if c != nil {
		done := make(chan struct{})
		go func() { c.OrphanStats(); close(done) }()
		held := false
		select {
		case <-done:
		case <-time.After(300 * time.Millisecond):
			held = true
		}
		l.mu.Lock()
		l.calls++
		if held {
			l.locked++
		}
		l.mu.Unlock()
	}
	return l.FakeRandomX.Hash(key, input)
}

func (l *lockProbe) reset() (calls, locked int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	calls, locked = l.calls, l.locked
	l.calls, l.locked = 0, 0
	return
}

// A randomx block whose seed cache is resident is hashed before the chain lock (prewarmRandomX) and exactly once;
// a junk proof is still a full ban and a valid one still connects. An unknown key is never hashed outside the lock
// (its cache build stays under randomXAdmit's budget).
func TestRandomXHashBeforeChainLock(t *testing.T) {
	probe := &lockProbe{FakeRandomX: testutil.NewFakeRandomX()}
	t.Cleanup(consensus.SetRandomXBackendForTesting(probe))
	clk := testutil.NewClock()
	c := testutil.OpenChain(t, t.TempDir(), clk)
	defer c.Close()
	p := c.Params()
	testutil.MineN(t, c, nil, clk, 10, testutil.OpScript)
	clk.Advance(600)
	const h0 = 3_000_000

	// First block of key K1: the cache is built under the lock by the policy, as before.
	r1 := testutil.RandomXBlock(t, p, c.Tip(), testutil.RandomXSpec{Seed: seedKey("K1"), MoneroHeight: h0})
	if err := c.ProcessBlock(r1); err != nil {
		t.Fatal(err)
	}
	probe.mu.Lock()
	probe.c = c
	probe.mu.Unlock()

	// Junk PoW, cached key: one hash, not under the lock; still a full ban.
	clk.Advance(60)
	junk := testutil.RandomXBlock(t, p, c.Tip(), testutil.RandomXSpec{Seed: seedKey("K1"), MoneroHeight: h0, BadPow: true})
	err := c.ProcessBlock(junk)
	if !errors.Is(err, consensus.ErrAuxParentPow) || chain.BanScore(err) != 100 {
		t.Fatalf("junk pow: %v (ban %d)", err, chain.BanScore(err))
	}
	if calls, locked := probe.reset(); calls != 1 || locked != 0 {
		t.Fatalf("junk pow: %d hashes, %d under the chain lock", calls, locked)
	}

	// Valid block, cached key: accepted, hashed once outside the lock.
	good := testutil.RandomXBlock(t, p, c.Tip(), testutil.RandomXSpec{Seed: seedKey("K1"), MoneroHeight: h0, TimeOffset: 1})
	if err := c.ProcessBlock(good); err != nil || c.Tip().Hash != good.Hash() {
		t.Fatalf("valid block: %v", err)
	}
	if calls, locked := probe.reset(); calls != 1 || locked != 0 {
		t.Fatalf("valid block: %d hashes, %d under the chain lock", calls, locked)
	}

	// Re-sent known block: rejected as a duplicate with no RandomX work at all.
	if err := c.ProcessBlock(good); !errors.Is(err, chain.ErrDuplicate) {
		t.Fatalf("duplicate: %v", err)
	}
	if calls, _ := probe.reset(); calls != 0 {
		t.Fatalf("duplicate hashed %d times", calls)
	}

	// Unknown key: nothing is hashed before the lock; the build happens under it, through the policy.
	clk.Advance(60)
	builds := probe.CacheBuilds()
	unk := testutil.RandomXBlock(t, p, c.Tip(), testutil.RandomXSpec{Seed: seedKey("K2"), MoneroHeight: h0})
	if err := c.ProcessBlock(unk); err != nil {
		t.Fatal(err)
	}
	if calls, locked := probe.reset(); calls != 1 || locked != 1 || probe.CacheBuilds() != builds+1 {
		t.Fatalf("unknown key: %d hashes, %d under the lock, builds %d", calls, locked, probe.CacheBuilds()-builds)
	}
}
