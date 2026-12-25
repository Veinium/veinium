package chain

import (
	"errors"
	"sync"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow"
)

// KAWPOW / FiroPoW light-cache DoS policy (node policy, not consensus; audit 2026-12-21, finding A1).
//
// A kawpow (or firopow) parent is verified against the light cache of its epoch: 11 s of CPU or more to build for
// a Ravencoin-era epoch, and the parent epoch is free in consensus (Params.KawPowFreeEpochHeight). The cheap
// final-hash stage of the PoW check uses the mix hash the header supplies, so a made-up header passes it for the
// price of keccak hashing alone (about 1/1000 of real KAWPOW work) and then forced the build, with the chain lock
// held: every fake froze the node for the whole build, and fakes evicted the caches the main chain uses. Rules:
//
//  1. Cache resident: verify at once (the common case).
//  2. A block is considered only after every cheaper check passes (header rules, AuxPoW rules, AuxPoW link, cheap
//     final hash against the Veinium target): malformed blocks are rejected by AcceptHeader with no build.
//  3. The build never runs under the chain lock. processBlock queues a build request and returns
//     errLightBuild; ProcessBlock (and RetryDeferredRandomX) builds outside the lock, one build at a time, then
//     processes the block again in the same call, so the relaying peer still gets the verdict.
//  4. Unknown epoch on a block extending the best chain (tip or best header): a token from the best-chain bucket
//     (LightBestBuildBurst, refilled one per LightBestBuildInterval). Elsewhere: a token from the side-branch bucket
//     (LightSideBuildBurst, one per LightSideBuildInterval). Without a token the block is deferred (no work, no
//     relay, ban score 0) in a bounded queue and retried when a token is available. The fakes extend the tip too,
//     so the best-chain case is bounded as well: at most one build per LightBestBuildInterval on average.
//  5. A block whose PoW fails after its cache was built costs the relaying peer a full ban (100 = 24 h): the
//     header rejection after the build goes back to the same caller.
//  6. The epochs of the last kawpow/firopow blocks of the main chain are pinned in the pow LRU, so blocks naming
//     other epochs cannot evict them.
const (
	LightBestBuildInterval = 60 // seconds: one best-chain light-cache build per minute ...
	LightBestBuildBurst    = 4  // ... with a burst of 4 (a node syncing history meets a new epoch every few days)
	LightSideBuildInterval = 10 * 60
	LightSideBuildBurst    = 2
	LightDeferredTTL       = 3600
	maxLightDeferred       = 16
	lightPinLookback       = 120 // main-chain blocks of the algo whose epochs are pinned
)

// ErrLightDeferred: a kawpow/firopow block needs a light cache while the build budget is spent. It is queued
// (no light-cache work, ban score 0) and retried later.
var ErrLightDeferred = errors.New("kawpow: block needing a light-cache build deferred (cache build rate limit)")

// errLightBuild: processBlock (chain lock held) wants a light cache built before it can verify the block. Internal:
// ProcessBlock builds it outside the lock and processes the block again; callers never see it.
var errLightBuild = errors.New("kawpow: light-cache build requested")

// LightStats is the policy's monitoring view (getmininginfo "lightcache").
type LightStats struct {
	CacheBuilds      int64 `json:"cachebuilds"`      // kawpow + firopow light caches built by this process
	BestChainBuilds  int64 `json:"bestchainbuilds"`  // builds admitted for blocks extending the best chain
	SideBranchBuilds int64 `json:"sidebranchbuilds"` // builds admitted for side-branch blocks
	Deferred         int   `json:"deferred"`         // blocks waiting for a token
	DeferredTotal    int64 `json:"deferredtotal"`
	DeferredDropped  int64 `json:"deferreddropped"`
	BadPowAfterBuild int64 `json:"badpowafterbuild"` // blocks whose PoW failed after a build (peer banned)
	BestTokens       int   `json:"besttokens"`
	SideTokens       int   `json:"sidetokens"`
}

type tokenBucket struct {
	tokens, burst int
	interval      int64
	last          int64 // 0 = not started (full)
}

func (t *tokenBucket) refill(now int64) {
	if t.last == 0 {
		t.tokens, t.last = t.burst, now
		return
	}
	if t.tokens >= t.burst || now <= t.last {
		if t.tokens >= t.burst {
			t.last = now
		}
		return
	}
	k := (now - t.last) / t.interval
	if k <= 0 {
		return
	}
	t.tokens = int(min(int64(t.burst), int64(t.tokens)+k))
	t.last += k * t.interval
	if t.tokens >= t.burst {
		t.last = now
	}
}

func (t *tokenBucket) take(now int64) bool {
	t.refill(now)
	if t.tokens <= 0 {
		return false
	}
	t.tokens--
	return true
}

type lightReq struct {
	b      *types.Block
	algo   int
	parent []byte
}

type lightPolicy struct {
	best, side tokenBucket
	deferred   []deferredBlock
	reqs       []lightReq // build requests made under the chain lock, served by runLightBuilds
	admitted   map[types.Hash]bool
	pressure   int64 // clock of the last block deferred or dropped unverified (finality hold, finality_hold.go)
	stats      LightStats
	buildMu    sync.Mutex // one build at a time (not the chain lock)
}

func newLightPolicy() lightPolicy {
	return lightPolicy{
		best:     tokenBucket{burst: LightBestBuildBurst, interval: LightBestBuildInterval},
		side:     tokenBucket{burst: LightSideBuildBurst, interval: LightSideBuildInterval},
		admitted: map[types.Hash]bool{},
	}
}

func (l *lightPolicy) expire(now int64) {
	kept := l.deferred[:0]
	for _, d := range l.deferred {
		if now-d.at > LightDeferredTTL {
			l.stats.DeferredDropped++
			l.pressure = max(l.pressure, now)
			continue
		}
		kept = append(kept, d)
	}
	clear(l.deferred[len(kept):])
	l.deferred = kept
}

func (l *lightPolicy) push(b *types.Block, hash types.Hash, now int64) {
	l.expire(now)
	l.pressure = max(l.pressure, now)
	for _, d := range l.deferred {
		if d.hash == hash {
			return
		}
	}
	if len(l.deferred) >= maxLightDeferred {
		l.deferred[0] = deferredBlock{}
		l.deferred = l.deferred[1:]
		l.stats.DeferredDropped++
	}
	l.deferred = append(l.deferred, deferredBlock{b: b, hash: hash, at: now})
	l.stats.DeferredTotal++
}

// lightAdmit applies the policy to b (c.mu held), after randomXAdmit and before AcceptHeader. nil: verify now
// (cache resident, not a light-cache algo, or rejected by a cheaper rule). errLightBuild: a build was requested.
// ErrLightDeferred: no token.
func (c *Chain) lightAdmit(b *types.Block, prev *consensus.BlockIndex, now int64) error {
	h := &b.Header
	algo, parent, ok := consensus.LightPowParent(h, b.AuxPow, c.p)
	if !ok {
		return nil
	}
	if _, needed := pow.LightContextNeeded(algo, parent); !needed {
		return nil
	}
	if consensus.CheckHeaderContextual(h, prev, c.p, now) != nil ||
		consensus.CheckAuxContextual(h, b.AuxPow, prev, c.p) != nil {
		return nil // AcceptHeader rejects it before any PoW work
	}
	hash := b.Hash()
	if c.lp.admitted[hash] {
		// Built for this block and evicted since (another epoch pushed it out): build again, no new token.
		c.lp.reqs = append(c.lp.reqs, lightReq{b: b, algo: algo, parent: parent})
		return errLightBuild
	}
	bucket, counter := &c.lp.side, &c.lp.stats.SideBranchBuilds
	if prev == c.tip() || prev == c.cc.BestHeader() {
		bucket, counter = &c.lp.best, &c.lp.stats.BestChainBuilds
	}
	if !bucket.take(now) {
		c.lp.push(b, hash, now)
		return ErrLightDeferred
	}
	*counter++
	c.lp.admitted[hash] = true
	c.lp.reqs = append(c.lp.reqs, lightReq{b: b, algo: algo, parent: parent})
	return errLightBuild
}

// runLightBuilds serves the build requests queued under the chain lock: it builds the caches WITHOUT the chain
// lock, then processes the requesting blocks again under it. It returns the verdict for first (the block of the
// calling ProcessBlock, nil if none) and whether first was served. Called with c.mu NOT held.
func (c *Chain) runLightBuilds(first types.Hash) (err error, served bool) {
	for round := 0; round < 4; round++ {
		c.mu.Lock()
		reqs := c.lp.reqs
		c.lp.reqs = nil
		c.mu.Unlock()
		if len(reqs) == 0 {
			return err, served
		}
		c.lp.buildMu.Lock()
		for _, r := range reqs {
			pow.BuildLightContext(r.algo, r.parent)
		}
		c.lp.buildMu.Unlock()
		c.mu.Lock()
		for _, r := range reqs {
			hash := r.b.Hash()
			e := c.processBlock(r.b)
			switch {
			case e == nil:
				c.processOrphans(hash)
			case errors.Is(e, errLightBuild):
				// evicted again before we got the lock back: next round
			case errors.Is(e, ErrDuplicate), errors.Is(e, ErrLightDeferred), errors.Is(e, ErrRandomXDeferred):
			default:
				if errors.Is(e, consensus.ErrAuxParentPow) || errors.Is(e, pow.ErrMixMismatch) {
					c.lp.stats.BadPowAfterBuild++
				}
				if hash != first {
					c.Log.Printf("chain: block %s rejected after a light-cache build: %v", hash, e)
				}
			}
			if !errors.Is(e, errLightBuild) {
				delete(c.lp.admitted, hash)
			}
			if hash == first && !errors.Is(e, errLightBuild) {
				err, served = e, true
			}
		}
		c.maybeSnapshot()
		evs := c.pending
		c.pending = nil
		c.mu.Unlock()
		c.dispatch(evs)
	}
	// Still evicted after every round (several epochs competing): keep the blocks for a later retry.
	c.mu.Lock()
	now := c.Now()
	for _, r := range c.lp.reqs {
		hash := r.b.Hash()
		delete(c.lp.admitted, hash)
		c.lp.push(r.b, hash, now)
	}
	c.lp.reqs = nil
	c.mu.Unlock()
	return err, served
}

// retryDeferredLightLocked processes deferred light-cache blocks while tokens are available (c.mu held). Builds
// they request are served by the caller's runLightBuilds.
func (c *Chain) retryDeferredLightLocked() {
	now := c.Now()
	c.lp.expire(now)
	queue := c.lp.deferred
	c.lp.deferred = nil // each block is tried once per call; one deferred again is pushed back by lightAdmit
	for i, d := range queue {
		c.lp.best.refill(now)
		c.lp.side.refill(now)
		if c.lp.best.tokens <= 0 && c.lp.side.tokens <= 0 {
			c.lp.deferred = append(c.lp.deferred, queue[i:]...)
			return
		}
		err := c.processBlock(d.b)
		switch {
		case err == nil:
			c.processOrphans(d.hash)
		case errors.Is(err, errLightBuild), errors.Is(err, ErrLightDeferred), errors.Is(err, ErrDuplicate),
			errors.Is(err, ErrRandomXDeferred):
		default:
			c.Log.Printf("chain: deferred light-cache block %s rejected: %v", d.hash, err)
		}
	}
}

// updateLightPins pins the epochs of the last lightPinLookback main-chain kawpow and firopow blocks (most recent
// first) in the pow LRU (c.mu held).
func (c *Chain) updateLightPins() {
	for _, algo := range []int{types.AlgoKawPow, types.AlgoFiroPow} {
		var epochs []int
		seen := map[int]bool{}
		n := 0
		for x := c.tip().LastOfAlgo(algo); x != nil && n < lightPinLookback; x = prevOfAlgo(x, algo) {
			n++
			if !x.HasAuxPow || x.ParentHeight < 0 {
				continue
			}
			e := pow.LightEpochOf(algo, uint32(x.ParentHeight))
			if e >= 0 && !seen[e] {
				seen[e] = true
				epochs = append(epochs, e)
			}
		}
		pow.PinLightEpochs(algo, epochs)
	}
}

// LightStats returns the policy counters.
func (c *Chain) LightStats() LightStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.Now()
	c.lp.best.refill(now)
	c.lp.side.refill(now)
	s := c.lp.stats
	s.CacheBuilds = pow.LightContextBuilds()
	s.Deferred = len(c.lp.deferred)
	s.BestTokens, s.SideTokens = c.lp.best.tokens, c.lp.side.tokens
	return s
}

func prevOfAlgo(x *consensus.BlockIndex, algo int) *consensus.BlockIndex {
	if x.Parent == nil {
		return nil
	}
	return x.Parent.LastOfAlgo(algo)
}
