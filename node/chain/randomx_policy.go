package chain

import (
	"errors"
	"fmt"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
)

// RandomX node DoS policy (pow/randomx/DESIGN.md "rule B"; node policy, not consensus).
//
// A RandomX parent cannot be verified before its seed key's 256 MiB light cache exists (~0.5 s of CPU to build),
// and a Veinium node cannot tell a real Monero seed key from a junk one. Consensus leaves the key free (from
// Params.RandomXFreeKeyHeight; the retired rule A let a made-up key lock real Monero parents out), so this policy is
// what bounds how often a peer can make the node build a cache:
//
//  1. Seed cache resident: verify at once.
//  2. Unknown key on a block that extends the best chain (active tip or best header): a second global token bucket
//     allows RandomXBestBuildBurst builds, refilled one per RandomXBestBuildInterval (one per
//     RandomXBestBuildIntervalSync while the node is catching up, where it meets one new key per Monero epoch). The
//     honest case is about one new key per 68 h. Without a token the block is deferred like a side-branch one.
//     Before this bucket such builds were unlimited: a peer paying no work could force one per source address.
//  3. Unknown key on a side branch: a global token bucket allows RandomXSideBuildBurst builds, refilled one per
//     RandomXSideBuildInterval. Without a token the block is deferred (no RandomX work, no relay, no ban) in a small
//     bounded queue, retried when a token is available (RetryDeferredRandomX) and dropped after RandomXDeferredTTL.
//  4. A block whose RandomX PoW fails after its cache was built costs the relaying peer a full ban (100 = 24 h).
//  5. The p2p layer adds +50 misbehaviour to a peer offering more than one unknown key per hour (ClassifyRandomX).
//
// Only the cheap checks (bits, time, MaxConsecutive, seed-epoch rule, AuxPoW structure and commitment) are run
// before a block may take a token, so malformed blocks never consume one.

// Policy constants (seconds for durations: the chain clock is Chain.Now, unix seconds).
const (
	RandomXSideBuildInterval = 10 * 60 // one side-branch cache build per 10 min ...
	RandomXSideBuildBurst    = 2       // ... with a burst of 2
	RandomXDeferredTTL       = 3600    // deferred side-branch blocks are dropped after 1 h
	maxRandomXDeferred       = 8       // bounded queue (blocks are <= MaxBlockSize)

	RandomXBestBuildBurst        = 4  // best-chain cache builds allowed at once ...
	RandomXBestBuildInterval     = 60 // ... refilled one per minute when the node is in step with the network
	RandomXBestBuildIntervalSync = 2  // ... and one per 2 s during initial download (a build costs ~0.5 s of CPU)
)

// ErrRandomXDeferred: a randomx block with an unknown seed key arrived while the cache-build budget
// was spent. It is queued (no RandomX work, ban score 0) and retried later.
var ErrRandomXDeferred = errors.New("randomx: side-branch block with an unknown seed key deferred (cache build rate limit)")

// RandomXClass classifies a block for the policy without doing any RandomX work.
type RandomXClass int

const (
	// RandomXNone: not a randomx AuxPoW block, malformed proof, or unknown parent (orphan; no work is done).
	RandomXNone RandomXClass = iota
	// RandomXCached: the seed key's light cache is resident.
	RandomXCached
	// RandomXBestChain: unknown key on a block extending the best chain (built without restriction).
	RandomXBestChain
	// RandomXSideBranch: unknown key on a side branch (rate limited).
	RandomXSideBranch
)

func (c RandomXClass) String() string {
	return [...]string{"none", "cached", "best-chain", "side-branch"}[c]
}

// RandomXStats is the policy's monitoring view (getmininginfo "randomx").
type RandomXStats struct {
	CacheBuilds      int64 `json:"cachebuilds"`      // light caches built by this process (all paths)
	BestChainBuilds  int64 `json:"bestchainbuilds"`  // unknown keys admitted because they extend the best chain
	SideBranchBuilds int64 `json:"sidebranchbuilds"` // unknown keys admitted with a token
	Deferred         int   `json:"deferred"`         // side-branch blocks waiting for a token
	DeferredTotal    int64 `json:"deferredtotal"`    // blocks ever deferred
	DeferredDropped  int64 `json:"deferreddropped"`  // deferred blocks dropped (expired or queue full)
	BadPowAfterBuild int64 `json:"badpowafterbuild"` // blocks whose PoW failed after a cache build (peer banned)
	Tokens           int   `json:"tokens"`           // side-branch builds available now
	BestChainTokens  int   `json:"bestchaintokens"`  // best-chain builds available now
}

type deferredBlock struct {
	b    *types.Block
	hash types.Hash
	at   int64
}

type rxPolicy struct {
	tokens     int
	lastRefill int64 // unix seconds; 0 = not started (full bucket)
	deferred   []deferredBlock
	pressure   int64 // clock of the last block deferred or dropped unverified (finality hold, finality_hold.go)
	stats      RandomXStats
	best       rxBucket // best-chain builds
}

// rxBucket is a token bucket in unix seconds (integer arithmetic, no drift). The zero value is a full bucket.
type rxBucket struct {
	tokens  int
	last    int64
	started bool
}

func (b *rxBucket) refill(now, interval int64, burst int) {
	if !b.started {
		b.tokens, b.last, b.started = burst, now, true
		return
	}
	if b.tokens >= burst || now <= b.last {
		if b.tokens >= burst {
			b.last = now
		}
		return
	}
	if k := (now - b.last) / interval; k > 0 {
		b.tokens = int(min(int64(burst), int64(b.tokens)+k))
		b.last += k * interval
		if b.tokens >= burst {
			b.last = now
		}
	}
}

func (b *rxBucket) take(now, interval int64, burst int) bool {
	b.refill(now, interval, burst)
	if b.tokens <= 0 {
		return false
	}
	b.tokens--
	return true
}

// bestInterval is the refill interval of the best-chain bucket (c.mu held).
func (c *Chain) bestInterval(now int64) int64 {
	if int64(c.tip().Header.Time) < now-24*3600 {
		return RandomXBestBuildIntervalSync
	}
	return RandomXBestBuildInterval
}

// refill adds the tokens earned since lastRefill (integer arithmetic, no drift).
func (r *rxPolicy) refill(now int64) {
	if r.lastRefill == 0 {
		r.tokens, r.lastRefill = RandomXSideBuildBurst, now
		return
	}
	if r.tokens >= RandomXSideBuildBurst {
		r.lastRefill = now
		return
	}
	if now <= r.lastRefill {
		return
	}
	k := (now - r.lastRefill) / RandomXSideBuildInterval
	if k <= 0 {
		return
	}
	r.tokens = int(min(int64(RandomXSideBuildBurst), int64(r.tokens)+k))
	r.lastRefill += k * RandomXSideBuildInterval
	if r.tokens >= RandomXSideBuildBurst {
		r.lastRefill = now
	}
}

func (r *rxPolicy) take(now int64) bool {
	r.refill(now)
	if r.tokens <= 0 {
		return false
	}
	r.tokens--
	return true
}

func (r *rxPolicy) expire(now int64) {
	kept := r.deferred[:0]
	for _, d := range r.deferred {
		if now-d.at > RandomXDeferredTTL {
			r.stats.DeferredDropped++
			r.pressure = max(r.pressure, now)
			continue
		}
		kept = append(kept, d)
	}
	clear(r.deferred[len(kept):])
	r.deferred = kept
}

func (r *rxPolicy) push(b *types.Block, hash types.Hash, now int64) {
	r.expire(now)
	r.pressure = max(r.pressure, now)
	for _, d := range r.deferred {
		if d.hash == hash {
			return
		}
	}
	if len(r.deferred) >= maxRandomXDeferred {
		r.deferred[0] = deferredBlock{}
		r.deferred = r.deferred[1:]
		r.stats.DeferredDropped++
	}
	r.deferred = append(r.deferred, deferredBlock{b: b, hash: hash, at: now})
	r.stats.DeferredTotal++
}

// ClassifyRandomX returns the seed key of a randomx AuxPoW block and its class under the DoS policy. It does no
// RandomX work and does not change any state.
func (c *Chain) ClassifyRandomX(b *types.Block) (types.Hash, RandomXClass) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.classifyRandomXLocked(b)
}

func (c *Chain) classifyRandomXLocked(b *types.Block) (types.Hash, RandomXClass) {
	h := &b.Header
	if h.Algo() != types.AlgoRandomX || !h.IsAuxPow() || b.AuxPow == nil {
		return types.Hash{}, RandomXNone
	}
	seed, err := consensus.MoneroSeedKey(b.AuxPow)
	if err != nil {
		return types.Hash{}, RandomXNone
	}
	if consensus.RandomXHasCache(seed) {
		return seed, RandomXCached
	}
	if idx := c.cc.Get(b.Hash()); idx != nil && (idx.HaveData() || idx.IsInvalid()) {
		return seed, RandomXNone // duplicate / known invalid: rejected before any PoW work
	}
	prev := c.cc.Get(h.PrevBlock)
	if prev == nil || prev.IsInvalid() {
		return seed, RandomXNone
	}
	if prev == c.tip() || prev == c.cc.BestHeader() {
		return seed, RandomXBestChain
	}
	return seed, RandomXSideBranch
}

// randomXAdmit applies the policy to b (c.mu held). built reports that verifying b will build a seed cache.
func (c *Chain) randomXAdmit(b *types.Block, prev *consensus.BlockIndex, now int64) (built bool, err error) {
	_, class := c.classifyRandomXLocked(b)
	if class != RandomXBestChain && class != RandomXSideBranch {
		return false, nil
	}
	// A block failing a cheap rule is rejected by AcceptHeader before any RandomX work: no token, no queue.
	if consensus.CheckHeaderContextual(&b.Header, prev, c.p, now) != nil ||
		consensus.CheckAuxContextual(&b.Header, b.AuxPow, prev, c.p) != nil ||
		consensus.CheckAuxPowLink(&b.Header, b.AuxPow, c.p) != nil {
		return false, nil
	}
	if class == RandomXBestChain {
		if c.rx.best.take(now, c.bestInterval(now), RandomXBestBuildBurst) {
			c.rx.stats.BestChainBuilds++
			return true, nil
		}
		c.rx.push(b, b.Hash(), now)
		return false, ErrRandomXDeferred
	}
	if c.rx.take(now) {
		c.rx.stats.SideBranchBuilds++
		return true, nil
	}
	c.rx.push(b, b.Hash(), now)
	return false, ErrRandomXDeferred
}

// RetryDeferredRandomX processes deferred side-branch randomx blocks while cache-build tokens are available, and
// drops expired ones. The p2p layer calls it periodically; ProcessBlock calls it too.
func (c *Chain) RetryDeferredRandomX() {
	c.mu.Lock()
	if len(c.rx.deferred) == 0 && len(c.lp.deferred) == 0 {
		c.mu.Unlock()
		return
	}
	if len(c.rx.deferred) > 0 {
		c.retryDeferredLocked()
	}
	if len(c.lp.deferred) > 0 {
		c.retryDeferredLightLocked() // kawpow/firopow light-cache deferrals (lightctx_policy.go)
	}
	c.maybeSnapshot()
	evs := c.pending
	c.pending = nil
	c.mu.Unlock()
	c.dispatch(evs)
	c.runLightBuilds(types.Hash{})
}

func (c *Chain) retryDeferredLocked() {
	now := c.Now()
	c.rx.expire(now)
	for i := 0; i < len(c.rx.deferred); {
		c.rx.refill(now)
		d := c.rx.deferred[i]
		c.rx.best.refill(now, c.bestInterval(now), RandomXBestBuildBurst)
		if _, class := c.classifyRandomXLocked(d.b); (class == RandomXSideBranch && c.rx.tokens <= 0) ||
			(class == RandomXBestChain && c.rx.best.tokens <= 0) {
			i++ // still needs a token: keep it (blocks behind it may have become cheap)
			continue
		}
		c.rx.deferred = append(c.rx.deferred[:i], c.rx.deferred[i+1:]...)
		err := c.processBlock(d.b)
		switch {
		case err == nil:
			c.processOrphans(d.hash)
		case errors.Is(err, ErrRandomXDeferred), errors.Is(err, ErrDuplicate):
		default:
			c.Log.Printf("chain: deferred randomx block %s rejected: %v", d.hash, err)
		}
	}
}

// RandomXStats returns the policy counters.
func (c *Chain) RandomXStats() RandomXStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rx.refill(c.Now())
	s := c.rx.stats
	s.CacheBuilds = consensus.RandomXCacheBuilds()
	s.Deferred = len(c.rx.deferred)
	s.Tokens = c.rx.tokens
	c.rx.best.refill(c.Now(), c.bestInterval(c.Now()), RandomXBestBuildBurst)
	s.BestChainTokens = c.rx.best.tokens
	return s
}

// InitialDownload reports whether the node is still catching up (tip older than 24 h).
func (c *Chain) InitialDownload() bool {
	return int64(c.Tip().Header.Time) < c.Now()-24*3600
}

// randomXPowError turns a header rejection that happened after a cache build into the peer's 24 h ban.
func (c *Chain) randomXPowError(h types.Hash, err error) error {
	c.rx.stats.BadPowAfterBuild++
	return ruleErr(100, fmt.Errorf("block %s header rejected after a RandomX seed cache build: %w", h, err))
}

// RandomXPrewarmSlots bounds the RandomX parent hashes computed before the chain lock (prewarmRandomX), each about
// 0.26 s of one core, so peers sending randomx blocks cannot take every core either.
const RandomXPrewarmSlots = 2

var rxPrewarmSem = make(chan struct{}, RandomXPrewarmSlots)

// prewarmRandomX computes, without c.mu, the RandomX parent hash of a randomx AuxPoW block whose seed cache is
// resident, so processBlock finds it memoized and a junk proof no longer holds the chain lock for a hash. Node
// policy only: no verdict changes (consensus.PrewarmRandomXPow), and no seed cache is ever built here, so unknown
// keys still go through randomXAdmit's budget and deferral under the lock. The cheap rules that reject a block
// before any PoW work today (duplicate, known invalid, orphan, bits/time, AuxPoW contextual) are checked first under
// the read lock, so a block that costs nothing today costs nothing here either.
func (c *Chain) prewarmRandomX(b *types.Block) {
	h := &b.Header
	if h.Algo() != types.AlgoRandomX || !h.IsAuxPow() || b.AuxPow == nil {
		return
	}
	seed, err := consensus.MoneroSeedKey(b.AuxPow)
	if err != nil || !consensus.RandomXHasCache(seed) {
		return
	}
	now := c.Now()
	c.mu.RLock()
	hash := b.Hash()
	_, orphan := c.orphans[hash]
	idx := c.cc.Get(hash)
	prev := c.cc.Get(h.PrevBlock)
	cheap := !orphan && (idx == nil || (!idx.IsInvalid() && !idx.HaveData())) && prev != nil && !prev.IsInvalid() &&
		consensus.CheckHeaderContextual(h, prev, c.p, now) == nil &&
		consensus.CheckAuxContextual(h, b.AuxPow, prev, c.p) == nil
	c.mu.RUnlock()
	if !cheap {
		return
	}
	rxPrewarmSem <- struct{}{}
	defer func() { <-rxPrewarmSem }()
	consensus.PrewarmRandomXPow(h, b.AuxPow, c.p)
}
