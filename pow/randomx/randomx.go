package randomx

import (
	"bytes"
	"runtime"
	"sync"
	"sync/atomic"
)

// cache is a RandomX light-mode cache: 256 MiB Argon2d memory plus the 8 SuperscalarHash programs.
type cache struct {
	key   []byte
	mem   []uint64 // cacheSize/8 words
	progs [cacheAccesses]ssProgram
}

// newCache builds the cache for key (tevador randomx_init_cache). ~256 MiB, CPU-bound for about a second.
func newCache(key []byte) *cache {
	c := &cache{key: bytes.Clone(key), mem: make([]uint64, cacheSize/8)}
	argon2dFill(c.mem, key, []byte(argonSalt), argonIterations, argonMemoryBlocks)
	gen := newBlakeGenerator(key, 0)
	for i := range c.progs {
		c.progs[i] = generateSuperscalar(gen)
	}
	return c
}

// initDatasetItem computes dataset item itemNumber from the cache (tevador initDatasetItem).
func (c *cache) initDatasetItem(rl *[8]uint64, itemNumber uint64) {
	registerValue := itemNumber
	rl[0] = (itemNumber + 1) * superscalarConst[0]
	for i := 1; i < 8; i++ {
		rl[i] = rl[0] ^ superscalarConst[i]
	}
	for i := range c.progs {
		base := (registerValue & cacheMask) * (cacheLineSize / 8)
		mix := c.mem[base : base+8 : base+8]
		p := &c.progs[i]
		p.execute(rl)
		for q := range 8 {
			rl[q] ^= mix[q]
		}
		registerValue = rl[p.addressReg]
	}
}

// MaxCaches is the number of light caches kept (LRU by key). Each costs 256 MiB.
const MaxCaches = 2

var (
	cacheMu     sync.Mutex // guards caches
	caches      []*cache   // most recently used first, len <= maxCaches
	maxCaches   = MaxCaches
	buildMu     sync.Mutex // only one 256 MiB cache is built at a time
	cacheBuilds atomic.Int64

	vmMu   sync.Mutex
	vmFree []*vmState
	vmSem  = make(chan struct{}, vmPoolSize())
)

func vmPoolSize() int {
	n := runtime.GOMAXPROCS(0)
	return max(1, min(n, 8))
}

// CacheBuilds returns how many 256 MiB caches this process has built (monitoring: each build is a new
// seed key or an evicted one coming back).
func CacheBuilds() int64 { return cacheBuilds.Load() }

// HasCache reports whether the cache for key is resident (Hash(key, ...) will not trigger a build).
func HasCache(key []byte) bool {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	for _, c := range caches {
		if bytes.Equal(c.key, key) {
			return true
		}
	}
	return false
}

func lookupLocked(key []byte) *cache {
	for i, c := range caches {
		if bytes.Equal(c.key, key) {
			copy(caches[1:i+1], caches[:i])
			caches[0] = c
			return c
		}
	}
	return nil
}

func getCache(key []byte) *cache {
	cacheMu.Lock()
	c := lookupLocked(key)
	cacheMu.Unlock()
	if c != nil {
		return c
	}

	buildMu.Lock()
	defer buildMu.Unlock()
	cacheMu.Lock()
	if c = lookupLocked(key); c != nil {
		cacheMu.Unlock()
		return c
	}
	// Evict before allocating so at most maxCaches caches stay referenced by the LRU.
	evicted := false
	for len(caches) >= maxCaches {
		caches[len(caches)-1] = nil
		caches = caches[:len(caches)-1]
		evicted = true
	}
	cacheMu.Unlock()
	if evicted {
		runtime.GC() // return the evicted 256 MiB before allocating the next one (noscan memory, cheap)
	}

	c = newCache(key)
	cacheBuilds.Add(1)

	cacheMu.Lock()
	caches = append(caches, nil)
	copy(caches[1:], caches)
	caches[0] = c
	cacheMu.Unlock()
	return c
}

func getVM() *vmState {
	vmSem <- struct{}{}
	vmMu.Lock()
	defer vmMu.Unlock()
	if n := len(vmFree); n > 0 {
		s := vmFree[n-1]
		vmFree = vmFree[:n-1]
		return s
	}
	return newVMState()
}

func putVM(s *vmState) {
	vmMu.Lock()
	vmFree = append(vmFree, s)
	vmMu.Unlock()
	<-vmSem
}

// Hash returns RandomX v1 (Monero parameters) of input under key, computed in light mode.
//
// A cache miss builds a 256 MiB cache (Argon2d), about 0.5 s of one core on a Ryzen 9950X; at most MaxCaches
// caches are kept (LRU) and builds are serialised. A hash then costs about 0.26 s of one core (light mode,
// pure-Go interpreter; DESIGN.md has the measurements). Safe for concurrent use; at most min(GOMAXPROCS, 8) hashes run at once (2 MiB
// scratchpad each). Callers that verify untrusted keys must bound new keys first (DESIGN.md, DoS).
func Hash(key, input []byte) [HashSize]byte {
	c := getCache(key)
	s := getVM()
	defer putVM(s)
	return s.hash(c, input)
}

// HashIfCached is Hash when the cache of key is resident and never builds one: ok is false on a miss. Callers
// that may run outside the node's seed-key admission policy (node/chain prewarmRandomX) use it so an unknown or
// evicted key costs nothing there.
func HashIfCached(key, input []byte) (h [HashSize]byte, ok bool) {
	cacheMu.Lock()
	c := lookupLocked(key)
	cacheMu.Unlock()
	if c == nil {
		return h, false
	}
	s := getVM()
	defer putVM(s)
	return s.hash(c, input), true
}

// dropCaches empties the LRU (tests).
func dropCaches() {
	cacheMu.Lock()
	clear(caches)
	caches = caches[:0]
	cacheMu.Unlock()
	runtime.GC()
}
