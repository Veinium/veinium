package consensus

import (
	"sync"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow/randomx"
)

// RandomXBackend is the RandomX light-mode verifier used for Monero parents (SPEC §3.3): the hash, and the state of
// the seed caches that the node's DoS policy (pow/randomx/DESIGN.md rule B) reads before any RandomX work.
// Production uses pow/randomx. Tests replace it with SetRandomXBackendForTesting so they never allocate 256 MiB
// caches; a backend is a pure function of (key, input) plus cache bookkeeping, so it cannot change which blocks are
// valid as long as Hash is RandomX.
type RandomXBackend interface {
	Hash(key, input []byte) [32]byte
	HasCache(key []byte) bool
	CacheBuilds() int64
}

type realRandomX struct{}

func (realRandomX) Hash(key, input []byte) [32]byte { return randomx.Hash(key, input) }
func (realRandomX) HasCache(key []byte) bool        { return randomx.HasCache(key) }
func (realRandomX) CacheBuilds() int64              { return randomx.CacheBuilds() }

var (
	rxMu      sync.RWMutex
	rxBackend RandomXBackend = realRandomX{}
)

func randomXBackend() RandomXBackend {
	rxMu.RLock()
	defer rxMu.RUnlock()
	return rxBackend
}

// RandomXHasCache reports whether the light cache of seed is resident (verifying a parent with this seed key does
// not build a 256 MiB cache).
func RandomXHasCache(seed types.Hash) bool { return randomXBackend().HasCache(seed[:]) }

// RandomXCacheBuilds is the number of RandomX light caches built by this process (monitoring, DoS policy).
func RandomXCacheBuilds() int64 { return randomXBackend().CacheBuilds() }

// MoneroSeedKey returns the RandomX seed key of a Monero-parent AuxPoW (no RandomX work).
func MoneroSeedKey(aux *types.AuxPow) (types.Hash, error) {
	seed, _, _, err := MoneroAuxParts(aux)
	return seed, err
}

// SetRandomXBackendForTesting installs b (nil restores pow/randomx) and returns a function restoring the previous
// backend. Tests only: production code never calls it.
func SetRandomXBackendForTesting(b RandomXBackend) (restore func()) {
	rxMu.Lock()
	defer rxMu.Unlock()
	old := rxBackend
	if b == nil {
		b = realRandomX{}
	}
	rxBackend = b
	return func() {
		rxMu.Lock()
		rxBackend = old
		rxMu.Unlock()
	}
}
