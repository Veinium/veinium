package pow

import (
	"encoding/binary"
	"math/big"

	"github.com/Veinium/veinium/core/types"
)

// Light-context admission helpers for the node's DoS policy (node/chain/lightctx_policy.go). KAWPOW and FiroPoW
// verify a header against an epoch light cache (11 s or more to build for a Ravencoin-era epoch). The cheap
// final-hash check in Verify runs first, but it uses the mix hash the header supplies: a made-up header passes it
// for the price of keccak hashing alone, then forces the build. These helpers let the node see, without any
// hashing, whether verifying a header needs a build, and do that build outside its chain lock.

// lightCtxFor returns the LRU and epoch a 124-byte kawpow/firopow header is verified with. ok is false for other
// algos, other lengths and out-of-range epochs/heights (Verify rejects those before any build).
func lightCtxFor(algo int, header []byte) (lru *ctxLRU, epoch int, ok bool) {
	if len(header) != KawPowHeaderLen {
		return nil, 0, false
	}
	height := binary.LittleEndian.Uint32(header[80:84])
	switch algo {
	case types.AlgoKawPow:
		e := int(height / kawpowEpochLength)
		if e > KawPowMaxEpoch {
			return nil, 0, false
		}
		return ctxCache, e, true
	case types.AlgoFiroPow:
		if height > FiroPowMaxHeight {
			return nil, 0, false
		}
		return firoCtxCache, FiroPowEpoch(height), true
	}
	return nil, 0, false
}

// LightContextNeeded reports whether verifying header (algo kawpow or firopow) would build a light cache now, and
// the epoch concerned. It does no hashing and changes no state.
func LightContextNeeded(algo int, header []byte) (epoch int, needed bool) {
	lru, e, ok := lightCtxFor(algo, header)
	if !ok {
		return 0, false
	}
	return e, !lru.resident(e)
}

// BuildLightContext builds (or reuses) the light cache that verifies header. Callers run it outside their locks.
func BuildLightContext(algo int, header []byte) {
	if lru, e, ok := lightCtxFor(algo, header); ok {
		lru.get(e)
	}
}

// PinLightEpochs keeps the contexts of these epochs resident for algo (kawpow or firopow): blocks naming other
// epochs can no longer evict them. Replaces the previous pinned set; at most maxPinnedEpochs are kept.
func PinLightEpochs(algo int, epochs []int) {
	switch algo {
	case types.AlgoKawPow:
		ctxCache.pin(epochs)
	case types.AlgoFiroPow:
		firoCtxCache.pin(epochs)
	}
}

// LightEpochOf returns the epoch a kawpow/firopow parent at height is verified with (-1 for other algos).
func LightEpochOf(algo int, height uint32) int {
	switch algo {
	case types.AlgoKawPow:
		return int(height / kawpowEpochLength)
	case types.AlgoFiroPow:
		return FiroPowEpoch(height)
	}
	return -1
}

// LightContextBuilds returns the number of light caches built by this process (kawpow + firopow).
func LightContextBuilds() int64 { return ctxCache.builds.Load() + firoCtxCache.builds.Load() }

// CheapPowOK runs only the cheap stage of Verify for kawpow/firopow (the final hash from the supplied mix): false
// means Verify rejects header before any light-cache work. Other algos report true.
func CheapPowOK(algo int, header []byte, target *big.Int) bool {
	if algo != types.AlgoKawPow && algo != types.AlgoFiroPow {
		return true
	}
	if target == nil || target.Sign() < 0 {
		return false
	}
	f := KawPowFinalNoVerify
	if algo == types.AlgoFiroPow {
		f = FiroPowFinalNoVerify
	}
	final, err := f(header)
	return err == nil && HashToBig(final).Cmp(target) <= 0
}
