package consensus

import (
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow/randomx"
)

// cachedHasher is the optional RandomXBackend method that hashes only when the seed cache is resident.
type cachedHasher interface {
	HashIfCached(key, input []byte) ([32]byte, bool)
}

func (realRandomX) HashIfCached(key, input []byte) ([32]byte, bool) {
	return randomx.HashIfCached(key, input)
}

// PrewarmRandomXPow computes the RandomX parent hash of a randomx AuxPoW header and stores it in the same memo
// that CheckPow reads (auxpow_cache.go), so the later check under the node's chain lock is a lookup. It is not a
// validation step and changes no verdict: the memo holds a pure function of the proof, and every rule still runs
// in AcceptHeader / CheckBlockSanity. It never builds a seed cache: with the key's cache not resident it does
// nothing (the node's seed-key admission policy keeps deciding those builds, under the lock).
//
// hashed reports that a parent hash is now memoized; meets that it meets the block's target. Malformed proofs, bad
// links and bad bits return (false, false) without any RandomX work.
func PrewarmRandomXPow(h *types.Header, aux *types.AuxPow, p *Params) (hashed, meets bool) {
	if h.Algo() != types.AlgoRandomX || !h.IsAuxPow() || aux == nil {
		return false, false
	}
	if CheckAuxPowLink(h, aux, p) != nil {
		return false, false
	}
	target, err := targetForAlgo(h.Bits, h.Algo(), p)
	if err != nil {
		return false, false
	}
	seed, hb, _, _, err := moneroParse(aux)
	if err != nil {
		return false, false
	}
	k := powMemoKey(aux, h.Algo())
	k[0] ^= 0x80 // cachedHash's key space
	if v, ok := expensivePow.get(k); ok {
		return true, randomx.MeetsTarget(v, target)
	}
	be := randomXBackend()
	var r [32]byte
	if ch, ok := be.(cachedHasher); ok {
		if r, ok = ch.HashIfCached(seed[:], hb); !ok {
			return false, false
		}
	} else {
		if !be.HasCache(seed[:]) {
			return false, false
		}
		r = be.Hash(seed[:], hb)
	}
	v := types.Hash(r)
	expensivePow.put(k, v)
	return true, randomx.MeetsTarget(v, target)
}
