// Package mm holds the merged-mining building blocks used by the Veinium tools (simulator, load tester,
// integration tests): compact-bits helpers, the Namecoin-style multi-chain merkle tree, the parent coinbase
// with its fabe6d6d commitment, parent headers (Bitcoin 80-byte and Ravencoin KawPow 124-byte) and the
// AuxPow builder (SPEC §3). It is deliberately independent of consensus/ so the tools can cross-check it.
package mm

import (
	"math/big"

	"github.com/Veinium/veinium/core/types"
)

// CompactToBig decodes Bitcoin "bits" into a target (negative/overflow encodings yield 0).
func CompactToBig(bits uint32) *big.Int {
	mant := bits & 0x007fffff
	exp := uint(bits >> 24)
	neg := bits&0x00800000 != 0
	var n *big.Int
	if exp <= 3 {
		n = big.NewInt(int64(mant >> (8 * (3 - exp))))
	} else {
		n = new(big.Int).Lsh(big.NewInt(int64(mant)), 8*(exp-3))
	}
	if neg || n.BitLen() > 256 {
		return new(big.Int)
	}
	return n
}

// BigToCompact encodes a target as Bitcoin "bits".
func BigToCompact(n *big.Int) uint32 {
	if n.Sign() <= 0 {
		return 0
	}
	b := n.Bytes()
	exp := uint32(len(b))
	var mant uint32
	if exp <= 3 {
		mant = uint32(new(big.Int).Lsh(n, uint(8*(3-exp))).Uint64())
	} else {
		mant = uint32(new(big.Int).Rsh(n, uint(8*(exp-3))).Uint64())
	}
	if mant&0x00800000 != 0 {
		mant >>= 8
		exp++
	}
	return exp<<24 | mant
}

// HashToBig interprets an internal-order hash as a little-endian 256-bit integer (Bitcoin convention).
func HashToBig(h types.Hash) *big.Int {
	var r [32]byte
	for i := 0; i < 32; i++ {
		r[i] = h[31-i]
	}
	return new(big.Int).SetBytes(r[:])
}

// MeetsTarget reports whether hash <= target.
func MeetsTarget(h types.Hash, target *big.Int) bool {
	return target.Sign() > 0 && HashToBig(h).Cmp(target) <= 0
}

var two256 = new(big.Int).Lsh(big.NewInt(1), 256)

// WorkOf = 2^256 / (target+1) (SPEC §5).
func WorkOf(bits uint32) *big.Int {
	t := CompactToBig(bits)
	if t.Sign() <= 0 {
		return new(big.Int)
	}
	return new(big.Int).Div(two256, new(big.Int).Add(t, big.NewInt(1)))
}

// Difficulty relative to a reference limit (limit/target), as a float for reporting.
func Difficulty(bits uint32, limit *big.Int) float64 {
	t := CompactToBig(bits)
	if t.Sign() <= 0 || limit == nil || limit.Sign() <= 0 {
		return 0
	}
	f, _ := new(big.Rat).SetFrac(limit, t).Float64()
	return f
}
