package consensus

import (
	"errors"
	"math/big"

	"github.com/Veinium/veinium/core/types"
)

var (
	bigOne    = big.NewInt(1)
	oneLsh256 = new(big.Int).Lsh(bigOne, 256)
)

// CompactToBig decodes Bitcoin "nBits" compact form (mantissa 23 bits, sign bit 0x00800000, exponent 8 bits).
func CompactToBig(c uint32) *big.Int {
	mant := c & 0x007fffff
	neg := c&0x00800000 != 0
	exp := uint(c >> 24)
	var bn *big.Int
	if exp <= 3 {
		mant >>= 8 * (3 - exp)
		bn = big.NewInt(int64(mant))
	} else {
		bn = big.NewInt(int64(mant))
		bn.Lsh(bn, 8*(exp-3))
	}
	if neg {
		bn.Neg(bn)
	}
	return bn
}

// BigToCompact encodes n in compact form (Bitcoin GetCompact).
func BigToCompact(n *big.Int) uint32 {
	if n.Sign() == 0 {
		return 0
	}
	abs := new(big.Int).Abs(n)
	exp := uint(len(abs.Bytes()))
	var mant uint32
	if exp <= 3 {
		mant = uint32(abs.Uint64())
		mant <<= 8 * (3 - exp)
	} else {
		mant = uint32(new(big.Int).Rsh(abs, 8*(exp-3)).Uint64())
	}
	if mant&0x00800000 != 0 {
		mant >>= 8
		exp++
	}
	c := uint32(exp<<24) | mant
	if n.Sign() < 0 {
		c |= 0x00800000
	}
	return c
}

// TargetFromBits decodes bits and rejects negative, zero and overflowing targets (Bitcoin CheckProofOfWork rules).
func TargetFromBits(bits uint32) (*big.Int, error) {
	mant := bits & 0x007fffff
	exp := bits >> 24
	if bits&0x00800000 != 0 && mant != 0 {
		return nil, errors.New("bits: negative target")
	}
	if mant != 0 && (exp > 34 || (mant > 0xff && exp > 33) || (mant > 0xffff && exp > 32)) {
		return nil, errors.New("bits: target overflow")
	}
	t := CompactToBig(bits)
	if t.Sign() <= 0 {
		return nil, errors.New("bits: zero target")
	}
	return t, nil
}

// Work returns the expected number of hashes for bits: 2^256 / (target+1). 0 for an invalid target.
func Work(bits uint32) *big.Int {
	t, err := TargetFromBits(bits)
	if err != nil {
		return new(big.Int)
	}
	return workFromTarget(t)
}

func workFromTarget(t *big.Int) *big.Int {
	d := new(big.Int).Add(t, bigOne)
	return d.Div(oneLsh256, d)
}

// HashToBig interprets a hash (internal byte order) as a little-endian 256-bit integer.
func HashToBig(h types.Hash) *big.Int {
	var r [32]byte
	for i := 0; i < 32; i++ {
		r[i] = h[31-i]
	}
	return new(big.Int).SetBytes(r[:])
}

// targetForAlgo validates bits for algo: valid, and not easier than the algo's powLimit.
func targetForAlgo(bits uint32, algo int, p *Params) (*big.Int, error) {
	if algo < 0 || algo >= types.NumAlgos {
		return nil, errors.New("pow: unknown algo")
	}
	t, err := TargetFromBits(bits)
	if err != nil {
		return nil, err
	}
	if t.Cmp(p.PowLimit[algo]) > 0 {
		return nil, errors.New("pow: target above powLimit")
	}
	return t, nil
}
