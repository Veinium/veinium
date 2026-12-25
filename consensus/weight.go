package consensus

import (
	"math/big"

	"github.com/Veinium/veinium/core/types"
)

// BlockWeight is the geometric work of a block with header h on top of prev (SPEC §5, Myriadcoin v2 idea):
//
//	weight = floor( (prod over a in E of w_a)^(1/n) ),  E = algos enabled at the block height (plus the block's own
//	algo), n = |E|, w_own = Work(h.Bits), w_a = Work(NextBits(prev, a)) for every other a in E.
//
// NextBits is the difficulty currently in force for that algo, i.e. its powLimit while it has not produced enough
// blocks (fewer than N+1, or FastStartMinBlocks+1 with FastStartLWMA). Rules and rationale:
//
//   - Disabled algos are excluded from the product and from n: a network with 3 enabled algos weighs exactly like
//     the original 3-algo chain.
//   - Enabled algos without blocks are NOT excluded: they count with their powLimit work. Excluding them would make
//     n = 1 at launch and a single-algo chain would be weighed by its raw work, so the first (or the biggest) algo
//     would dominate chain selection. With the floor, raising one algo's difficulty by a factor F raises the block
//     weight only by F^(1/n). The geometric mean is invariant (up to a common factor for all competing chains at the
//     same height) to a constant per-algo unit, so the different powLimits of the algos do not bias selection.
//   - Since a valid block's own bits equal NextBits for its algo, every valid block at a given position has the
//     same weight whichever enabled algo mined it: no algo is worth more than another.
//
// Exactness: the product is an exact big.Int and the root is the exact integer floor computed by IntRoot (integer
// Newton iteration, no floating point), so the result is identical on every platform. The cumulative chain Weight
// is the sum of BlockWeight along the chain and decides the best chain.
func BlockWeight(prev *BlockIndex, h *types.Header, p *Params) *big.Int {
	algo := h.Algo()
	height := int64(0)
	if prev != nil {
		height = prev.Height + 1
	}
	set := p.EnabledAlgos(height) | types.MaskOf(algo)
	prod := big.NewInt(1)
	n := 0
	for a := 0; a < types.NumAlgos; a++ {
		if !set.Has(a) {
			continue
		}
		var w *big.Int
		if a == algo {
			w = Work(h.Bits)
		} else {
			w = Work(NextBits(prev, a, p))
		}
		prod.Mul(prod, w)
		n++
	}
	if n == 0 { // unknown algo id: no weight
		return new(big.Int)
	}
	return IntRoot(prod, n)
}

// IntRoot returns floor(x^(1/n)) for x >= 0, n >= 1 (Newton iteration on big integers, exact).
func IntRoot(x *big.Int, n int) *big.Int {
	if x.Sign() <= 0 || n < 1 {
		return new(big.Int)
	}
	if n == 1 {
		return new(big.Int).Set(x)
	}
	nb := big.NewInt(int64(n))
	n1 := big.NewInt(int64(n - 1))
	// Start above the root: 2^ceil(bitlen/n) > x^(1/n). From any r >= floor root the integer Newton step
	// y = ((n-1)*r + x / r^(n-1)) / n is >= floor root and strictly decreasing until it reaches it.
	r := new(big.Int).Lsh(bigOne, uint((x.BitLen()+n-1)/n))
	for {
		// y = ((n-1)*r + x / r^(n-1)) / n
		pw := new(big.Int).Exp(r, n1, nil)
		y := new(big.Int).Div(x, pw)
		y.Add(y, new(big.Int).Mul(n1, r))
		y.Div(y, nb)
		if y.Cmp(r) >= 0 {
			return r
		}
		r = y
	}
}
