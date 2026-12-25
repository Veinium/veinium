package consensus

import (
	"sort"

	"github.com/Veinium/veinium/core/types"
)

// Depth convention (SPEC §7): the depth of idx under tip is the number of blocks built on top of it,
// tip.Height - idx.Height. idx is FINAL when depth >= FinalityDepth and those blocks contain at least
// FinalityPerFamily blocks from each of at least FinalityFamilies distinct hardware families.

const numFamilies = types.NumFamilies // ASIC, GPU, CPU

// finalHeight returns the greatest height h such that the block at h on tip's chain is final (-1 if none).
// For each family f let K_f = height of the K-th most recent family-f block (K = FinalityPerFamily); a block at
// height x has >= K family-f blocks above it iff x < K_f. Taking the FinalityFamilies-th largest K_f gives the
// bound; O(NumAlgos*K) thanks to the per-algo shortcuts. Families come from the algo registry (ASIC: sha256d,
// scrypt, x11, equihash200; GPU: kawpow, groestl, equihash144; CPU: randomx); only algos enabled at the tip
// height are scanned (enabled sets only grow, so every algo with a block on the chain is included).
func finalHeight(tip *BlockIndex, p *Params) int64 {
	if tip == nil {
		return -1
	}
	if tip.Height < p.FinalityStartHeight || (p.FinalityMinWeight != nil && tip.Weight.Cmp(p.FinalityMinWeight) < 0) {
		return -1 // too early or too light a chain to lock anything: see Params.FinalityStartHeight
	}
	K := max(p.FinalityPerFamily, 0)
	var famHeights [numFamilies][]int64
	enabled := p.EnabledAlgos(tip.Height)
	for a := 0; a < types.NumAlgos; a++ {
		if !enabled.Has(a) {
			continue
		}
		f := types.AlgoFamily(a)
		if f < 0 || f >= numFamilies {
			continue
		}
		n := 0
		for x := tip.LastOfAlgo(a); x != nil && n < K; x = x.prevSameAlgo() {
			famHeights[f] = append(famHeights[f], x.Height)
			n++
		}
	}
	var kth []int64
	for f := 0; f < numFamilies; f++ {
		hs := famHeights[f]
		if K == 0 {
			kth = append(kth, tip.Height+1) // no requirement: every block qualifies
			continue
		}
		if len(hs) < K {
			continue
		}
		sort.Slice(hs, func(i, j int) bool { return hs[i] > hs[j] })
		kth = append(kth, hs[K-1])
	}
	F := max(p.FinalityFamilies, 0)
	var bound int64
	if F == 0 {
		bound = tip.Height + 1
	} else {
		if len(kth) < F {
			return -1
		}
		sort.Slice(kth, func(i, j int) bool { return kth[i] > kth[j] })
		bound = kth[F-1]
	}
	return min(bound-1, tip.Height-int64(p.FinalityDepth))
}

// IsFinal reports whether idx is final on the chain ending at tip (false if idx is not an ancestor of tip).
func IsFinal(idx *BlockIndex, tip *BlockIndex, p *Params) bool {
	if idx == nil || tip == nil || tip.Ancestor(idx.Height) != idx {
		return false
	}
	return idx.Height <= finalHeight(tip, p)
}

// LastFinal returns the highest final block on tip's chain, nil if none.
func LastFinal(tip *BlockIndex, p *Params) *BlockIndex {
	h := finalHeight(tip, p)
	if h < 0 {
		return nil
	}
	return tip.Ancestor(h)
}
