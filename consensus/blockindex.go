package consensus

import (
	"math/big"
	"sort"

	"github.com/Veinium/veinium/core/types"
)

// BlockIndex is the in-memory node of the block tree (consensus/api.go contract + additions).
type BlockIndex struct {
	Hash      types.Hash
	Header    types.Header
	Height    int64
	Parent    *BlockIndex
	Weight    *big.Int // cumulative geometric work (SPEC §5)
	Algo      int
	HasAuxPow bool

	ParentTag    [8]byte
	ParentHash   types.Hash
	ParentHeight int64 // -1 unknown
	// ParentSeed is the RandomX seed key of a randomx AuxPoW parent (seed-epoch rule, SPEC §3.3).
	ParentSeed types.Hash

	// Additions.
	OwnWeight *big.Int // BlockWeight of this block alone
	Supply    int64    // cumulative maximum subsidy (sum of BlockReward) up to and including this block

	skip     *BlockIndex
	lastAlgo [types.NumAlgos]*BlockIndex // most recent block of each algo at or before this block
	linked   bool                        // skip/lastAlgo valid (set by NewBlockIndex)
	status   uint8
	children []*BlockIndex
	seq      uint64
}

const (
	statusHaveData  uint8 = 1 << 0 // full block validated and stored by the node
	statusDataChain uint8 = 1 << 1 // this block and all ancestors have data
	statusInvalid   uint8 = 1 << 2 // this block or an ancestor is invalid
)

// NewBlockIndex creates a tree node for h on top of parent (nil for genesis) and builds the ancestor skip
// pointer and per-algo shortcuts. Weight/OwnWeight/Supply are filled by the Chain (or by the caller).
func NewBlockIndex(h types.Header, parent *BlockIndex) *BlockIndex {
	b := &BlockIndex{
		Hash:         h.Hash(),
		Header:       h,
		Parent:       parent,
		Algo:         h.Algo(),
		HasAuxPow:    h.IsAuxPow(),
		ParentHeight: -1,
		linked:       true,
	}
	if parent != nil {
		b.Height = parent.Height + 1
		b.skip = parent.Ancestor(skipHeight(b.Height))
		if parent.linked {
			b.lastAlgo = parent.lastAlgo
		} else {
			for a := 0; a < types.NumAlgos; a++ {
				b.lastAlgo[a] = parent.LastOfAlgo(a)
			}
		}
	}
	if types.ValidAlgo(b.Algo) {
		b.lastAlgo[b.Algo] = b
	}
	return b
}

// HaveData reports whether the node has the full validated block.
func (b *BlockIndex) HaveData() bool { return b.status&statusHaveData != 0 }

// IsInvalid reports whether the block (or an ancestor) was marked invalid.
func (b *BlockIndex) IsInvalid() bool { return b.status&statusInvalid != 0 }

// LastOfAlgo returns the most recent block of algo at or before b (nil if none).
func (b *BlockIndex) LastOfAlgo(algo int) *BlockIndex {
	if b == nil || !types.ValidAlgo(algo) {
		return nil
	}
	if b.linked {
		return b.lastAlgo[algo]
	}
	for x := b; x != nil; x = x.Parent {
		if x.Algo == algo {
			return x
		}
	}
	return nil
}

// prevSameAlgo returns the previous block with the same algo as b, strictly before b.
func (b *BlockIndex) prevSameAlgo() *BlockIndex {
	if b.Parent == nil {
		return nil
	}
	return b.Parent.LastOfAlgo(b.Algo)
}

func invertLowestOne(n int64) int64 { return n & (n - 1) }

// skipHeight is Bitcoin's GetSkipHeight.
func skipHeight(h int64) int64 {
	if h < 2 {
		return 0
	}
	if h&1 != 0 {
		return invertLowestOne(invertLowestOne(h-1)) + 1
	}
	return invertLowestOne(h)
}

// Ancestor returns the ancestor of b at height (b itself if height == b.Height), nil if out of range.
func (b *BlockIndex) Ancestor(height int64) *BlockIndex {
	if b == nil || height > b.Height || height < 0 {
		return nil
	}
	walk := b
	hw := b.Height
	for hw > height {
		hs := skipHeight(hw)
		hsPrev := skipHeight(hw - 1)
		if walk.skip != nil && (hs == height || (hs > height && !(hsPrev < hs-2 && hsPrev >= height))) {
			walk = walk.skip
			hw = hs
		} else {
			walk = walk.Parent
			hw--
		}
	}
	return walk
}

// MedianTimePast is the median timestamp of the last 11 blocks ending at b.
func (b *BlockIndex) MedianTimePast() int64 {
	ts := make([]int64, 0, MedianTimeSpan)
	for x := b; x != nil && len(ts) < MedianTimeSpan; x = x.Parent {
		ts = append(ts, int64(x.Header.Time))
	}
	if len(ts) == 0 {
		return 0
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i] < ts[j] })
	return ts[len(ts)/2]
}

// findFork returns the last common ancestor of a and b.
func findFork(a, b *BlockIndex) *BlockIndex {
	if a == nil || b == nil {
		return nil
	}
	if a.Height > b.Height {
		a = a.Ancestor(b.Height)
	} else if b.Height > a.Height {
		b = b.Ancestor(a.Height)
	}
	for a != b && a != nil && b != nil {
		a, b = a.Parent, b.Parent
	}
	return a
}
