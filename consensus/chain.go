package consensus

import (
	"errors"
	"math/big"
	"sync"

	"github.com/Veinium/veinium/core/types"
)

var (
	ErrOrphan          = errors.New("chain: orphan header (parent unknown)")
	ErrReorgBelowFinal = errors.New("chain: reorg would disconnect a final block")
	ErrInvalidBlock    = errors.New("chain: block or an ancestor is invalid")
	// ErrForkBelowFinal: the header extends a branch that leaves the active chain below the last final block. Such
	// a branch can never become the active chain (Connect refuses it with ErrReorgBelowFinal), so its headers are
	// refused before any proof-of-work check and its blocks are never stored. Without this, anyone could fork
	// from an old block, where the difficulty was low, and make nodes verify and store 2 MB blocks without limit.
	ErrForkBelowFinal = errors.New("chain: branch forks below the last final block")
	ErrUnknownBlock   = errors.New("chain: unknown block index")
)

// MaxOrphanHeaders bounds the orphan header pool (oldest evicted first).
const MaxOrphanHeaders = 1000

type orphanHeader struct {
	h   types.Header
	aux *types.AuxPow
	now int64
}

// Chain is the in-memory block tree and best-chain manager (headers + "have data" status). The node persists
// blocks/UTXO around it. Workflow:
//
//  1. AcceptHeader(header, aux, now): PoW + contextual header checks, indexes the header (ErrOrphan if the parent
//     is unknown: kept in a small orphan pool and indexed automatically once the parent arrives).
//  2. After CheckBlockSanity/CheckContextual and storing the block, the node calls Connect(idx). The chain then
//     switches to the candidate with the most cumulative Weight (strictly more than the tip; ties: first seen) and
//     returns (disconnected, connected): disconnected from the old tip downwards, connected ascending. The node
//     applies them to its UTXO set in that order. A switch that would disconnect the last final block (SPEC §7) is
//     refused with ErrReorgBelowFinal and the tip is unchanged.
//  3. If a connected block fails UTXO validation, the node calls Invalidate(idx): idx and descendants become
//     invalid, the tip rewinds and the best valid alternative is activated. The returned disconnected list starts at
//     the current tip; the node skips blocks it never applied.
type Chain struct {
	mu         sync.RWMutex
	p          *Params
	index      map[types.Hash]*BlockIndex
	main       []*BlockIndex
	bestHeader *BlockIndex
	candidates map[*BlockIndex]struct{}
	orphans    map[types.Hash]*orphanHeader
	byPrev     map[types.Hash][]types.Hash
	orphanFIFO []types.Hash
	seq        uint64
	final      *BlockIndex // sticky: highest block ever final on the active chain (never disconnected)
	// With trackApplied (a node that validates connected blocks against its UTXO set), final advances only from the
	// node's applied tip (SetApplied), never from blocks connected here but not yet validated.
	trackApplied bool
}

// TrackApplied makes finality follow the node's applied tip (SetApplied) instead of the consensus tip. A node that
// validates blocks against its UTXO set after Connect must call it before connecting any block: otherwise a side
// branch activated in bulk could make a block final before the node has checked it, and a block that then fails
// those checks could no longer be invalidated (ErrReorgBelowFinal) while honest blocks fork below it.
func (c *Chain) TrackApplied() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.trackApplied = true
}

// SetApplied tells the chain that the node's applied tip is idx (the last block fully validated and applied, or the
// tip after a disconnect). Sticky finality advances only when the applied tip is the consensus tip, i.e. once every
// block of the chosen branch passed the node's checks: a valid prefix of a branch that later fails is never final.
func (c *Chain) SetApplied(idx *BlockIndex) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.trackApplied || idx == nil || idx != c.tip() {
		return
	}
	if lf := LastFinal(idx, c.p); lf != nil && (c.final == nil || lf.Height > c.final.Height) {
		c.final = lf
	}
}

// NewChain creates a chain holding the genesis block of p (genesis is connected and has data).
func NewChain(p *Params) *Chain {
	c := &Chain{
		p:          p,
		index:      make(map[types.Hash]*BlockIndex),
		candidates: make(map[*BlockIndex]struct{}),
		orphans:    make(map[types.Hash]*orphanHeader),
		byPrev:     make(map[types.Hash][]types.Hash),
	}
	g := NewBlockIndex(p.Genesis.Header, nil)
	g.OwnWeight = BlockWeight(nil, &g.Header, p)
	g.Weight = new(big.Int).Set(g.OwnWeight)
	g.status = statusHaveData | statusDataChain
	c.index[g.Hash] = g
	c.main = []*BlockIndex{g}
	c.bestHeader = g
	return c
}

// Params returns the chain parameters.
func (c *Chain) Params() *Params { return c.p }

// Tip returns the active chain tip.
func (c *Chain) Tip() *BlockIndex {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.main[len(c.main)-1]
}

// Height returns the active chain height.
func (c *Chain) Height() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return int64(len(c.main) - 1)
}

// Genesis returns the genesis index.
func (c *Chain) Genesis() *BlockIndex {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.main[0]
}

// Get returns the index of a known header (any branch), nil if unknown.
func (c *Chain) Get(h types.Hash) *BlockIndex {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.index[h]
}

// AtHeight returns the active-chain block at height, nil if out of range.
func (c *Chain) AtHeight(h int64) *BlockIndex {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if h < 0 || h >= int64(len(c.main)) {
		return nil
	}
	return c.main[h]
}

// Contains reports whether idx is on the active chain.
func (c *Chain) Contains(idx *BlockIndex) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.contains(idx)
}

func (c *Chain) contains(idx *BlockIndex) bool {
	return idx != nil && idx.Height < int64(len(c.main)) && c.main[idx.Height] == idx
}

// BestHeader returns the valid header with the most cumulative weight (may be ahead of Tip during sync).
func (c *Chain) BestHeader() *BlockIndex {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.bestHeader
}

// LastFinal returns the last final block of the active chain (nil if none). Finality is sticky: once a block has
// been final on the active chain it stays the reorg floor even if the tip later rewinds (Invalidate).
func (c *Chain) LastFinal() *BlockIndex {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastFinal()
}

func (c *Chain) lastFinal() *BlockIndex {
	if c.trackApplied {
		return c.final // advanced by SetApplied only, from fully applied tips
	}
	lf := LastFinal(c.tip(), c.p)
	if c.final != nil && (lf == nil || c.final.Height > lf.Height) {
		return c.final
	}
	return lf
}

// IsFinal reports whether idx is final on the active chain.
func (c *Chain) IsFinal(idx *BlockIndex) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	lf := c.lastFinal()
	return lf != nil && c.contains(idx) && idx.Height <= lf.Height
}

// OrphanCount returns the number of orphan headers waiting for their parent.
func (c *Chain) OrphanCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.orphans)
}

// Locator returns a Bitcoin-style block locator of the active chain (tip, tip-1, ... doubling steps, genesis).
func (c *Chain) Locator() []types.Hash {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out []types.Hash
	step := int64(1)
	for h := int64(len(c.main) - 1); h > 0; h -= step {
		out = append(out, c.main[h].Hash)
		if len(out) >= 10 {
			step *= 2
		}
	}
	return append(out, c.main[0].Hash)
}

// FindLocatorFork returns the highest active-chain block listed in locator (genesis if none matches).
func (c *Chain) FindLocatorFork(locator []types.Hash) *BlockIndex {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, h := range locator {
		if idx := c.index[h]; idx != nil && c.contains(idx) {
			return idx
		}
	}
	return c.main[0]
}

// AcceptHeader validates (PoW incl. AuxPoW, LWMA bits, MTP/future time, MaxConsecutive) and indexes a header.
// A known header returns its index (ErrInvalidBlock if marked invalid). Unknown parent: ErrOrphan.
func (c *Chain) AcceptHeader(h types.Header, aux *types.AuxPow, now int64) (*BlockIndex, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.acceptHeader(h, aux, now, true)
}

// AcceptStoredHeader indexes a header from the node's own database WITHOUT PoW/time checks (fast restart).
// Never use it for data received from the network.
func (c *Chain) AcceptStoredHeader(h types.Header, aux *types.AuxPow) (*BlockIndex, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.acceptHeader(h, aux, 0, false)
}

func (c *Chain) acceptHeader(h types.Header, aux *types.AuxPow, now int64, check bool) (*BlockIndex, error) {
	hash := h.Hash()
	if idx := c.index[hash]; idx != nil {
		if idx.IsInvalid() {
			return idx, ErrInvalidBlock
		}
		return idx, nil
	}
	prev := c.index[h.PrevBlock]
	if prev == nil {
		c.addOrphan(hash, h, aux, now, check)
		return nil, ErrOrphan
	}
	if prev.IsInvalid() {
		return nil, ErrInvalidBlock
	}
	if !types.ValidAlgo(h.Algo()) {
		return nil, ErrBadAlgo
	}
	if check {
		if lf := c.lastFinal(); lf != nil {
			fork := prev
			for fork != nil && (fork.Height >= int64(len(c.main)) || c.main[fork.Height] != fork) {
				fork = fork.Parent
			}
			if fork == nil || fork.Height < lf.Height {
				return nil, ErrForkBelowFinal
			}
		}
		// Disabled algo: reject before any PoW work.
		if !c.p.AlgoEnabled(h.Algo(), prev.Height+1) {
			return nil, ErrAlgoDisabled
		}
		// Cheap contextual rules first (DoS): bits == NextBits, MTP, future limit, launch gate, MaxConsecutive, the
		// kawpow epoch window and the randomx seed-epoch rule all reject before any parent PoW work (kawpow light
		// cache, Equihash, RandomX cache build + 0.26 s hash). Every rule still has to pass, so the set of accepted
		// headers is unchanged; only the order (and the error reported for a header failing several rules) moved.
		if err := CheckHeaderContextual(&h, prev, c.p, now); err != nil {
			return nil, err
		}
		if err := CheckAuxContextual(&h, aux, prev, c.p); err != nil {
			return nil, err
		}
		if err := CheckHeaderPow(&h, aux, c.p); err != nil {
			return nil, err
		}
	}
	idx := c.addIndex(h, aux, prev)
	c.processOrphans(hash)
	return idx, nil
}

func (c *Chain) addIndex(h types.Header, aux *types.AuxPow, prev *BlockIndex) *BlockIndex {
	idx := NewBlockIndex(h, prev)
	idx.OwnWeight = BlockWeight(prev, &h, c.p)
	idx.Weight = new(big.Int).Add(prev.Weight, idx.OwnWeight)
	idx.Supply = prev.Supply + BlockReward(prev, idx.Algo, c.p)
	if idx.HasAuxPow && aux != nil {
		idx.ParentTag = aux.ParentChainTag
		idx.ParentHash, _, idx.ParentHeight = ParentInfo(aux, idx.Algo)
		if idx.Algo == types.AlgoRandomX {
			idx.ParentSeed, _, _, _ = MoneroAuxParts(aux)
		}
	}
	c.seq++
	idx.seq = c.seq
	c.index[idx.Hash] = idx
	prev.children = append(prev.children, idx)
	if idx.Weight.Cmp(c.bestHeader.Weight) > 0 {
		c.bestHeader = idx
	}
	return idx
}

func (c *Chain) addOrphan(hash types.Hash, h types.Header, aux *types.AuxPow, now int64, check bool) {
	if _, ok := c.orphans[hash]; ok {
		return
	}
	if !check {
		now = -1 // stored header: re-accept without checks
	}
	for len(c.orphanFIFO) >= MaxOrphanHeaders {
		old := c.orphanFIFO[0]
		c.orphanFIFO = c.orphanFIFO[1:]
		c.removeOrphan(old)
	}
	c.orphans[hash] = &orphanHeader{h: h, aux: aux, now: now}
	c.byPrev[h.PrevBlock] = append(c.byPrev[h.PrevBlock], hash)
	c.orphanFIFO = append(c.orphanFIFO, hash)
}

func (c *Chain) removeOrphan(hash types.Hash) *orphanHeader {
	o := c.orphans[hash]
	if o == nil {
		return nil
	}
	delete(c.orphans, hash)
	list := c.byPrev[o.h.PrevBlock]
	for i, x := range list {
		if x == hash {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(c.byPrev, o.h.PrevBlock)
	} else {
		c.byPrev[o.h.PrevBlock] = list
	}
	return o
}

func (c *Chain) processOrphans(parent types.Hash) {
	queue := []types.Hash{parent}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		for _, oh := range append([]types.Hash(nil), c.byPrev[p]...) {
			o := c.removeOrphan(oh)
			if o == nil {
				continue
			}
			for i, x := range c.orphanFIFO {
				if x == oh {
					c.orphanFIFO = append(c.orphanFIFO[:i], c.orphanFIFO[i+1:]...)
					break
				}
			}
			if _, err := c.acceptHeader(o.h, o.aux, o.now, o.now >= 0); err == nil {
				queue = append(queue, oh)
			}
		}
	}
}

// Connect marks idx as having its full validated block and activates the best chain. See Chain doc.
func (c *Chain) Connect(idx *BlockIndex) (disconnected, connected []*BlockIndex, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if idx == nil || c.index[idx.Hash] != idx {
		return nil, nil, ErrUnknownBlock
	}
	if idx.IsInvalid() {
		return nil, nil, ErrInvalidBlock
	}
	idx.status |= statusHaveData
	if idx.Parent == nil || idx.Parent.status&statusDataChain != 0 {
		c.propagateDataChain(idx)
	}
	return c.activateBest()
}

func (c *Chain) propagateDataChain(start *BlockIndex) {
	stack := []*BlockIndex{start}
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if x.IsInvalid() || x.status&statusHaveData == 0 {
			continue
		}
		x.status |= statusDataChain
		c.candidates[x] = struct{}{}
		stack = append(stack, x.children...)
	}
}

func (c *Chain) tip() *BlockIndex { return c.main[len(c.main)-1] }

// activateBest switches to the best candidate that does not cross the last final block.
func (c *Chain) activateBest() (disconnected, connected []*BlockIndex, err error) {
	tip := c.tip()
	lf := c.lastFinal()
	for {
		var best *BlockIndex
		for x := range c.candidates {
			if x.IsInvalid() || x.Weight.Cmp(tip.Weight) <= 0 {
				delete(c.candidates, x)
				continue
			}
			if best == nil || x.Weight.Cmp(best.Weight) > 0 || (x.Weight.Cmp(best.Weight) == 0 && x.seq < best.seq) {
				best = x
			}
		}
		if best == nil {
			return nil, nil, err
		}
		fork := findFork(tip, best)
		if lf != nil && (fork == nil || fork.Height < lf.Height) {
			delete(c.candidates, best)
			err = ErrReorgBelowFinal
			continue
		}
		if fork == nil { // cannot happen (every block descends from genesis); never dereference it
			delete(c.candidates, best)
			continue
		}
		for h := tip.Height; h > fork.Height; h-- {
			disconnected = append(disconnected, c.main[h])
		}
		for x := best; x != fork; x = x.Parent {
			connected = append(connected, x)
		}
		for i, j := 0, len(connected)-1; i < j; i, j = i+1, j-1 {
			connected[i], connected[j] = connected[j], connected[i]
		}
		c.main = append(c.main[:fork.Height+1], connected...)
		delete(c.candidates, best)
		if !c.trackApplied {
			c.final = c.lastFinal()
		}
		return disconnected, connected, nil
	}
}

// Invalidate marks idx and its descendants invalid (the node found the block invalid), rewinds the tip if needed
// and activates the best remaining valid chain. Refused (ErrReorgBelowFinal) for a final block.
func (c *Chain) Invalidate(idx *BlockIndex) (disconnected, connected []*BlockIndex, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if idx == nil || c.index[idx.Hash] != idx {
		return nil, nil, ErrUnknownBlock
	}
	if idx.Parent == nil {
		return nil, nil, ErrReorgBelowFinal // genesis
	}
	tip := c.tip()
	if c.contains(idx) {
		if lf := c.lastFinal(); lf != nil && idx.Height <= lf.Height {
			return nil, nil, ErrReorgBelowFinal
		}
	}
	stack := []*BlockIndex{idx}
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		x.status |= statusInvalid
		delete(c.candidates, x)
		stack = append(stack, x.children...)
	}
	if c.contains(idx) {
		for h := tip.Height; h >= idx.Height; h-- {
			disconnected = append(disconnected, c.main[h])
		}
		c.main = c.main[:idx.Height]
	}
	// Re-collect candidates and the best header (rare path: full scan).
	newTip := c.tip()
	c.bestHeader = c.main[0]
	for _, x := range c.index {
		if x.IsInvalid() {
			continue
		}
		if x.Weight.Cmp(c.bestHeader.Weight) > 0 {
			c.bestHeader = x
		}
		if x.status&statusDataChain != 0 && x.Weight.Cmp(newTip.Weight) > 0 {
			c.candidates[x] = struct{}{}
		}
	}
	d2, conn, err := c.activateBest()
	return append(disconnected, d2...), conn, err
}

// NewTrackedChain is NewChain with TrackApplied set: for a node that validates connected blocks against its UTXO
// set and reports its applied tip with SetApplied.
func NewTrackedChain(p *Params) *Chain {
	c := NewChain(p)
	c.TrackApplied()
	return c
}
