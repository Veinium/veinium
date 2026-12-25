package consensus

import (
	"sync"

	"github.com/Veinium/veinium/core/types"
)

// RegistryEntry is one observation of a parent chain through an AuxPoW block (SPEC §8).
type RegistryEntry struct {
	Tag          [8]byte
	ParentHash   types.Hash // identity of the parent header (see ParentInfo)
	ParentPrev   types.Hash // parent prev block hash
	ParentHeight int64      // -1 unknown
	VeinHeight   int64
	VeinHash     types.Hash
}

// Alert reports a parent-chain reorganization observed by the registry.
type Alert struct {
	Tag          [8]byte
	ParentHeight int64 // height of the conflicting observations
	Depth        int   // number of recorded parent blocks replaced
	Deep         bool  // Depth >= RegistryDeepDepth
	Old, New     RegistryEntry
}

// NewRegistryEntry builds the registry entry of an AuxPoW header at veinHeight.
func NewRegistryEntry(h *types.Header, aux *types.AuxPow, veinHeight int64) RegistryEntry {
	ph, pp, height := ParentInfo(aux, h.Algo())
	e := RegistryEntry{ParentHash: ph, ParentPrev: pp, ParentHeight: height, VeinHeight: veinHeight, VeinHash: h.Hash()}
	if aux != nil {
		e.Tag = aux.ParentChainTag
	}
	return e
}

// Registry records parent-chain observations and detects parent reorgs (observation only, no consensus effect).
//
// Conflict rule: an AuxPoW proof is usually a parent SHARE, not a parent block, so two different parent headers
// at the same (tag, height) are normal when they build on the same parent block. Two observations at the same
// (tag, parent height) with DIFFERENT parent prev hashes prove that the parent block at height-1 was replaced.
// The registry keeps a canonical view (height -> entry); on conflict, the replaced depth is
// (highest canonical height) - (conflict height) + 2 = the number of parent blocks from height-1 up to the
// previous best that the new observation orphaned. The view then switches to the new branch (entries above the
// conflict height are dropped from the canonical view, so the new branch does not re-alert on every height).
type Registry struct {
	mu        sync.Mutex
	tags      map[[8]byte]*tagState
	alerts    []Alert
	DeepDepth int // default 3
	// Bounds (memory): per tag entries and canonical heights older than MaxKeep below the best are pruned.
	MaxKeep   int // default 100000
	MaxAlerts int // default 10000
}

type tagState struct {
	entries   []RegistryEntry
	seen      map[types.Hash]struct{}
	canon     map[int64]RegistryEntry
	maxHeight int64
}

// NewRegistry returns an empty registry with default bounds.
func NewRegistry() *Registry {
	return &Registry{tags: make(map[[8]byte]*tagState), DeepDepth: 3, MaxKeep: 100000, MaxAlerts: 10000}
}

// Record stores e and returns the alerts it triggered (nil if none). Recording the same parent header twice is a
// no-op (safe on Veinium reorgs/restarts).
func (r *Registry) Record(e RegistryEntry) []Alert {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.tags[e.Tag]
	if st == nil {
		st = &tagState{seen: make(map[types.Hash]struct{}), canon: make(map[int64]RegistryEntry), maxHeight: -1}
		r.tags[e.Tag] = st
	}
	if _, dup := st.seen[e.ParentHash]; dup {
		return nil
	}
	st.seen[e.ParentHash] = struct{}{}
	st.entries = append(st.entries, e)
	r.prune(st)
	if e.ParentHeight < 0 {
		return nil
	}
	old, ok := st.canon[e.ParentHeight]
	if !ok {
		st.canon[e.ParentHeight] = e
		st.maxHeight = max(st.maxHeight, e.ParentHeight)
		return nil
	}
	if old.ParentPrev == e.ParentPrev {
		return nil // another share on the same parent block
	}
	depth := int(st.maxHeight - e.ParentHeight + 2)
	for h := range st.canon {
		if h > e.ParentHeight {
			delete(st.canon, h)
		}
	}
	st.canon[e.ParentHeight] = e
	st.maxHeight = e.ParentHeight
	a := Alert{Tag: e.Tag, ParentHeight: e.ParentHeight, Depth: depth, Deep: depth >= r.DeepDepth, Old: old, New: e}
	r.alerts = append(r.alerts, a)
	if r.MaxAlerts > 0 && len(r.alerts) > r.MaxAlerts {
		r.alerts = append([]Alert(nil), r.alerts[len(r.alerts)-r.MaxAlerts:]...)
	}
	return []Alert{a}
}

func (r *Registry) prune(st *tagState) {
	if r.MaxKeep <= 0 || len(st.entries) <= 2*r.MaxKeep {
		return
	}
	drop := st.entries[:len(st.entries)-r.MaxKeep]
	for _, e := range drop {
		delete(st.seen, e.ParentHash)
	}
	st.entries = append([]RegistryEntry(nil), st.entries[len(st.entries)-r.MaxKeep:]...)
	floor := st.maxHeight - int64(r.MaxKeep)
	for h := range st.canon {
		if h < floor {
			delete(st.canon, h)
		}
	}
}

// Entries returns a copy of the entries recorded for tag, in recording order.
func (r *Registry) Entries(tag [8]byte) []RegistryEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.tags[tag]
	if st == nil {
		return nil
	}
	return append([]RegistryEntry(nil), st.entries...)
}

// Alerts returns a copy of all alerts, oldest first.
func (r *Registry) Alerts() []Alert {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Alert(nil), r.alerts...)
}

// Tags returns the parent chain tags seen so far.
func (r *Registry) Tags() [][8]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][8]byte, 0, len(r.tags))
	for t := range r.tags {
		out = append(out, t)
	}
	return out
}
