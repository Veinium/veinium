// Package mempool holds unconfirmed transactions: standardness and fee policy (min relay fee 1000 sat/kB),
// double-spend protection, size-bounded eviction by feerate, and feerate-ordered block template selection.
package mempool

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/store"
)

// Policy defaults.
const (
	DefaultMinRelayFee = 1000     // sat per 1000 bytes
	DefaultMaxBytes    = 64 << 20 // total serialized size
	MaxStandardTxSize  = 100_000
	DustLimit          = 546
	DefaultExpiry      = 72 * time.Hour

	// Orphan transactions (parents unknown): bounded pool, expiry.
	DefaultMaxOrphans = 100
	OrphanExpiry      = 20 * time.Minute
	MaxOrphanTxSize   = MaxStandardTxSize
	// An orphan is indexed by the parent of each input and its missing parents are requested from the peer, so
	// the inputs of one orphan are capped; a larger transaction is simply not kept until its parents are known.
	MaxOrphanInputs = 100
	// One peer may hold at most this many orphans; past it, its own oldest orphan makes room for the new one.
	MaxOrphansPerPeer = 25
)

var (
	ErrDuplicate   = errors.New("txn-already-in-mempool")
	ErrConflict    = errors.New("txn-mempool-conflict")
	ErrMissing     = errors.New("missing-inputs")
	ErrInChain     = errors.New("txn-already-known")
	ErrLowFee      = errors.New("min relay fee not met")
	ErrNonStandard = errors.New("non-standard")
	ErrFull        = errors.New("mempool full")
	ErrOrphanTx    = errors.New("orphan transaction (missing parents)")
	// ErrNonFinal: the transaction could not be mined in the next block (lock time not reached). The pool only
	// holds transactions the next block can contain: block templates take them as they are, so one pooled
	// non-final transaction made every block built from a template invalid (mining stopped for everyone).
	ErrNonFinal = errors.New("non-final")
)

// ChainView is what the mempool needs from the chain.
type ChainView interface {
	Utxo() *store.UtxoSet
	Tip() *consensus.BlockIndex
	Params() *consensus.Params
}

// TxDesc is a pooled transaction.
type TxDesc struct {
	Tx      *types.Tx
	ID      types.Hash
	Fee     int64
	Size    int
	Added   time.Time
	parents []types.Hash // in-pool parents
}

// FeeRate in sat per 1000 bytes.
func (d *TxDesc) FeeRate() int64 { return d.Fee * 1000 / int64(d.Size) }

// Mempool is safe for concurrent use.
type Mempool struct {
	mu          sync.RWMutex
	chain       ChainView
	pool        map[types.Hash]*TxDesc
	spends      map[types.OutPoint]types.Hash
	bytes       int
	MinRelayFee int64
	MaxBytes    int
	Expiry      time.Duration
	// OnAccept is called (outside the lock) for every newly accepted transaction (relay hook).
	OnAccept func(tx *types.Tx)

	omu        sync.Mutex
	orphans    map[types.Hash]*orphan
	orphByPrev map[types.Hash]map[types.Hash]struct{} // missing parent txid -> orphan txids
	MaxOrphans int
}

type orphan struct {
	tx      *types.Tx
	id      types.Hash
	peer    uint64
	expires time.Time
}

func New(c ChainView) *Mempool {
	return &Mempool{chain: c, pool: map[types.Hash]*TxDesc{}, spends: map[types.OutPoint]types.Hash{},
		MinRelayFee: DefaultMinRelayFee, MaxBytes: DefaultMaxBytes, Expiry: DefaultExpiry,
		orphans: map[types.Hash]*orphan{}, orphByPrev: map[types.Hash]map[types.Hash]struct{}{}, MaxOrphans: DefaultMaxOrphans}
}

// IsP2PKH reports whether script is a standard pay-to-pubkey-hash script.
func IsP2PKH(s []byte) bool {
	return len(s) == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac
}

// Accept validates tx against policy and the UTXO set and adds it to the pool. Orphans waiting for tx are then
// retried.
func (m *Mempool) Accept(tx *types.Tx) (*TxDesc, error) {
	d, err := m.accept(tx)
	if err == nil {
		if m.OnAccept != nil {
			m.OnAccept(tx)
		}
		m.resolveOrphans(d.ID)
	}
	return d, err
}

// ProcessTx is Accept for transactions received from peer: a transaction whose parents are unknown is kept in
// the orphan pool and ErrOrphanTx is returned with the missing parent txids.
func (m *Mempool) ProcessTx(tx *types.Tx, peer uint64) ([]types.Hash, error) {
	_, err := m.Accept(tx)
	if !errors.Is(err, ErrMissing) {
		return nil, err
	}
	if len(tx.Inputs) > MaxOrphanInputs {
		return nil, err
	}
	missing := m.missingParents(tx)
	if len(missing) == 0 || !m.AddOrphan(tx, peer) {
		return nil, err
	}
	return missing, ErrOrphanTx
}

func (m *Mempool) missingParents(tx *types.Tx) []types.Hash {
	utxo := m.chain.Utxo()
	seen := map[types.Hash]bool{}
	var out []types.Hash
	for _, in := range tx.Inputs {
		id := in.Prev.TxID
		if seen[id] || m.Has(id) {
			continue
		}
		if _, ok := utxo.Get(in.Prev); ok {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// AddOrphan stores tx until its parents arrive (bounded: expired orphans are dropped first, then the entry
// expiring soonest; a peer over its quota loses its own oldest orphan first). Returns false if tx is too large,
// has too many inputs or is already known.
func (m *Mempool) AddOrphan(tx *types.Tx, peer uint64) bool {
	if len(tx.Bytes()) > MaxOrphanTxSize || len(tx.Inputs) > MaxOrphanInputs || tx.IsCoinbase() {
		return false
	}
	id := tx.TxID()
	m.omu.Lock()
	defer m.omu.Unlock()
	if _, ok := m.orphans[id]; ok {
		return false
	}
	m.expireOrphansLocked(time.Now())
	var mine int
	var oldestMine *orphan
	for _, o := range m.orphans {
		if o.peer == peer {
			mine++
			if oldestMine == nil || o.expires.Before(oldestMine.expires) {
				oldestMine = o
			}
		}
	}
	if mine >= MaxOrphansPerPeer {
		m.removeOrphanLocked(oldestMine.id)
	}
	for len(m.orphans) >= max(m.MaxOrphans, 1) {
		var victim *orphan
		for _, o := range m.orphans {
			if victim == nil || o.expires.Before(victim.expires) {
				victim = o
			}
		}
		m.removeOrphanLocked(victim.id)
	}
	o := &orphan{tx: tx, id: id, peer: peer, expires: time.Now().Add(OrphanExpiry)}
	m.orphans[id] = o
	for _, in := range tx.Inputs {
		set := m.orphByPrev[in.Prev.TxID]
		if set == nil {
			set = map[types.Hash]struct{}{}
			m.orphByPrev[in.Prev.TxID] = set
		}
		set[id] = struct{}{}
	}
	return true
}

func (m *Mempool) removeOrphanLocked(id types.Hash) *orphan {
	o := m.orphans[id]
	if o == nil {
		return nil
	}
	delete(m.orphans, id)
	for _, in := range o.tx.Inputs {
		if set := m.orphByPrev[in.Prev.TxID]; set != nil {
			delete(set, id)
			if len(set) == 0 {
				delete(m.orphByPrev, in.Prev.TxID)
			}
		}
	}
	return o
}

func (m *Mempool) expireOrphansLocked(now time.Time) int {
	n := 0
	for id, o := range m.orphans {
		if now.After(o.expires) {
			m.removeOrphanLocked(id)
			n++
		}
	}
	return n
}

// HaveOrphan reports whether id is in the orphan pool.
func (m *Mempool) HaveOrphan(id types.Hash) bool {
	m.omu.Lock()
	defer m.omu.Unlock()
	_, ok := m.orphans[id]
	return ok
}

// OrphanCount returns the size of the orphan pool.
func (m *Mempool) OrphanCount() int {
	m.omu.Lock()
	defer m.omu.Unlock()
	return len(m.orphans)
}

// RemoveOrphansFrom drops the orphans relayed by peer (called when it disconnects).
func (m *Mempool) RemoveOrphansFrom(peer uint64) {
	m.omu.Lock()
	defer m.omu.Unlock()
	for id, o := range m.orphans {
		if o.peer == peer {
			m.removeOrphanLocked(id)
		}
	}
}

// resolveOrphans retries the orphans spending outputs of parent (and, recursively, of what they unlock).
func (m *Mempool) resolveOrphans(parent types.Hash) {
	queue := []types.Hash{parent}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		m.omu.Lock()
		var kids []*orphan
		for id := range m.orphByPrev[p] {
			kids = append(kids, m.removeOrphanLocked(id))
		}
		m.omu.Unlock()
		for _, o := range kids {
			if o == nil {
				continue
			}
			d, err := m.accept(o.tx)
			switch {
			case err == nil:
				if m.OnAccept != nil {
					m.OnAccept(o.tx)
				}
				queue = append(queue, d.ID)
			case errors.Is(err, ErrMissing):
				m.AddOrphan(o.tx, o.peer) // still waiting for another parent
			}
		}
	}
}

func (m *Mempool) accept(tx *types.Tx) (*TxDesc, error) {
	id := tx.TxID()
	size := len(tx.Bytes())
	if tx.IsCoinbase() {
		return nil, fmt.Errorf("%w: coinbase", ErrNonStandard)
	}
	if size > MaxStandardTxSize {
		return nil, fmt.Errorf("%w: tx-size", ErrNonStandard)
	}
	if err := consensus.CheckTxSanity(tx); err != nil {
		return nil, err
	}
	if tx.Version < 1 || tx.Version > 2 {
		return nil, fmt.Errorf("%w: version", ErrNonStandard)
	}
	for _, o := range tx.Outputs {
		if !IsP2PKH(o.ScriptPubKey) {
			return nil, fmt.Errorf("%w: scriptpubkey", ErrNonStandard)
		}
		if o.Value < DustLimit {
			return nil, fmt.Errorf("%w: dust", ErrNonStandard)
		}
	}
	p := m.chain.Params()
	tip := m.chain.Tip()
	nextHeight := tip.Height + 1
	if !consensus.IsFinalTx(tx, nextHeight, tip.MedianTimePast()) {
		return nil, ErrNonFinal
	}
	utxo := m.chain.Utxo()

	// Everything cheap first, signatures last and outside the lock. The legacy signature hash is quadratic in
	// the transaction size, so a transaction that will be refused anyway (conflict, missing input, low fee)
	// must never reach it, and a large one must not hold the pool lock while it is verified.
	m.mu.Lock()
	res, err := m.resolveLocked(tx, id, size, utxo, nextHeight, p)
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	// At most maxVerifiers transactions are verified at once, so transactions sent through many connections
	// cannot occupy every core (before signatures left the lock, the lock held this to one).
	verifySlots <- struct{}{}
	for i := range tx.Inputs {
		if err := consensus.VerifyP2PKH(tx, i, res.scripts[i]); err != nil {
			<-verifySlots
			return nil, fmt.Errorf("mandatory-script-verify-flag-failed: input %d: %v", i, err)
		}
	}
	<-verifySlots
	m.mu.Lock()
	defer m.mu.Unlock()
	// The pool or the chain may have changed while the signatures were checked: resolve again and require the
	// same spent scripts and values (the signatures cover the scripts; the fee depends on the values).
	again, err := m.resolveLocked(tx, id, size, m.chain.Utxo(), m.chain.Tip().Height+1, p)
	if err != nil {
		return nil, err
	}
	if again.fee != res.fee || len(again.scripts) != len(res.scripts) {
		return nil, ErrMissing
	}
	for i := range again.scripts {
		if !bytes.Equal(again.scripts[i], res.scripts[i]) {
			return nil, ErrMissing
		}
	}
	fee, parents := again.fee, again.parents
	d := &TxDesc{Tx: tx, ID: id, Fee: fee, Size: size, Added: time.Now(), parents: parents}
	m.add(d)
	if m.bytes > m.MaxBytes {
		m.evict()
		if _, ok := m.pool[id]; !ok {
			return nil, ErrFull
		}
	}
	return d, nil
}

// maxVerifiers bounds the transactions whose signatures are being verified at the same time, process-wide.
const maxVerifiers = 2

var verifySlots = make(chan struct{}, maxVerifiers)

// resolved is what accept learns about a transaction's inputs without checking any signature.
type resolved struct {
	scripts [][]byte // spent script of each input
	parents []types.Hash
	fee     int64
}

// resolveLocked runs every acceptance check that needs no signature: duplicate, already in the chain, conflicts,
// inputs present (pool or UTXO set), coinbase maturity, standard spent scripts, value and fee. m.mu must be held.
func (m *Mempool) resolveLocked(tx *types.Tx, id types.Hash, size int, utxo *store.UtxoSet, nextHeight int64, p *consensus.Params) (*resolved, error) {
	if _, ok := m.pool[id]; ok {
		return nil, ErrDuplicate
	}
	if _, ok := utxo.Get(types.OutPoint{TxID: id, Index: 0}); ok {
		return nil, ErrInChain
	}
	res := &resolved{scripts: make([][]byte, len(tx.Inputs))}
	var in int64
	for i, txin := range tx.Inputs {
		if other, ok := m.spends[txin.Prev]; ok {
			return nil, fmt.Errorf("%w: input %d already spent by %s", ErrConflict, i, other)
		}
		var script []byte
		var value int64
		if pd, ok := m.pool[txin.Prev.TxID]; ok {
			if int(txin.Prev.Index) >= len(pd.Tx.Outputs) {
				return nil, fmt.Errorf("%w: bad output index", ErrMissing)
			}
			o := pd.Tx.Outputs[txin.Prev.Index]
			script, value = o.ScriptPubKey, o.Value
			res.parents = append(res.parents, pd.ID)
		} else {
			e, ok := utxo.Get(txin.Prev)
			if !ok {
				return nil, ErrMissing
			}
			if e.Coinbase && nextHeight-e.Height < int64(p.CoinbaseMaturity) {
				return nil, errors.New("bad-txns-premature-spend-of-coinbase")
			}
			script, value = e.Script, e.Value
		}
		if !IsP2PKH(script) {
			return nil, fmt.Errorf("%w: input %d spends non-P2PKH output", ErrNonStandard, i)
		}
		res.scripts[i] = script
		in += value
	}
	var out int64
	for _, o := range tx.Outputs {
		out += o.Value
	}
	if out > in {
		return nil, errors.New("bad-txns-in-belowout")
	}
	res.fee = in - out
	if res.fee*1000 < m.MinRelayFee*int64(size) {
		return nil, fmt.Errorf("%w: fee %d for %d bytes (min %d sat/kB)", ErrLowFee, res.fee, size, m.MinRelayFee)
	}
	return res, nil
}

func (m *Mempool) add(d *TxDesc) {
	m.pool[d.ID] = d
	for _, in := range d.Tx.Inputs {
		m.spends[in.Prev] = d.ID
	}
	m.bytes += d.Size
}

// removeLocked removes a tx and (if withDescendants) everything spending its outputs.
func (m *Mempool) removeLocked(id types.Hash, withDescendants bool) {
	d, ok := m.pool[id]
	if !ok {
		return
	}
	delete(m.pool, id)
	m.bytes -= d.Size
	for _, in := range d.Tx.Inputs {
		if m.spends[in.Prev] == id {
			delete(m.spends, in.Prev)
		}
	}
	if withDescendants {
		for i := range d.Tx.Outputs {
			if child, ok := m.spends[types.OutPoint{TxID: id, Index: uint32(i)}]; ok {
				m.removeLocked(child, true)
			}
		}
	}
}

// evict removes lowest-feerate transactions (with descendants) until under MaxBytes.
func (m *Mempool) evict() {
	for m.bytes > m.MaxBytes && len(m.pool) > 0 {
		var worst *TxDesc
		for _, d := range m.pool {
			if worst == nil || d.FeeRate() < worst.FeeRate() {
				worst = d
			}
		}
		m.removeLocked(worst.ID, true)
	}
}

// Remove drops a transaction and its descendants.
func (m *Mempool) Remove(id types.Hash) {
	m.mu.Lock()
	m.removeLocked(id, true)
	m.mu.Unlock()
}

// Expire drops transactions older than Expiry.
func (m *Mempool) Expire() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, d := range m.pool {
		if time.Since(d.Added) > m.Expiry {
			m.removeLocked(id, true)
			n++
		}
	}
	m.omu.Lock()
	n += m.expireOrphansLocked(time.Now())
	m.omu.Unlock()
	return n
}

// BlockConnected removes confirmed and conflicting transactions.
func (m *Mempool) BlockConnected(b *types.Block, idx *consensus.BlockIndex) {
	m.blockConnected(b)
	// Orphans whose parents were just confirmed.
	for _, tx := range b.Txs {
		m.omu.Lock()
		_, waiting := m.orphByPrev[tx.TxID()]
		m.omu.Unlock()
		if waiting {
			m.resolveOrphans(tx.TxID())
		}
	}
}

func (m *Mempool) blockConnected(b *types.Block) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, tx := range b.Txs {
		id := tx.TxID()
		if _, ok := m.pool[id]; ok {
			m.removeLocked(id, false)
		}
		if tx.IsCoinbase() {
			continue
		}
		for _, in := range tx.Inputs {
			if other, ok := m.spends[in.Prev]; ok { // conflict: double spend confirmed in the block
				m.removeLocked(other, true)
			}
		}
	}
	// Recompute in-pool parent links (parents may have been confirmed).
	for _, d := range m.pool {
		ps := d.parents[:0]
		for _, p := range d.parents {
			if _, ok := m.pool[p]; ok {
				ps = append(ps, p)
			}
		}
		d.parents = ps
	}
}

// BlockDisconnected returns the block's transactions to the pool when still valid.
func (m *Mempool) BlockDisconnected(b *types.Block, _ *consensus.BlockIndex) {
	for _, tx := range b.Txs[1:] {
		m.accept(tx)
	}
	m.revalidate()
}

// revalidate runs after a block left the main chain. A pool transaction may spend an output of a transaction
// that was confirmed in that block: the parent is back in the pool (the link must exist again, so templates put
// it first) or gone (the child must go too). A coinbase output may also be immature again when the new tip is
// lower. Without this, every block built from the pool could be invalid.
func (m *Mempool) revalidate() {
	p := m.chain.Params()
	nextHeight := m.chain.Tip().Height + 1
	utxo := m.chain.Utxo()
	m.mu.Lock()
	defer m.mu.Unlock()
	var bad []types.Hash
	for id, d := range m.pool {
		d.parents = d.parents[:0]
		ok := true
		for _, in := range d.Tx.Inputs {
			if pd, inPool := m.pool[in.Prev.TxID]; inPool {
				if int(in.Prev.Index) >= len(pd.Tx.Outputs) {
					ok = false
					break
				}
				d.parents = append(d.parents, pd.ID)
				continue
			}
			e, found := utxo.Get(in.Prev)
			if !found || (e.Coinbase && nextHeight-e.Height < int64(p.CoinbaseMaturity)) {
				ok = false
				break
			}
		}
		if !ok {
			bad = append(bad, id)
		}
	}
	for _, id := range bad {
		m.removeLocked(id, true)
	}
}

// Has reports whether a tx is pooled.
func (m *Mempool) Has(id types.Hash) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.pool[id]
	return ok
}

// Get returns a pooled tx.
func (m *Mempool) Get(id types.Hash) *types.Tx {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if d, ok := m.pool[id]; ok {
		return d.Tx
	}
	return nil
}

// Desc returns a copy of the descriptor of a pooled tx (nil if absent).
func (m *Mempool) Desc(id types.Hash) *TxDesc {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if d, ok := m.pool[id]; ok {
		cp := *d
		return &cp
	}
	return nil
}

// IsSpent reports whether a pooled tx spends op.
func (m *Mempool) IsSpent(op types.OutPoint) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.spends[op]
	return ok
}

// Txs returns all pooled descriptors.
func (m *Mempool) Txs() []*TxDesc {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*TxDesc, 0, len(m.pool))
	for _, d := range m.pool {
		out = append(out, d)
	}
	return out
}

// Info returns (count, bytes).
func (m *Mempool) Info() (int, int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.pool), m.bytes
}

// SelectForBlock returns transactions ordered by feerate (parents always before children) totalling at most
// maxBytes, and the sum of their fees.
func (m *Mempool) SelectForBlock(maxBytes int) ([]*types.Tx, int64) {
	return m.SelectForBlockAt(maxBytes, -1, 0)
}

// SelectForBlockAt is SelectForBlock for a block at height whose previous block has median time past mtp: a
// transaction that is not final there is left out, with everything that spends it (height < 0: no such check).
// Accept already refuses non-final transactions; this second check covers a tip that moved back (reorg).
func (m *Mempool) SelectForBlockAt(maxBytes int, height, mtp int64) ([]*types.Tx, int64) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cands := make([]*TxDesc, 0, len(m.pool))
	for _, d := range m.pool {
		cands = append(cands, d)
	}
	sort.Slice(cands, func(i, j int) bool {
		ri, rj := cands[i].FeeRate(), cands[j].FeeRate()
		if ri != rj {
			return ri > rj
		}
		return cands[i].Added.Before(cands[j].Added)
	})
	included := map[types.Hash]bool{}
	var txs []*types.Tx
	var fees int64
	size := 0
	for progress := true; progress; {
		progress = false
		for _, d := range cands {
			if included[d.ID] || size+d.Size > maxBytes {
				continue
			}
			if height >= 0 && !consensus.IsFinalTx(d.Tx, height, mtp) {
				continue
			}
			ok := true
			for _, p := range d.parents {
				if !included[p] {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
			included[d.ID] = true
			txs = append(txs, d.Tx)
			fees += d.Fee
			size += d.Size
			progress = true
		}
	}
	return txs, fees
}
