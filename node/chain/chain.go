// Package chain is the node's chain manager glue: it drives consensus.Chain (block tree, best chain by
// geometric weight, finality-respecting reorgs) and keeps the persistent state in step with it: blocks and undo
// data in store.BlockStore, the UTXO set in store.UtxoSet (snapshot + replay crash recovery), and the AuxPoW
// parent registry (SPEC §8).
//
// Flow for a block: sanity (context-free, incl. pow/auxpow) -> AcceptHeader (pow, LWMA bits, time, max
// consecutive) -> CheckContextual (BIP34, finality of txs) -> store -> consensus Connect -> apply the returned
// (disconnected, connected) lists to the UTXO set with full tx validation (inputs exist, maturity, P2PKH scripts,
// values, coinbase <= reward + fees). A block failing UTXO validation is Invalidate()d and the best valid
// alternative is applied instead.
package chain

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/store"
)

var (
	ErrDuplicate    = errors.New("duplicate block")
	ErrOrphan       = errors.New("orphan block (unknown parent)")
	ErrKnownInvalid = errors.New("block is known to be invalid")
)

// RuleError is a consensus violation; Ban is the misbehaviour score the relaying peer deserves.
type RuleError struct {
	Err error
	Ban int
}

func (e *RuleError) Error() string { return e.Err.Error() }
func (e *RuleError) Unwrap() error { return e.Err }

func ruleErr(ban int, err error) error { return &RuleError{Err: err, Ban: ban} }

// BanScore returns the misbehaviour score an error deserves (0 = not the peer's fault).
// ErrStorage: reading or writing the node's own files failed while applying a block. The block is not at fault and
// is never marked invalid; the operator must fix the disk and restart.
var ErrStorage = errors.New("chain: storage error")

// ErrOutOfSync: the applied chain (UTXO set) is behind the consensus tip, which happens after a storage error. Like
// ErrStorage it says nothing about the block being processed.
var ErrOutOfSync = errors.New("chain: applied chain behind the consensus tip")

func BanScore(err error) int {
	var re *RuleError
	if errors.As(err, &re) {
		return re.Ban
	}
	if errors.Is(err, ErrKnownInvalid) {
		return 100
	}
	return 0
}

// Listener receives chain events, called synchronously after the chain lock is released, in order.
type Listener interface {
	BlockConnected(b *types.Block, idx *consensus.BlockIndex)
	BlockDisconnected(b *types.Block, idx *consensus.BlockIndex)
}

type event struct {
	connect bool
	b       *types.Block
	idx     *consensus.BlockIndex
}

const (
	maxOrphans     = 256
	maxOrphanBytes = 32 << 20 // orphan blocks carry no checked PoW: 256 x 4 MB payloads would be 1 GB
	snapshotEvery  = 100
	snapshotMaxAge = 5 * time.Minute

	// MinBlocksToKeep is the minimum number of recent blocks a pruned node keeps (Bitcoin's MIN_BLOCKS_TO_KEEP).
	MinBlocksToKeep = 288
	// MinPruneTarget is the smallest accepted -prune target in bytes (Bitcoin's 550 MB).
	MinPruneTarget = 550 << 20
)

// Options of a chain manager.
type Options struct {
	// PruneTarget > 0 enables pruning: old blk/rev file pairs are deleted to keep the block files under this many
	// bytes. Only blocks below the last final block (SPEC §7) and below tip-MinBlocksToKeep are pruned, so the
	// undo data of every reorg the node can still perform is kept.
	PruneTarget int64
	// NoTxIndex disables the persistent transaction index (getrawtransaction then only sees the mempool).
	NoTxIndex bool
	// MaxBlockFile is the blk file size limit (default store.DefaultMaxFileSize; tests use small files).
	MaxBlockFile int64
	// NoSync disables fsync (tests and benchmarks only).
	NoSync bool
}

// Chain is the node chain manager. All exported methods are safe for concurrent use.
type Chain struct {
	mu        sync.RWMutex
	listenMu  sync.Mutex
	p         *consensus.Params
	dir       string
	cc        *consensus.Chain
	st        *store.BlockStore
	utxo      *store.UtxoSet
	main      []*consensus.BlockIndex // applied chain (always consistent with the UTXO set)
	registry  *consensus.Registry
	orphans   map[types.Hash]*types.Block
	orphPrev  map[types.Hash][]types.Hash
	orphFIFO  []types.Hash
	orphSize  map[types.Hash]int
	orphBytes int
	txidx     *store.TxIndex // nil when disabled
	opt       Options

	listeners []Listener
	pending   []event

	rx rxPolicy    // RandomX seed-cache DoS policy (randomx_policy.go)
	lp lightPolicy // KAWPOW/FiroPoW light-cache DoS policy (lightctx_policy.go)
	// Finality hold (finality_hold.go): finality does not advance before holdUntil; holdSaved is the value on disk.
	holdUntil, holdSaved int64
	// lightPinsDirty: a kawpow/firopow block was connected; maybeSnapshot refreshes the pinned epochs.
	lightPinsDirty bool

	sinceSnap int
	lastSnap  time.Time
	// Now returns the network-adjusted unix time (overridable).
	Now func() int64
	Log *log.Logger
}

// Open opens (or initializes) the chain in dir, recovering the UTXO set from the snapshot or from blocks.
func Open(dir string, p *consensus.Params, logger *log.Logger) (*Chain, error) {
	return OpenWithOptions(dir, p, logger, Options{})
}

// OpenWithOptions is Open with explicit options.
func OpenWithOptions(dir string, p *consensus.Params, logger *log.Logger, opt Options) (*Chain, error) {
	if opt.PruneTarget > 0 && opt.PruneTarget < MinPruneTarget && opt.MaxBlockFile == 0 {
		return nil, fmt.Errorf("prune target %d MB is below the minimum of %d MB", opt.PruneTarget>>20, MinPruneTarget>>20)
	}
	st, err := store.OpenBlockStoreOpts(dir, store.Options{MaxFileSize: opt.MaxBlockFile, NoSync: opt.NoSync})
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = log.Default()
	}
	c := &Chain{
		p: p, dir: dir, st: st, utxo: store.NewUtxoSet(), cc: consensus.NewTrackedChain(p), registry: consensus.NewRegistry(),
		orphans: map[types.Hash]*types.Block{}, orphPrev: map[types.Hash][]types.Hash{}, orphSize: map[types.Hash]int{}, opt: opt,
		Now: func() int64 { return time.Now().Unix() }, Log: logger, lastSnap: time.Now(), lp: newLightPolicy(),
	}
	if !opt.NoTxIndex {
		if c.txidx, err = store.OpenTxIndex(dir); err != nil {
			st.Close()
			return nil, err
		}
		c.txidx.SetNoSync(opt.NoSync)
	}
	if err := c.load(); err != nil {
		st.Close()
		if c.txidx != nil {
			c.txidx.Close()
		}
		return nil, err
	}
	return c, nil
}

// TxIndexEnabled reports whether the persistent transaction index is on.
func (c *Chain) TxIndexEnabled() bool { return c.txidx != nil }

// Pruning reports whether pruning is enabled.
func (c *Chain) Pruning() bool { return c.opt.PruneTarget > 0 }

func (c *Chain) Params() *consensus.Params     { return c.p }
func (c *Chain) Utxo() *store.UtxoSet          { return c.utxo }
func (c *Chain) Store() *store.BlockStore      { return c.st }
func (c *Chain) Registry() *consensus.Registry { return c.registry }

// Subscribe registers a listener.
func (c *Chain) Subscribe(l Listener) {
	c.listenMu.Lock()
	c.listeners = append(c.listeners, l)
	c.listenMu.Unlock()
}

// ---- startup

func (c *Chain) load() error {
	g := c.p.Genesis
	gh := g.Hash()
	if !c.st.HasBlock(gh) {
		if err := c.st.PutBlock(g, store.BlockMeta{Height: 0, ParentHeight: -1}); err != nil {
			return err
		}
	}
	// Rebuild the block tree from the persistent block index (no block is read). Stored blocks passed full checks
	// when received, so headers are re-indexed without PoW/time checks; UTXO validation is redone on replay.
	n := 0
	for _, m := range c.st.Index() {
		if m.Hash == gh || m.Has(store.StatusInvalid) || !m.Has(store.StatusHaveData) {
			continue
		}
		prev := c.cc.Get(m.Header.PrevBlock)
		if prev == nil || prev.IsInvalid() {
			continue
		}
		idx, err := c.cc.AcceptStoredHeader(m.Header, nil)
		if err != nil {
			continue
		}
		if idx.HasAuxPow {
			idx.ParentTag, idx.ParentHash, idx.ParentHeight = m.ParentTag, m.ParentHash, m.ParentHeight
		}
		c.cc.Connect(idx) // marks data; the tip may move (errors such as below-final are fine here)
		n++
	}
	genesis := c.cc.Genesis()
	// UTXO recovery: snapshot + replay to the consensus tip, else full rebuild from genesis.
	if err := c.recoverFromSnapshot(); err != nil {
		if ph := c.st.PruneHeight(); ph >= 0 {
			return fmt.Errorf("chain: UTXO snapshot not usable (%v) and blocks up to height %d are pruned: "+
				"delete %s and resynchronize", err, ph, c.dir)
		}
		c.Log.Printf("chain: UTXO snapshot not usable (%v): rebuilding from %d stored blocks", err, n)
		c.utxo.Reset()
		if _, err := c.utxo.ApplyBlock(&types.Block{Header: genesis.Header}, 0); err != nil {
			return err
		}
		c.main = []*consensus.BlockIndex{genesis}
		if err := c.syncToConsensus(); err != nil {
			return err
		}
	}
	c.pending = nil
	// Parent registry from the applied main chain (index entries carry the parent info).
	for _, idx := range c.main[1:] {
		if !idx.HasAuxPow {
			continue
		}
		m, ok := c.st.Meta(idx.Hash)
		if !ok {
			continue
		}
		c.registry.Record(consensus.RegistryEntry{Tag: m.ParentTag, ParentHash: m.ParentHash, ParentPrev: m.ParentPrev,
			ParentHeight: m.ParentHeight, VeinHeight: idx.Height, VeinHash: idx.Hash})
	}
	if err := c.loadTxIndex(); err != nil {
		return err
	}
	c.Log.Printf("chain: %s loaded, tip %s height %d, %d utxos", c.p.Name, c.tip().Hash, c.tip().Height, c.utxo.Len())
	return c.saveSnapshot()
}

// loadTxIndex compacts the transaction index when needed and (re)builds it when it is empty but the chain is not
// (index enabled on an existing data directory).
func (c *Chain) loadTxIndex() error {
	if c.txidx == nil {
		return nil
	}
	if c.txidx.Len() == 0 && len(c.main) > 1 {
		c.Log.Printf("chain: building the transaction index (%d blocks)", len(c.main))
		for _, idx := range c.main {
			raw, err := c.st.GetBlockBytes(idx.Hash)
			if errors.Is(err, store.ErrPruned) {
				continue
			}
			if err != nil {
				return fmt.Errorf("chain: txindex: read %s: %w", idx.Hash, err)
			}
			b, err := types.DeserializeBlock(bytes.NewReader(raw))
			if err != nil {
				return err
			}
			if err := c.txidx.AddBlock(b, raw); err != nil {
				return err
			}
		}
		return c.txidx.Flush()
	}
	if c.txidx.NeedsCompaction() {
		return c.txidx.Compact(func(h types.Hash) bool { return c.inMain(c.cc.Get(h)) })
	}
	return nil
}

// saveSnapshot makes the transaction index durable, then writes the UTXO snapshot.
func (c *Chain) saveSnapshot() error {
	if c.txidx != nil {
		if err := c.txidx.Flush(); err != nil {
			return err
		}
	}
	return c.utxo.SaveSnapshot(c.dir)
}

func (c *Chain) recoverFromSnapshot() error {
	if err := c.utxo.LoadSnapshot(c.dir); err != nil {
		return err
	}
	th, height := c.utxo.Tip()
	idx := c.cc.Get(th)
	if idx == nil || idx.Height != height || !idx.HaveData() {
		return fmt.Errorf("snapshot tip %s not in the block index", th)
	}
	c.main = make([]*consensus.BlockIndex, idx.Height+1)
	for x := idx; x != nil; x = x.Parent {
		c.main[x.Height] = x
	}
	c.loadFinalityHold()
	c.setApplied(c.tip()) // the snapshot's blocks were validated when they were first applied
	return c.syncToConsensus()
}

// syncToConsensus moves the applied chain (UTXO set) to the consensus tip, invalidating blocks that fail.
func (c *Chain) syncToConsensus() error {
	for i := 0; i < 1000; i++ {
		target := c.cc.Tip()
		// Fork point between the applied chain and the consensus tip.
		fork := target
		for fork != nil && !(fork.Height < int64(len(c.main)) && c.main[fork.Height] == fork) {
			fork = fork.Parent
		}
		if fork == nil {
			return errors.New("chain: applied chain does not share genesis with consensus")
		}
		var disc []*consensus.BlockIndex
		for h := c.tip().Height; h > fork.Height; h-- {
			disc = append(disc, c.main[h])
		}
		var conn []*consensus.BlockIndex
		for x := target; x != fork; x = x.Parent {
			conn = append([]*consensus.BlockIndex{x}, conn...)
		}
		failed, err := c.apply(disc, conn)
		if err == nil {
			return nil
		}
		if failed == nil {
			return err // I/O-level failure
		}
		c.Log.Printf("chain: block %s invalid during replay: %v", failed.Hash, err)
		c.invalidate(failed)
	}
	return errors.New("chain: could not reach a valid tip")
}

// ---- applying consensus decisions to the UTXO set

// apply disconnects disc (tip downwards; blocks not applied are skipped) then connects conn (ascending).
// On a validation failure it returns the failing block; already-connected blocks stay connected.
func (c *Chain) apply(disc, conn []*consensus.BlockIndex) (*consensus.BlockIndex, error) {
	for _, idx := range disc {
		if c.tip() != idx {
			continue // never applied
		}
		if err := c.disconnectTip(); err != nil {
			return nil, fmt.Errorf("disconnect %s: %w", idx.Hash, err)
		}
		c.setApplied(c.tip())
	}
	for _, idx := range conn {
		if idx.Parent != c.tip() {
			if c.tip() == idx || (idx.Height < int64(len(c.main)) && c.main[idx.Height] == idx) {
				continue // already applied
			}
			// This describes the node's own state (the applied chain is behind the consensus tip, as after a
			// storage error), not the block: nil block = never invalidated, never a ban.
			return nil, fmt.Errorf("%w: block %s does not extend the applied tip", ErrOutOfSync, idx.Hash)
		}
		b, err := c.st.GetBlock(idx.Hash)
		if err != nil {
			// A read failure says nothing about the block: never mark it invalid (nil block = fatal for the caller).
			return nil, fmt.Errorf("%w: read block %s: %v", ErrStorage, idx.Hash, err)
		}
		if err := c.connectBlock(b, idx); err != nil {
			if errors.Is(err, ErrStorage) {
				return nil, err
			}
			return idx, err
		}
		c.setApplied(idx) // finality only ever covers blocks that passed the UTXO checks
		c.pending = append(c.pending, event{connect: true, b: b, idx: idx})
		if idx.Algo == types.AlgoKawPow || idx.Algo == types.AlgoFiroPow {
			c.lightPinsDirty = true
		}
	}
	// The per-block calls above miss one case: a branch connected in bulk whose last block failed. While its valid
	// blocks connected, the consensus tip was still the failing block, so finality did not move; invalidate() then
	// settles the consensus tip on blocks that are already applied, with nothing left to connect. Settle finality on
	// the applied tip whenever apply() ends well (SetApplied does nothing unless that tip is the consensus tip).
	// Reported by Mehmet, 2026-12-23.
	c.setApplied(c.tip())
	return nil, nil
}

// invalidate marks idx invalid everywhere and applies the resulting consensus switch.
func (c *Chain) invalidate(idx *consensus.BlockIndex) error {
	c.st.MarkInvalid(idx.Hash, &idx.Header, idx.Height)
	disc, conn, err := c.cc.Invalidate(idx)
	if err != nil && !errors.Is(err, consensus.ErrReorgBelowFinal) {
		return err
	}
	if failed, aerr := c.apply(disc, conn); aerr != nil {
		if failed == nil {
			return aerr
		}
		c.Log.Printf("chain: block %s invalid: %v", failed.Hash, aerr)
		return c.invalidate(failed)
	}
	return nil
}

func (c *Chain) disconnectTip() error {
	idx := c.tip()
	if idx.Height == 0 {
		return errors.New("cannot disconnect genesis")
	}
	b, err := c.st.GetBlock(idx.Hash)
	if err != nil {
		return err
	}
	raw, err := c.st.GetUndo(idx.Hash)
	if err != nil {
		return err
	}
	undo, err := store.DecodeUndo(raw)
	if err != nil {
		return err
	}
	if err := c.utxo.UndoBlock(b, undo); err != nil {
		return err
	}
	c.main = c.main[:len(c.main)-1]
	c.sinceSnap++
	c.pending = append(c.pending, event{connect: false, b: b, idx: idx})
	return nil
}

// connectBlock fully validates b's transactions against the UTXO set and applies it on top of the tip.
func (c *Chain) connectBlock(b *types.Block, idx *consensus.BlockIndex) error {
	prev := idx.Parent
	height := idx.Height
	created := map[types.OutPoint]store.UtxoEntry{}
	spent := map[types.OutPoint]bool{}
	var fees int64
	for ti, tx := range b.Txs {
		if ti == 0 {
			continue
		}
		id := tx.TxID()
		var in int64
		for i, txin := range tx.Inputs {
			if spent[txin.Prev] {
				return fmt.Errorf("tx %s double-spends %s:%d inside the block", id, txin.Prev.TxID, txin.Prev.Index)
			}
			e, ok := created[txin.Prev]
			if !ok {
				e, ok = c.utxo.Get(txin.Prev)
			}
			if !ok {
				return fmt.Errorf("tx %s spends missing or spent output %s:%d", id, txin.Prev.TxID, txin.Prev.Index)
			}
			if e.Coinbase && height-e.Height < int64(c.p.CoinbaseMaturity) {
				return fmt.Errorf("tx %s spends an immature coinbase (%d confirmations)", id, height-e.Height)
			}
			if err := consensus.VerifyP2PKH(tx, i, e.Script); err != nil {
				return fmt.Errorf("tx %s input %d: %w", id, i, err)
			}
			in += e.Value
			if in > consensus.MaxMoney {
				return fmt.Errorf("tx %s input value out of range", id)
			}
			spent[txin.Prev] = true
		}
		var out int64
		for _, o := range tx.Outputs {
			out += o.Value
		}
		if out > in {
			return fmt.Errorf("tx %s spends more than its inputs", id)
		}
		fees += in - out
		for i, o := range tx.Outputs {
			created[types.OutPoint{TxID: id, Index: uint32(i)}] = store.UtxoEntry{Value: o.Value, Script: o.ScriptPubKey, Height: height}
		}
	}
	reward := consensus.BlockReward(prev, idx.Algo, c.p)
	if err := consensus.CheckCoinbaseValue(b, reward, fees); err != nil {
		return fmt.Errorf("%w (reward %d, fees %d)", err, reward, fees)
	}
	if err := consensus.CheckDevFund(b, height, reward, c.p); err != nil { // also in CheckContextual; kept for reorgs/reloads
		return err
	}
	undo, err := c.utxo.ApplyBlock(b, height)
	if err != nil {
		return err
	}
	if err := c.st.PutUndo(idx.Hash, undo.Bytes()); err != nil {
		c.utxo.UndoBlock(b, undo)
		return fmt.Errorf("%w: write undo data of %s: %v", ErrStorage, idx.Hash, err)
	}
	c.main = append(c.main, idx)
	c.sinceSnap++
	if c.txidx != nil {
		if err := c.txidx.AddBlock(b, b.Bytes()); err != nil {
			c.Log.Printf("chain: txindex write failed: %v", err)
		}
	}
	if b.Header.IsAuxPow() && b.AuxPow != nil {
		for _, a := range c.registry.Record(consensus.NewRegistryEntry(&b.Header, b.AuxPow, height)) {
			c.Log.Printf("registry ALERT: parent %q reorg at height %d, depth %d (deep=%v)", tagString(a.Tag), a.ParentHeight, a.Depth, a.Deep)
		}
	}
	return nil
}

func tagString(t [8]byte) string {
	n := 0
	for n < 8 && t[n] != 0 {
		n++
	}
	return string(t[:n])
}

// ---- block processing

// ProcessBlock validates and stores a block and activates the best chain. Orphans are kept (bounded) and
// processed when their parent arrives. Returns nil (accepted: on the main chain or stored on a side branch),
// ErrOrphan, ErrDuplicate, ErrKnownInvalid or a *RuleError.
func (c *Chain) ProcessBlock(b *types.Block) error {
	c.prewarmRandomX(b) // RandomX parent hash with a resident seed cache: computed before taking c.mu
	c.mu.Lock()
	err := c.processBlock(b)
	if err == nil {
		c.processOrphans(b.Hash())
	}
	if len(c.rx.deferred) > 0 {
		c.retryDeferredLocked()
	}
	if len(c.lp.deferred) > 0 {
		c.retryDeferredLightLocked()
	}
	c.maybeSnapshot()
	evs := c.pending
	c.pending = nil
	c.mu.Unlock()
	c.dispatch(evs)
	// Light-cache builds requested under the lock run now, without it (lightctx_policy.go rule 3).
	if e, served := c.runLightBuilds(b.Hash()); served {
		err = e
	}
	if errors.Is(err, errLightBuild) {
		err = ErrLightDeferred // the build kept being evicted: retried later, no ban
	}
	return err
}

func (c *Chain) dispatch(evs []event) {
	if len(evs) == 0 {
		return
	}
	c.listenMu.Lock()
	ls := append([]Listener(nil), c.listeners...)
	c.listenMu.Unlock()
	for _, e := range evs {
		for _, l := range ls {
			if e.connect {
				l.BlockConnected(e.b, e.idx)
			} else {
				l.BlockDisconnected(e.b, e.idx)
			}
		}
	}
}

func (c *Chain) processBlock(b *types.Block) error {
	h := b.Hash()
	if idx := c.cc.Get(h); idx != nil {
		if idx.IsInvalid() {
			return ErrKnownInvalid
		}
		if idx.HaveData() {
			return ErrDuplicate
		}
	}
	if _, ok := c.orphans[h]; ok {
		return ErrOrphan
	}
	prev := c.cc.Get(b.Header.PrevBlock)
	if prev == nil {
		// No PoW work for orphans (bounded pool); they are fully checked when the parent arrives.
		size := len(b.Bytes())
		if size > consensus.MaxBlockSize {
			return ruleErr(100, fmt.Errorf("block %s: %w (%d bytes)", h, consensus.ErrBlockTooLarge, size))
		}
		c.addOrphan(b, size)
		return ErrOrphan
	}
	if prev.IsInvalid() {
		return ruleErr(100, fmt.Errorf("block %s builds on an invalid block", h))
	}
	// AcceptHeader first: it runs the cheap bounds checks (e.g. kawpow epoch) before any PoW work, then the PoW
	// (direct or AuxPoW) and the contextual header rules.
	now := c.Now()
	// RandomX DoS policy (randomx_policy.go): decides whether verifying this block may build a seed cache.
	built, err := c.randomXAdmit(b, prev, now)
	if err != nil {
		return err
	}
	if err := c.lightAdmit(b, prev, now); err != nil {
		return err
	}
	idx, err := c.cc.AcceptHeader(b.Header, b.AuxPow, now)
	if err != nil {
		if errors.Is(err, consensus.ErrTimeTooNew) {
			return ruleErr(0, fmt.Errorf("block %s: %w", h, err))
		}
		if errors.Is(err, consensus.ErrInvalidBlock) {
			return ErrKnownInvalid
		}
		if errors.Is(err, consensus.ErrForkBelowFinal) {
			// Not stored, not verified; no ban: a node coming back from a stale fork sends these in good faith.
			return ruleErr(0, fmt.Errorf("block %s: %w", h, err))
		}
		if built && errors.Is(err, consensus.ErrAuxParentPow) {
			return c.randomXPowError(h, err)
		}
		return ruleErr(100, fmt.Errorf("block %s header rejected: %w", h, err))
	}
	// Body checks. A body failure does not invalidate the header (the body may have been mutated in transit).
	if err := consensus.CheckBlockSanity(b, c.p); err != nil {
		if built && errors.Is(err, consensus.ErrAuxParentPow) {
			return c.randomXPowError(h, err)
		}
		return ruleErr(100, fmt.Errorf("block %s failed sanity checks: %w", h, err))
	}
	// The block hash does not cover the AuxPoW: the header may have been indexed earlier with another, valid
	// proof (AcceptHeader then returned the existing entry without looking at this one). A proof that fails a
	// contextual rule is this peer's fault and never makes the block invalid.
	if err := consensus.CheckAuxContextual(&b.Header, b.AuxPow, prev, c.p); err != nil {
		return ruleErr(100, fmt.Errorf("block %s: bad merged-mining proof: %w", h, err))
	}
	if err := consensus.CheckContextual(b, prev, c.p, now); err != nil {
		if errors.Is(err, consensus.ErrTimeTooNew) {
			return ruleErr(0, fmt.Errorf("block %s: %w", h, err))
		}
		c.st.MarkInvalid(h, &b.Header, idx.Height)
		c.cc.Invalidate(idx) // header-only, never on the active chain: nothing to apply
		return ruleErr(100, fmt.Errorf("block %s failed contextual checks: %w", h, err))
	}
	meta := store.BlockMeta{Height: idx.Height, ParentTag: idx.ParentTag, ParentHash: idx.ParentHash, ParentHeight: idx.ParentHeight}
	if idx.HasAuxPow && b.AuxPow != nil {
		_, meta.ParentPrev, _ = consensus.ParentInfo(b.AuxPow, idx.Algo)
	}
	if err := c.st.PutBlock(b, meta); err != nil {
		return fmt.Errorf("store block: %w", err)
	}
	// After a storage error the consensus tip can be ahead of the applied chain. Connect would then hand back only
	// the new block, which cannot extend the applied tip. Catch up first; while that fails, the block stays stored
	// and nothing is invalidated. Reported by hypothesis-next, 2026-12-24.
	if c.cc.Tip() != c.tip() {
		if serr := c.syncToConsensus(); serr != nil {
			c.Log.Printf("chain: FATAL applied chain behind the consensus tip: %v", serr)
			return serr
		}
	}
	disc, conn, cerr := c.cc.Connect(idx)
	failed, aerr := c.apply(disc, conn)
	if aerr != nil {
		if failed == nil {
			c.Log.Printf("chain: FATAL apply error: %v", aerr)
			return aerr
		}
		c.Log.Printf("chain: block %s failed validation: %v", failed.Hash, aerr)
		if ierr := c.invalidate(failed); ierr != nil {
			c.Log.Printf("chain: invalidate: %v", ierr)
		}
		if failed == idx || isAncestor(failed, idx) {
			return ruleErr(100, fmt.Errorf("block %s: %w", failed.Hash, aerr))
		}
		return nil
	}
	if cerr != nil {
		if errors.Is(cerr, consensus.ErrReorgBelowFinal) {
			c.Log.Printf("chain: block %s stored but not activated: %v", h, cerr)
			return nil
		}
		return cerr
	}
	if len(conn) == 0 {
		c.Log.Printf("chain: stored side-branch block %s height %d", h, idx.Height)
	} else if len(disc) > 0 {
		c.Log.Printf("chain: reorganized: -%d +%d blocks, new tip %s height %d", len(disc), len(conn), c.tip().Hash, c.tip().Height)
	}
	return nil
}

func isAncestor(a, b *consensus.BlockIndex) bool {
	return b.Ancestor(a.Height) == a
}

// addOrphan keeps a block whose parent is unknown. No PoW is checked for orphans, so the pool is bounded by count
// (maxOrphans) and by bytes (maxOrphanBytes), oldest evicted first; a block larger than MaxBlockSize is refused.
func (c *Chain) addOrphan(b *types.Block, size int) {
	h := b.Hash()
	for len(c.orphFIFO) > 0 && (len(c.orphans) >= maxOrphans || c.orphBytes+size > maxOrphanBytes) {
		old := c.orphFIFO[0]
		c.orphFIFO[0] = types.Hash{}
		c.orphFIFO = c.orphFIFO[1:]
		c.removeOrphan(old)
	}
	c.orphans[h] = b
	c.orphSize[h] = size
	c.orphBytes += size
	c.orphPrev[b.Header.PrevBlock] = append(c.orphPrev[b.Header.PrevBlock], h)
	c.orphFIFO = append(c.orphFIFO, h)
	if len(c.orphFIFO) > 4*maxOrphans { // drop stale FIFO entries (orphans already processed)
		live := c.orphFIFO[:0]
		for _, x := range c.orphFIFO {
			if _, ok := c.orphans[x]; ok {
				live = append(live, x)
			}
		}
		c.orphFIFO = append([]types.Hash(nil), live...)
	}
}

// removeOrphan forgets orphan h (no-op if unknown); empty orphPrev lists are deleted (no leak of parent keys).
func (c *Chain) removeOrphan(h types.Hash) *types.Block {
	ob := c.orphans[h]
	if ob == nil {
		return nil
	}
	delete(c.orphans, h)
	c.orphBytes -= c.orphSize[h]
	delete(c.orphSize, h)
	prev := ob.Header.PrevBlock
	lst := c.orphPrev[prev]
	for i, x := range lst {
		if x == h {
			lst = append(lst[:i:i], lst[i+1:]...)
			break
		}
	}
	if len(lst) == 0 {
		delete(c.orphPrev, prev)
	} else {
		c.orphPrev[prev] = lst
	}
	return ob
}

// OrphanStats returns the orphan block pool size: blocks, bytes, distinct missing parents.
func (c *Chain) OrphanStats() (count, bytes, parents int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.orphans), c.orphBytes, len(c.orphPrev)
}

func (c *Chain) processOrphans(parent types.Hash) {
	queue := []types.Hash{parent}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		kids := append([]types.Hash(nil), c.orphPrev[p]...)
		for _, oh := range kids {
			ob := c.removeOrphan(oh)
			if ob == nil {
				continue
			}
			if err := c.processBlock(ob); err == nil {
				queue = append(queue, oh)
			} else if !errors.Is(err, errLightBuild) && !errors.Is(err, ErrLightDeferred) {
				c.Log.Printf("chain: orphan %s rejected: %v", oh, err)
			}
		}
	}
}

// ---- snapshots / shutdown

func (c *Chain) maybeSnapshot() {
	if c.lightPinsDirty {
		c.lightPinsDirty = false
		c.updateLightPins()
	}
	if c.sinceSnap == 0 || (c.sinceSnap < snapshotEvery && time.Since(c.lastSnap) < snapshotMaxAge) {
		return
	}
	if err := c.saveSnapshot(); err != nil {
		c.Log.Printf("chain: snapshot failed: %v", err)
		return
	}
	c.sinceSnap = 0
	c.lastSnap = time.Now()
	if err := c.prune(); err != nil {
		c.Log.Printf("chain: prune failed: %v", err)
	}
}

// pruneLimit is the height below which block data may be deleted: below the last final block (never
// disconnected) and at least MinBlocksToKeep below the tip. -1 when nothing may be pruned (no final block yet).
func (c *Chain) pruneLimit() int64 {
	lf := c.cc.LastFinal()
	if lf == nil {
		return -1
	}
	return min(lf.Height, c.tip().Height-MinBlocksToKeep)
}

// prune deletes old block files once a UTXO snapshot covers them (called right after a snapshot).
func (c *Chain) prune() error {
	if c.opt.PruneTarget <= 0 || c.st.DiskUsage() <= c.opt.PruneTarget {
		return nil
	}
	limit := c.pruneLimit()
	if limit <= 0 {
		return nil
	}
	n, err := c.st.Prune(c.opt.PruneTarget, limit)
	if n > 0 {
		c.Log.Printf("chain: pruned %d block file(s), data kept from height %d", n, c.st.PruneHeight()+1)
	}
	return err
}

// PruneNow takes a UTXO snapshot and prunes immediately (tests / RPC pruneblockchain-like use).
func (c *Chain) PruneNow() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.saveSnapshot(); err != nil {
		return err
	}
	c.sinceSnap = 0
	c.lastSnap = time.Now()
	return c.prune()
}

// PruneHeight returns the highest height whose block data may have been pruned (-1 if none).
func (c *Chain) PruneHeight() int64 { return c.st.PruneHeight() }

// DiskUsage returns the bytes used by block and undo files.
func (c *Chain) DiskUsage() int64 { return c.st.DiskUsage() }

// FlushSnapshot forces a UTXO snapshot.
func (c *Chain) FlushSnapshot() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sinceSnap = 0
	c.lastSnap = time.Now()
	return c.saveSnapshot()
}

// Close writes a final UTXO snapshot and closes the store.
func (c *Chain) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.saveSnapshot()
	if c.txidx != nil {
		err = errors.Join(err, c.txidx.Close())
	}
	return errors.Join(err, c.st.Close())
}

// CloseWithoutSnapshot closes the files without writing a UTXO snapshot or syncing (simulates a crash in tests).
func (c *Chain) CloseWithoutSnapshot() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	if c.txidx != nil {
		err = c.txidx.Close()
	}
	return errors.Join(err, c.st.Close())
}

// ---- queries (all on the applied main chain)

func (c *Chain) tip() *consensus.BlockIndex { return c.main[len(c.main)-1] }

// Tip returns the main chain tip.
func (c *Chain) Tip() *consensus.BlockIndex {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.tip()
}

// Height returns the main chain height.
func (c *Chain) Height() int64 { return c.Tip().Height }

// Get returns the index of any known block (any branch, may be header-only or invalid). Immutable fields only:
// use HaveBlock / IsKnown for status.
func (c *Chain) Get(h types.Hash) *consensus.BlockIndex { return c.cc.Get(h) }

// AtHeight returns the main chain block at height h (nil if out of range).
func (c *Chain) AtHeight(h int64) *consensus.BlockIndex {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if h < 0 || h >= int64(len(c.main)) {
		return nil
	}
	return c.main[h]
}

func (c *Chain) inMain(idx *consensus.BlockIndex) bool {
	return idx != nil && idx.Height < int64(len(c.main)) && c.main[idx.Height] == idx
}

// MainHeightOf returns the height of block h if it is on the main chain, -1 otherwise.
func (c *Chain) MainHeightOf(h types.Hash) int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if idx := c.cc.Get(h); c.inMain(idx) {
		return idx.Height
	}
	return -1
}

// InMainChain reports whether block h is on the main chain.
func (c *Chain) InMainChain(h types.Hash) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.inMain(c.cc.Get(h))
}

// IsKnown reports whether we have the block (stored), hold it as an orphan, or know it is invalid.
func (c *Chain) IsKnown(h types.Hash) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	// BlockIndex status flags are only mutated under c.mu (write), so reading them under c.mu is race-free.
	if idx := c.cc.Get(h); idx != nil && (idx.HaveData() || idx.IsInvalid()) {
		return true
	}
	_, o := c.orphans[h]
	return o
}

// HaveBlock returns the index of a stored, valid block (nil otherwise).
func (c *Chain) HaveBlock(h types.Hash) *consensus.BlockIndex {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if idx := c.cc.Get(h); idx != nil && idx.HaveData() && !idx.IsInvalid() {
		return idx
	}
	return nil
}

// IsOrphan reports whether h is in the orphan pool.
func (c *Chain) IsOrphan(h types.Hash) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.orphans[h]
	return ok
}

// GetBlock reads a stored block.
func (c *Chain) GetBlock(h types.Hash) (*types.Block, error) { return c.st.GetBlock(h) }

// Locator returns a block locator of the main chain.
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

// FindLocatorFork returns the height of the highest locator entry on the main chain (0 = genesis).
func (c *Chain) FindLocatorFork(loc []types.Hash) int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, h := range loc {
		if idx := c.cc.Get(h); c.inMain(idx) {
			return idx.Height
		}
	}
	return 0
}

// MainHeaders returns up to max main-chain headers after height `from`, stopping at `stop` if non-zero.
func (c *Chain) MainHeaders(from int64, stop types.Hash, max int) []types.Header {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var hs []types.Header
	for h := from + 1; h < int64(len(c.main)) && len(hs) < max; h++ {
		hs = append(hs, c.main[h].Header)
		if c.main[h].Hash == stop {
			break
		}
	}
	return hs
}

// MainChainHashes returns main chain hashes from height `from` (inclusive), up to max.
func (c *Chain) MainChainHashes(from int64, max int) []types.Hash {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out []types.Hash
	for h := from; h >= 0 && h < int64(len(c.main)) && len(out) < max; h++ {
		out = append(out, c.main[h].Hash)
	}
	return out
}

// IsFinal reports whether block h is final on the main chain.
func (c *Chain) IsFinal(h types.Hash) (bool, *consensus.BlockIndex) {
	idx := c.cc.Get(h)
	if idx == nil {
		return false, nil
	}
	return c.cc.IsFinal(idx), idx
}

// LastFinal returns the last final block of the main chain (nil if none).
func (c *Chain) LastFinal() *consensus.BlockIndex { return c.cc.LastFinal() }

// BestHeader returns the heaviest known header.
func (c *Chain) BestHeader() *consensus.BlockIndex { return c.cc.BestHeader() }

// NextBits returns the bits required for the next block of algo on the tip.
func (c *Chain) NextBits(algo int) uint32 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return consensus.NextBits(c.tip(), algo, c.p)
}

// NextReward returns the subsidy of the next block of algo on the tip.
func (c *Chain) NextReward(algo int) int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return consensus.BlockReward(c.tip(), algo, c.p)
}

// Locked runs f with the chain read-locked (consistent tip + UTXO set).
func (c *Chain) Locked(f func(tip *consensus.BlockIndex)) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	f(c.tip())
}

// FindTx returns a main-chain transaction and its block index (persistent tx index; store.ErrNotFound if the
// index is disabled or the tx is not on the main chain, store.ErrPruned if its block was pruned).
func (c *Chain) FindTx(id types.Hash) (*types.Tx, *consensus.BlockIndex, error) {
	if c.txidx == nil {
		return nil, nil, store.ErrNotFound
	}
	loc, ok := c.txidx.Get(id)
	if !ok {
		return nil, nil, store.ErrNotFound
	}
	c.mu.RLock()
	idx := c.cc.Get(loc.Block)
	inMain := c.inMain(idx)
	c.mu.RUnlock()
	if !inMain {
		return nil, nil, store.ErrNotFound
	}
	raw, err := c.st.ReadBlockRange(loc.Block, loc.Off, loc.Len)
	if err != nil {
		return nil, nil, err
	}
	tx, err := types.DeserializeTx(bytes.NewReader(raw))
	if err != nil || tx.TxID() != id {
		return nil, nil, fmt.Errorf("chain: txindex entry for %s is corrupt", id)
	}
	return tx, idx, nil
}
