package wallet

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"sort"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
)

const historyFile = "wallettx.dat"

type subscriber interface{ Subscribe(chain.Listener) }

// wtx is one wallet transaction.
type wtx struct {
	tx        *types.Tx
	id        types.Hash
	block     types.Hash // zero while unconfirmed
	height    int64
	blockTime int64
	received  int64
	fromMe    bool
}

// histRec is the on-disk record (JSON, framed by length + CRC32). Kind "tx" upserts a transaction, "tip" records
// the last block the wallet processed.
type histRec struct {
	Kind     string `json:"k"`
	ID       string `json:"id,omitempty"`
	Raw      string `json:"raw,omitempty"`
	Block    string `json:"b,omitempty"`
	Height   int64  `json:"h,omitempty"`
	Time     int64  `json:"bt,omitempty"`
	Received int64  `json:"rt,omitempty"`
	FromMe   bool   `json:"me,omitempty"`
}

// history is the persistent wallet transaction log (append-only, latest record per txid wins, torn tail
// truncated, compacted on open). Guarded by Wallet.mu.
type history struct {
	path string
	f    *os.File
	txs  map[types.Hash]*wtx
	tip  types.Hash
	tipH int64 // -1: never synced
	nrec int
	ours map[types.OutPoint]int64 // every output ever paid to our keys -> value
}

func openHistory(path string) (*history, error) {
	h := &history{path: path, txs: map[types.Hash]*wtx{}, tipH: -1, ours: map[types.OutPoint]int64{}}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	h.f = f
	raw, err := io.ReadAll(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	good := 0
	for p := 0; p+8 <= len(raw); {
		n := int(binary.LittleEndian.Uint32(raw[p:]))
		if n > 4<<20 || p+8+n > len(raw) {
			break
		}
		payload := raw[p+8 : p+8+n]
		if crc32.ChecksumIEEE(payload) != binary.LittleEndian.Uint32(raw[p+4:]) {
			break
		}
		var r histRec
		if json.Unmarshal(payload, &r) != nil || !h.apply(&r) {
			break
		}
		p += 8 + n
		good = p
		h.nrec++
	}
	if good != len(raw) {
		if err := f.Truncate(int64(good)); err != nil {
			f.Close()
			return nil, err
		}
	}
	if _, err := f.Seek(int64(good), io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	if h.nrec > 2*(len(h.txs)+1)+1000 {
		if err := h.compact(); err != nil {
			f.Close()
			return nil, err
		}
	}
	return h, nil
}

func decodeHash(s string) (types.Hash, bool) {
	var x types.Hash
	if s == "" {
		return x, true
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return x, false
	}
	copy(x[:], b)
	return x, true
}

func (h *history) apply(r *histRec) bool {
	switch r.Kind {
	case "tip":
		bh, ok := decodeHash(r.Block)
		if !ok {
			return false
		}
		h.tip, h.tipH = bh, r.Height
		return true
	case "tx":
		raw, err := hex.DecodeString(r.Raw)
		if err != nil {
			return false
		}
		tx, err := types.DeserializeTx(bytes.NewReader(raw))
		if err != nil {
			return false
		}
		bh, ok := decodeHash(r.Block)
		if !ok {
			return false
		}
		h.txs[tx.TxID()] = &wtx{tx: tx, id: tx.TxID(), block: bh, height: r.Height, blockTime: r.Time, received: r.Received, fromMe: r.FromMe}
		return true
	}
	return false
}

func (t *wtx) rec() histRec {
	r := histRec{Kind: "tx", ID: t.id.String(), Raw: hex.EncodeToString(t.tx.Bytes()), Height: t.height, Time: t.blockTime,
		Received: t.received, FromMe: t.fromMe}
	if t.block != (types.Hash{}) {
		r.Block = hex.EncodeToString(t.block[:])
	}
	return r
}

func frame(r histRec) []byte {
	p, _ := json.Marshal(r)
	b := make([]byte, 8, 512)
	binary.LittleEndian.PutUint32(b, uint32(len(p)))
	binary.LittleEndian.PutUint32(b[4:], crc32.ChecksumIEEE(p))
	return append(b, p...)
}

func (h *history) tipRec() histRec {
	return histRec{Kind: "tip", Block: hex.EncodeToString(h.tip[:]), Height: h.tipH}
}

func (h *history) write(recs []histRec, sync bool) error {
	var buf []byte
	for _, r := range recs {
		buf = append(buf, frame(r)...)
	}
	if _, err := h.f.Write(buf); err != nil {
		return err
	}
	h.nrec += len(recs)
	if sync {
		return h.f.Sync()
	}
	return nil
}

func (h *history) compact() error {
	tmp := h.path + ".tmp"
	var buf []byte
	for _, t := range h.sorted() {
		buf = append(buf, frame(t.rec())...)
	}
	buf = append(buf, frame(h.tipRec())...)
	if err := writeFileAtomic(tmp, buf); err != nil {
		return err
	}
	h.f.Close()
	if err := os.Rename(tmp, h.path); err != nil {
		return err
	}
	f, err := os.OpenFile(h.path, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	h.f = f
	h.nrec = len(h.txs) + 1
	_, err = f.Seek(0, io.SeekEnd)
	return err
}

// sorted returns the transactions in chronological order (confirmed by height/position, then unconfirmed by
// reception time).
func (h *history) sorted() []*wtx {
	out := make([]*wtx, 0, len(h.txs))
	for _, t := range h.txs {
		out = append(out, t)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		ac, bc := a.block != (types.Hash{}), b.block != (types.Hash{})
		if ac != bc {
			return ac
		}
		if ac && a.height != b.height {
			return a.height < b.height
		}
		if a.received != b.received {
			return a.received < b.received
		}
		return bytes.Compare(a.id[:], b.id[:]) < 0
	})
	return out
}

func (h *history) close() error {
	if h == nil || h.f == nil {
		return nil
	}
	err := errors.Join(h.f.Sync(), h.f.Close())
	h.f = nil
	return err
}

// ---- relevance

// rebuildOursLocked recomputes the set of outputs paid to our keys.
func (w *Wallet) rebuildOursLocked() {
	w.hist.ours = map[types.OutPoint]int64{}
	for _, t := range w.hist.txs {
		w.addOursLocked(t.tx, t.id)
	}
}

func (w *Wallet) addOursLocked(tx *types.Tx, id types.Hash) bool {
	found := false
	for i, o := range tx.Outputs {
		if pkh, ok := scriptPKH(o.ScriptPubKey); ok {
			if _, mine := w.keys[pkh]; mine {
				w.hist.ours[types.OutPoint{TxID: id, Index: uint32(i)}] = o.Value
				found = true
			}
		}
	}
	return found
}

func (w *Wallet) relevantLocked(tx *types.Tx, id types.Hash) bool {
	rel := w.addOursLocked(tx, id)
	if !tx.IsCoinbase() {
		for _, in := range tx.Inputs {
			if _, ok := w.hist.ours[in.Prev]; ok {
				rel = true
			}
		}
	}
	return rel
}

// upsertLocked records tx (idx nil = unconfirmed) and returns the record to write (ok false: unchanged).
func (w *Wallet) upsertLocked(tx *types.Tx, idx *consensus.BlockIndex, fromMe bool) (histRec, bool) {
	id := tx.TxID()
	t := w.hist.txs[id]
	if t == nil {
		t = &wtx{tx: tx, id: id, received: time.Now().Unix()}
		w.hist.txs[id] = t
	} else {
		sameBlock := (idx == nil && t.block == types.Hash{}) || (idx != nil && t.block == idx.Hash)
		if sameBlock && (t.fromMe || !fromMe) {
			return histRec{}, false
		}
	}
	t.fromMe = t.fromMe || fromMe
	if idx != nil {
		t.block, t.height, t.blockTime = idx.Hash, idx.Height, int64(idx.Header.Time)
	} else {
		t.block, t.height, t.blockTime = types.Hash{}, 0, 0
	}
	return t.rec(), true
}

// recordTx records one of our transactions (fsynced when fromMe: its change is then trusted after a restart).
func (w *Wallet) recordTx(tx *types.Tx, idx *consensus.BlockIndex, fromMe bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.relevantLocked(tx, tx.TxID())
	r, ok := w.upsertLocked(tx, idx, fromMe)
	if !ok {
		return nil
	}
	return w.hist.write([]histRec{r}, fromMe)
}

// AddMempoolTx records an unconfirmed transaction that pays or spends the wallet (mempool accept hook).
func (w *Wallet) AddMempoolTx(tx *types.Tx) {
	w.mu.Lock()
	defer w.mu.Unlock()
	id := tx.TxID()
	if _, known := w.hist.txs[id]; known || !w.relevantLocked(tx, id) {
		return
	}
	if r, ok := w.upsertLocked(tx, nil, false); ok {
		w.hist.write([]histRec{r}, false)
	}
}

// BlockConnected implements chain.Listener.
func (w *Wallet) BlockConnected(b *types.Block, idx *consensus.BlockIndex) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.connectLocked(b, idx)
}

func (w *Wallet) connectLocked(b *types.Block, idx *consensus.BlockIndex) {
	var recs []histRec
	for _, tx := range b.Txs {
		if !w.relevantLocked(tx, tx.TxID()) {
			continue
		}
		if r, ok := w.upsertLocked(tx, idx, false); ok {
			recs = append(recs, r)
		}
	}
	w.hist.tip, w.hist.tipH = idx.Hash, idx.Height
	recs = append(recs, w.hist.tipRec())
	w.hist.write(recs, false)
}

// BlockDisconnected implements chain.Listener: the block's wallet transactions become unconfirmed.
func (w *Wallet) BlockDisconnected(b *types.Block, idx *consensus.BlockIndex) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var recs []histRec
	for _, tx := range b.Txs {
		if t := w.hist.txs[tx.TxID()]; t != nil && t.block == idx.Hash {
			if r, ok := w.upsertLocked(tx, nil, false); ok {
				recs = append(recs, r)
			}
		}
	}
	if idx.Parent != nil {
		w.hist.tip, w.hist.tipH = idx.Parent.Hash, idx.Parent.Height
		recs = append(recs, w.hist.tipRec())
	}
	w.hist.write(recs, false)
}

// catchUp brings the history in line with the main chain: confirmations of transactions whose block left the main
// chain are cleared, and blocks connected while the wallet was not loaded are scanned (from the last processed
// block when it is still on the main chain, else from genesis). A fresh wallet has no history to find.
func (w *Wallet) catchUp(fresh bool) error {
	w.mu.Lock()
	w.rebuildOursLocked()
	var recs []histRec
	for _, t := range w.hist.txs {
		if t.block != (types.Hash{}) && !w.chain.InMainChain(t.block) {
			if r, ok := w.upsertLocked(t.tx, nil, false); ok {
				recs = append(recs, r)
			}
		}
	}
	start := int64(1)
	switch {
	case fresh:
		start = w.chain.Height() + 1
		if tip := w.chain.AtHeight(w.chain.Height()); tip != nil {
			w.hist.tip, w.hist.tipH = tip.Hash, tip.Height
			recs = append(recs, w.hist.tipRec())
		}
	case w.hist.tipH >= 0 && w.chain.InMainChain(w.hist.tip):
		start = w.hist.tipH + 1
	}
	err := w.hist.write(recs, true)
	w.mu.Unlock()
	if err != nil {
		return err
	}
	for h := start; h <= w.chain.Height(); h++ {
		idx := w.chain.AtHeight(h)
		if idx == nil {
			break
		}
		b, err := w.chain.GetBlock(idx.Hash)
		if err != nil {
			continue // pruned: nothing to recover from it
		}
		w.mu.Lock()
		w.connectLocked(b, idx)
		w.mu.Unlock()
	}
	return nil
}

// ResubmitPending puts the wallet's own unconfirmed transactions back into the mempool (after a restart) so their
// change stays spendable. Returns how many are pooled.
func (w *Wallet) ResubmitPending() int {
	if w.pool == nil {
		return 0
	}
	w.mu.Lock()
	var pend []*wtx
	for _, t := range w.hist.sorted() {
		if t.fromMe && t.block == (types.Hash{}) {
			pend = append(pend, t)
		}
	}
	w.mu.Unlock()
	n := 0
	for pass := 0; pass < 2; pass++ { // a second pass catches children listed before their parents
		for _, t := range pend {
			if w.pool.Get(t.id) == nil && w.pool.Accept(t.tx) != nil {
				continue
			}
			w.mu.Lock()
			if !w.sent[t.id] {
				w.sent[t.id] = true
				n++
			}
			w.mu.Unlock()
		}
	}
	return n
}

// PendingTxs returns the wallet's own transactions currently in the mempool (for periodic rebroadcast).
func (w *Wallet) PendingTxs() []*types.Tx {
	if w.pool == nil {
		return nil
	}
	w.mu.Lock()
	ids := make([]types.Hash, 0, len(w.sent))
	for id := range w.sent {
		ids = append(ids, id)
	}
	w.mu.Unlock()
	var out []*types.Tx
	for _, id := range ids {
		if tx := w.pool.Get(id); tx != nil {
			out = append(out, tx)
		}
	}
	return out
}

// ---- listing

// Detail is one listtransactions / gettransaction entry.
type Detail struct {
	Address  string
	Category string // send, receive, generate, immature, orphan
	Amount   int64  // satoshis, negative for sends
	Vout     int
	Fee      int64 // negative, sends only
	Label    string
}

// TxInfo describes a wallet transaction.
type TxInfo struct {
	ID            types.Hash
	Tx            *types.Tx
	Confirmations int64
	BlockHash     types.Hash
	BlockHeight   int64
	BlockTime     int64
	Received      int64
	Coinbase      bool
	Trusted       bool  // confirmed, or our own and in the mempool
	Amount        int64 // net effect on the wallet excluding the fee
	Fee           int64 // negative when we paid one
	Details       []Detail
}

func (w *Wallet) infoLocked(t *wtx) *TxInfo {
	p := w.chain.Params()
	ti := &TxInfo{ID: t.id, Tx: t.tx, Received: t.received, Coinbase: t.tx.IsCoinbase()}
	if t.block != (types.Hash{}) {
		ti.BlockHash, ti.BlockHeight, ti.BlockTime = t.block, t.height, t.blockTime
		ti.Confirmations = w.chain.Height() - t.height + 1
		ti.Trusted = true
	} else if w.pool != nil && w.pool.Get(t.id) != nil {
		ti.Trusted = t.fromMe
	}
	var debit, credit, out int64
	if !ti.Coinbase {
		for _, in := range t.tx.Inputs {
			debit += w.hist.ours[in.Prev]
		}
	}
	for _, o := range t.tx.Outputs {
		out += o.Value
	}
	if debit > 0 {
		fee := max(debit-out, 0)
		ti.Fee = -fee
		for i, o := range t.tx.Outputs {
			pkh, ok := scriptPKH(o.ScriptPubKey)
			addr := ""
			if ok {
				addr = consensus.EncodeAddress(pkh, p)
			}
			k, mine := w.keys[pkh]
			if ok && mine && w.change[k.idx] {
				credit += o.Value
				continue // change
			}
			ti.Details = append(ti.Details, Detail{Address: addr, Category: "send", Amount: -o.Value, Vout: i, Fee: -fee, Label: w.labels[addr]})
			if ok && mine {
				credit += o.Value
				ti.Details = append(ti.Details, Detail{Address: addr, Category: "receive", Amount: o.Value, Vout: i, Label: w.labels[addr]})
			}
		}
		ti.Amount = credit - debit + fee
		return ti
	}
	for i, o := range t.tx.Outputs {
		pkh, ok := scriptPKH(o.ScriptPubKey)
		if !ok {
			continue
		}
		if _, mine := w.keys[pkh]; !mine {
			continue
		}
		addr := consensus.EncodeAddress(pkh, p)
		cat := "receive"
		if ti.Coinbase {
			switch {
			case t.block == (types.Hash{}):
				cat = "orphan"
			case ti.Confirmations >= int64(p.CoinbaseMaturity): // spendable in the next block (ListUnspent rule)
				cat = "generate"
			default:
				cat = "immature"
			}
		}
		credit += o.Value
		ti.Details = append(ti.Details, Detail{Address: addr, Category: cat, Amount: o.Value, Vout: i, Label: w.labels[addr]})
	}
	ti.Amount = credit
	return ti
}

// GetTransaction returns a wallet transaction.
func (w *Wallet) GetTransaction(id types.Hash) (*TxInfo, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	t := w.hist.txs[id]
	if t == nil {
		return nil, false
	}
	return w.infoLocked(t), true
}

// Entry is one listtransactions line.
type Entry struct {
	Detail
	*TxInfo
}

// ListTransactions returns the most recent count entries (after skipping skip), oldest first, optionally only
// those whose label is label ("*" or "" = all).
func (w *Wallet) ListTransactions(label string, count, skip int) []Entry {
	w.mu.Lock()
	defer w.mu.Unlock()
	var all []Entry
	for _, t := range w.hist.sorted() {
		ti := w.infoLocked(t)
		for _, d := range ti.Details {
			if label != "" && label != "*" && d.Label != label {
				continue
			}
			all = append(all, Entry{Detail: d, TxInfo: ti})
		}
	}
	end := len(all) - skip
	if end <= 0 || count <= 0 {
		return []Entry{}
	}
	return all[max(end-count, 0):end]
}

// TxCount returns the number of wallet transactions.
func (w *Wallet) TxCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.hist.txs)
}
