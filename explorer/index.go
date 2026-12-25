package explorer

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// The index is one append-only file (blocks.dat) of framed block records:
//
//	len uint32 LE | crc32(IEEE) of payload uint32 LE | payload (JSON BlockRec)
//
// Record i is the block at height i of the indexed main chain. A record carries everything needed to apply AND
// undo the block (inputs are stored with the address/value of the output they spend), so a reorg is a rollback
// of the in-memory state plus a truncation of the file at the fork point. On start the file is replayed; a torn
// or corrupt tail (crash during a write) is truncated away. Only small per-block metadata, the UTXO set, the
// txid -> height map and per-address history live in RAM; full records are read back from disk on demand.

// IO is one input or output of an indexed transaction.
type IO struct {
	Addr  string `json:"a,omitempty"` // "" for non-standard / OP_RETURN scripts
	Value int64  `json:"v"`           // satoshis
	TxID  string `json:"t,omitempty"` // inputs only: the spent output's txid
	N     uint32 `json:"n"`           // inputs: spent output index; outputs: output index
	Type  string `json:"y,omitempty"` // outputs: script type (pubkeyhash, nulldata, nonstandard)
	Fund  bool   `json:"f,omitempty"` // coinbase output paying the development fund (SPEC §6.1)
}

// TxRec is one indexed transaction.
type TxRec struct {
	ID       string `json:"id"`
	Coinbase bool   `json:"cb,omitempty"`
	Size     int64  `json:"s,omitempty"`
	Ins      []IO   `json:"i,omitempty"`
	Outs     []IO   `json:"o,omitempty"`
}

// Fee returns inputs - outputs (0 for a coinbase).
func (t *TxRec) Fee() int64 {
	if t.Coinbase {
		return 0
	}
	var in, out int64
	for _, i := range t.Ins {
		in += i.Value
	}
	for _, o := range t.Outs {
		out += o.Value
	}
	if in < out {
		return 0
	}
	return in - out
}

// OutTotal is the sum of outputs.
func (t *TxRec) OutTotal() int64 {
	var s int64
	for _, o := range t.Outs {
		s += o.Value
	}
	return s
}

// FundTotal is the value of the development fund outputs (coinbase only).
func (t *TxRec) FundTotal() int64 {
	var s int64
	for _, o := range t.Outs {
		if o.Fund {
			s += o.Value
		}
	}
	return s
}

// MinerAddr is the first output address that is not the development fund (the block's miner, for a coinbase).
func (t *TxRec) MinerAddr() string {
	for _, o := range t.Outs {
		if o.Addr != "" && !o.Fund {
			return o.Addr
		}
	}
	return ""
}

// BlockRec is one indexed block.
type BlockRec struct {
	Height     int64   `json:"h"`
	Hash       string  `json:"hash"`
	Prev       string  `json:"prev,omitempty"`
	Time       int64   `json:"time"`
	Algo       string  `json:"algo"`
	Aux        bool    `json:"aux,omitempty"`
	Tag        string  `json:"tag,omitempty"`
	ParentH    int64   `json:"ph,omitempty"`
	ParentHash string  `json:"phash,omitempty"`
	Size       int64   `json:"size"`
	Difficulty float64 `json:"diff"`
	Txs        []TxRec `json:"txs"`
}

// BlockMeta is the in-memory summary of an indexed block.
type BlockMeta struct {
	Height     int64
	Hash       string
	Time       int64
	Algo       string
	Aux        bool
	Tag        string
	NTx        int
	Size       int64
	Difficulty float64
	Reward     int64 // coinbase output total (subsidy + fees)
	Fees       int64
	DevFund    int64  // coinbase value paid to the development fund
	Miner      string // first coinbase output address that is not the development fund
}

// HistEntry is the net effect of one transaction on one address.
type HistEntry struct {
	Height int64
	TxID   [32]byte
	Delta  int64
}

// AddrState is the indexed state of an address.
type AddrState struct {
	Balance  int64
	Received int64
	Sent     int64
	UTXOs    int
	Hist     []HistEntry // ascending height
}

type outPoint struct {
	id [32]byte
	n  uint32
}

type utxoVal struct {
	addr   string
	value  int64
	height int64 // block height of the creating transaction
	cb     bool  // created by a coinbase (maturity rule)
}

// UTXOEntry is an unspent output of an address (/api/address/{addr}/utxo).
type UTXOEntry struct {
	TxID     string
	N        uint32
	Value    int64
	Height   int64
	Coinbase bool
}

// Index is the explorer's address/tx index.
type Index struct {
	mu      sync.RWMutex
	path    string
	f       *os.File
	offsets []int64 // offsets[h] = file offset of record h; len = len(metas)
	end     int64
	metas   []BlockMeta
	byHash  map[string]int64
	utxo    map[outPoint]utxoVal
	txLoc   map[[32]byte]int64
	addrs   map[string]*AddrState
	addrOut map[string]map[outPoint]struct{} // address -> its unspent outputs (wallet API)
	cbTx    map[[32]byte]struct{}            // coinbase txids (to restore the maturity flag on rollback)
	supply  int64                            // total value of the UTXO set = coins mined so far (genesis excluded: unspendable)
	devfund int64                            // cumulative coinbase value paid to the development fund
	dirty   bool
}

// ErrBadRecord is returned for undecodable index records.
var ErrBadRecord = errors.New("index: bad record")

// OpenIndex opens (or creates) the index in dir and replays it.
func OpenIndex(dir string) (*Index, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, "blocks.dat")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	ix := &Index{path: p, f: f}
	ix.reset()
	if err := ix.replay(); err != nil {
		f.Close()
		return nil, err
	}
	return ix, nil
}

func (ix *Index) reset() {
	ix.offsets = nil
	ix.end = 0
	ix.metas = nil
	ix.byHash = map[string]int64{}
	ix.utxo = map[outPoint]utxoVal{}
	ix.txLoc = map[[32]byte]int64{}
	ix.addrs = map[string]*AddrState{}
	ix.addrOut = map[string]map[outPoint]struct{}{}
	ix.cbTx = map[[32]byte]struct{}{}
	ix.supply = 0
	ix.devfund = 0
}

func (ix *Index) replay() error {
	if _, err := ix.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReaderSize(ix.f, 1<<20)
	var off int64
	for {
		rec, n, err := readFrame(r)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				// torn / corrupt tail: drop it
				if terr := ix.f.Truncate(off); terr != nil {
					return terr
				}
			}
			break
		}
		if rec.Height != int64(len(ix.metas)) || (len(ix.metas) > 0 && rec.Prev != ix.metas[len(ix.metas)-1].Hash) {
			if err := ix.f.Truncate(off); err != nil {
				return err
			}
			break
		}
		ix.offsets = append(ix.offsets, off)
		ix.applyRec(rec)
		off += n
	}
	ix.end = off
	_, err := ix.f.Seek(off, io.SeekStart)
	return err
}

func readFrame(r io.Reader) (*BlockRec, int64, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, 0, ErrBadRecord
		}
		return nil, 0, err
	}
	n := binary.LittleEndian.Uint32(hdr[:4])
	if n == 0 || n > maxRecordSize {
		return nil, 0, ErrBadRecord
	}
	// Read through a limit instead of allocating n up front: a corrupt length field costs what the file holds, not
	// 64 MB per bad frame.
	buf, err := io.ReadAll(io.LimitReader(r, int64(n)))
	if err != nil || len(buf) != int(n) {
		return nil, 0, ErrBadRecord
	}
	if crc32.ChecksumIEEE(buf) != binary.LittleEndian.Uint32(hdr[4:]) {
		return nil, 0, ErrBadRecord
	}
	var rec BlockRec
	if err := json.Unmarshal(buf, &rec); err != nil {
		return nil, 0, ErrBadRecord
	}
	return &rec, int64(8 + n), nil
}

// Close flushes and closes the index file.
func (ix *Index) Close() error {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.f == nil {
		return nil
	}
	_ = ix.f.Sync()
	err := ix.f.Close()
	ix.f = nil
	return err
}

// Sync flushes appended records to disk.
func (ix *Index) Sync() error {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.f == nil || !ix.dirty {
		return nil
	}
	ix.dirty = false
	return ix.f.Sync()
}

// Height is the indexed tip height (-1 when empty).
func (ix *Index) Height() int64 {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return int64(len(ix.metas)) - 1
}

// Tip returns the indexed tip (ok=false when empty).
func (ix *Index) Tip() (BlockMeta, bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if len(ix.metas) == 0 {
		return BlockMeta{}, false
	}
	return ix.metas[len(ix.metas)-1], true
}

// Meta returns the metadata of the block at height h.
func (ix *Index) Meta(h int64) (BlockMeta, bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if h < 0 || h >= int64(len(ix.metas)) {
		return BlockMeta{}, false
	}
	return ix.metas[h], true
}

// HeightOf returns the height of an indexed main-chain block hash.
func (ix *Index) HeightOf(hash string) (int64, bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	h, ok := ix.byHash[hash]
	return h, ok
}

// maxRecordSize is the largest record the index file may hold: the reader refuses a longer one, so the writer must
// never produce it.
const maxRecordSize = 64 << 20

// maxRecent bounds one Recent call, whatever the caller asks for.
const maxRecent = 1000

// Recent returns up to n metas (at most maxRecent) from the tip downwards.
func (ix *Index) Recent(n int, from int64) []BlockMeta {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if from < 0 || from >= int64(len(ix.metas)) {
		from = int64(len(ix.metas)) - 1
	}
	if n < 0 {
		n = 0
	}
	if n > maxRecent {
		n = maxRecent
	}
	if int64(n) > from+1 {
		n = int(from + 1)
	}
	var out []BlockMeta // grown by append: no allocation sized from a request value
	for h := from; h >= 0 && len(out) < n; h-- {
		out = append(out, ix.metas[h])
	}
	return out
}

// AlgoShare counts the algos of the last `window` blocks (ending at the tip).
func (ix *Index) AlgoShare(window int) (map[string]int, int) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	m := map[string]int{}
	n := 0
	for h := len(ix.metas) - 1; h >= 0 && n < window; h-- {
		m[ix.metas[h].Algo]++
		n++
	}
	return m, n
}

// LastOfAlgo returns the most recent block of algo.
func (ix *Index) LastOfAlgo(algo string, maxScan int) (BlockMeta, bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	for h, k := len(ix.metas)-1, 0; h >= 0 && k < maxScan; h, k = h-1, k+1 {
		if ix.metas[h].Algo == algo {
			return ix.metas[h], true
		}
	}
	return BlockMeta{}, false
}

// Supply returns the indexed circulating supply in satoshis.
func (ix *Index) Supply() int64 {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return ix.supply
}

// DevFund returns the cumulative development fund paid by the indexed main chain, in satoshis.
func (ix *Index) DevFund() int64 {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return ix.devfund
}

// Stats returns counters for /api/status.
func (ix *Index) Stats() (addrs, utxos, txs int) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return len(ix.addrs), len(ix.utxo), len(ix.txLoc)
}

// Record reads the full record of the block at height h from disk.
func (ix *Index) Record(h int64) (*BlockRec, error) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return ix.recordLocked(h)
}

func (ix *Index) recordLocked(h int64) (*BlockRec, error) {
	if h < 0 || h >= int64(len(ix.offsets)) || ix.f == nil {
		return nil, fmt.Errorf("index: no block at height %d", h)
	}
	end := ix.end
	if h+1 < int64(len(ix.offsets)) {
		end = ix.offsets[h+1]
	}
	buf := make([]byte, end-ix.offsets[h])
	if _, err := ix.f.ReadAt(buf, ix.offsets[h]); err != nil {
		return nil, err
	}
	rec, _, err := readFrame(bytesReader(buf))
	return rec, err
}

// TxHeight returns the height of the block holding txid (main chain).
func (ix *Index) TxHeight(txid string) (int64, bool) {
	id, ok := parseHash(txid)
	if !ok {
		return 0, false
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	h, ok := ix.txLoc[id]
	return h, ok
}

// FindTx returns the indexed transaction and its block height.
func (ix *Index) FindTx(txid string) (*TxRec, int64, bool) {
	id, ok := parseHash(txid)
	if !ok {
		return nil, 0, false
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	h, ok := ix.txLoc[id]
	if !ok {
		return nil, 0, false
	}
	rec, err := ix.recordLocked(h)
	if err != nil {
		return nil, 0, false
	}
	for i := range rec.Txs {
		if rec.Txs[i].ID == txid {
			return &rec.Txs[i], h, true
		}
	}
	return nil, 0, false
}

// LookupUTXO returns the owner and value of an unspent output (used to resolve mempool inputs).
func (ix *Index) LookupUTXO(txid string, n uint32) (string, int64, bool) {
	id, ok := parseHash(txid)
	if !ok {
		return "", 0, false
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	u, ok := ix.utxo[outPoint{id, n}]
	return u.addr, u.value, ok
}

// Address returns a copy of the address state with at most `limit` history entries, newest first, skipping `skip`.
func (ix *Index) Address(addr string, skip, limit int) (AddrState, int, bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	a, ok := ix.addrs[addr]
	if !ok {
		return AddrState{}, 0, false
	}
	cp := *a
	total := len(a.Hist)
	cp.Hist = nil
	for i := total - 1 - skip; i >= 0 && len(cp.Hist) < limit; i-- {
		cp.Hist = append(cp.Hist, a.Hist[i])
	}
	return cp, total, true
}

func (ix *Index) addAddrOut(addr string, op outPoint) {
	m := ix.addrOut[addr]
	if m == nil {
		m = map[outPoint]struct{}{}
		ix.addrOut[addr] = m
	}
	m[op] = struct{}{}
}

func (ix *Index) delAddrOut(addr string, op outPoint) {
	if m := ix.addrOut[addr]; m != nil {
		delete(m, op)
		if len(m) == 0 {
			delete(ix.addrOut, addr)
		}
	}
}

// UTXOs returns the unspent outputs of addr in the indexed main chain, oldest first (at most limit; total is
// the full count).
func (ix *Index) UTXOs(addr string, limit int) (out []UTXOEntry, total int) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	m := ix.addrOut[addr]
	out = make([]UTXOEntry, 0, min(len(m), limit))
	for op := range m {
		u := ix.utxo[op]
		out = append(out, UTXOEntry{TxID: fmt.Sprintf("%x", op.id[:]), N: op.n, Value: u.value, Height: u.height, Coinbase: u.cb})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Height != out[j].Height {
			return out[i].Height < out[j].Height
		}
		if out[i].TxID != out[j].TxID {
			return out[i].TxID < out[j].TxID
		}
		return out[i].N < out[j].N
	})
	total = len(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, total
}

// RichList returns the top n addresses by balance.
func (ix *Index) RichList(n int) []struct {
	Addr    string
	Balance int64
} {
	ix.mu.RLock()
	type kv = struct {
		Addr    string
		Balance int64
	}
	all := make([]kv, 0, len(ix.addrs))
	for k, v := range ix.addrs {
		if v.Balance > 0 {
			all = append(all, kv{k, v.Balance})
		}
	}
	ix.mu.RUnlock()
	sort.Slice(all, func(i, j int) bool {
		if all[i].Balance != all[j].Balance {
			return all[i].Balance > all[j].Balance
		}
		return all[i].Addr < all[j].Addr
	})
	if len(all) > n {
		all = all[:n]
	}
	return all
}

// ---- mutation

// Build resolves a block's inputs against the UTXO set and produces its record (does not modify state).
func (ix *Index) Build(b *RPCBlock, txs []RPCTx) (*BlockRec, error) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	rec := &BlockRec{Height: b.Height, Hash: b.Hash, Prev: b.Prev, Time: b.Time, Algo: b.Algo, Aux: b.AuxPow,
		Size: b.Size, Difficulty: b.Difficulty}
	if b.AuxPowData != nil {
		rec.Tag = b.AuxPowData.ParentChainTag
		rec.ParentH = b.AuxPowData.ParentHeight
		rec.ParentHash = b.AuxPowData.ParentHash
	}
	local := map[outPoint]utxoVal{} // outputs created earlier in this block
	for _, t := range txs {
		id, ok := parseHash(t.TxID)
		if !ok {
			return nil, fmt.Errorf("index: bad txid %q", t.TxID)
		}
		tr := TxRec{ID: t.TxID, Size: t.Size}
		for _, in := range t.Vin {
			if in.Coinbase != "" || in.TxID == "" {
				tr.Coinbase = true
				continue
			}
			pid, ok := parseHash(in.TxID)
			if !ok {
				return nil, fmt.Errorf("index: bad prevout txid %q", in.TxID)
			}
			op := outPoint{pid, in.Vout}
			u, ok := local[op]
			if ok {
				delete(local, op)
			} else {
				u = ix.utxo[op] // unknown prevout: recorded as 0 value, no address
			}
			tr.Ins = append(tr.Ins, IO{Addr: u.addr, Value: u.value, TxID: in.TxID, N: in.Vout})
		}
		for _, o := range t.Vout {
			io := IO{Addr: o.ScriptPubKey.Address, Value: Sat(o.Value), N: o.N, Type: o.ScriptPubKey.Type,
				Fund: tr.Coinbase && o.DevFund}
			tr.Outs = append(tr.Outs, io)
			local[outPoint{id, o.N}] = utxoVal{addr: io.Addr, value: io.Value}
		}
		rec.Txs = append(rec.Txs, tr)
	}
	return rec, nil
}

// Append applies rec on top of the tip and appends it to the file.
func (ix *Index) Append(rec *BlockRec) error {
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.f == nil {
		return errors.New("index closed")
	}
	if rec.Height != int64(len(ix.metas)) {
		return fmt.Errorf("index: append height %d on tip %d", rec.Height, len(ix.metas)-1)
	}
	if len(ix.metas) > 0 && rec.Prev != ix.metas[len(ix.metas)-1].Hash {
		return fmt.Errorf("index: block %d does not extend the indexed tip", rec.Height)
	}
	if len(payload) > maxRecordSize {
		return fmt.Errorf("index: block %d record is %d bytes, over the %d limit", rec.Height, len(payload), maxRecordSize)
	}
	frame := make([]byte, 8, 4096)
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(payload)))
	binary.LittleEndian.PutUint32(frame[4:8], crc32.ChecksumIEEE(payload))
	frame = append(frame, payload...)
	if _, err := ix.f.WriteAt(frame, ix.end); err != nil {
		_ = ix.f.Truncate(ix.end)
		return err
	}
	ix.offsets = append(ix.offsets, ix.end)
	ix.end += int64(len(frame))
	ix.dirty = true
	ix.applyRec(rec)
	return nil
}

func (ix *Index) addHist(addr string, h int64, id [32]byte, delta int64) {
	a := ix.addrs[addr]
	if a == nil {
		a = &AddrState{}
		ix.addrs[addr] = a
	}
	if n := len(a.Hist); n > 0 && a.Hist[n-1].Height == h && a.Hist[n-1].TxID == id {
		a.Hist[n-1].Delta += delta
		return
	}
	a.Hist = append(a.Hist, HistEntry{h, id, delta})
}

func (ix *Index) applyRec(rec *BlockRec) {
	meta := BlockMeta{Height: rec.Height, Hash: rec.Hash, Time: rec.Time, Algo: rec.Algo, Aux: rec.Aux, Tag: rec.Tag,
		NTx: len(rec.Txs), Size: rec.Size, Difficulty: rec.Difficulty}
	genesis := rec.Height == 0
	for i := range rec.Txs {
		t := &rec.Txs[i]
		if t.Coinbase {
			meta.Reward += t.OutTotal()
			meta.DevFund += t.FundTotal()
			meta.Miner = t.MinerAddr()
		} else {
			meta.Fees += t.Fee()
		}
		if genesis {
			continue // genesis coinbase is unspendable: not part of the UTXO set nor the supply
		}
		id, _ := parseHash(t.ID)
		ix.txLoc[id] = rec.Height
		if t.Coinbase {
			ix.cbTx[id] = struct{}{}
		}
		for _, in := range t.Ins {
			pid, _ := parseHash(in.TxID)
			delete(ix.utxo, outPoint{pid, in.N})
			ix.supply -= in.Value
			if in.Addr != "" {
				ix.delAddrOut(in.Addr, outPoint{pid, in.N})
				a := ix.addrs[in.Addr]
				if a == nil {
					a = &AddrState{}
					ix.addrs[in.Addr] = a
				}
				a.Balance -= in.Value
				a.Sent += in.Value
				a.UTXOs--
				ix.addHist(in.Addr, rec.Height, id, -in.Value)
			}
		}
		for _, o := range t.Outs {
			if o.Type == "nulldata" {
				continue
			}
			ix.utxo[outPoint{id, o.N}] = utxoVal{addr: o.Addr, value: o.Value, height: rec.Height, cb: t.Coinbase}
			ix.supply += o.Value
			if o.Addr != "" {
				ix.addAddrOut(o.Addr, outPoint{id, o.N})
				ix.addHist(o.Addr, rec.Height, id, o.Value)
				a := ix.addrs[o.Addr]
				a.Balance += o.Value
				a.Received += o.Value
				a.UTXOs++
			}
		}
	}
	if !genesis {
		ix.devfund += meta.DevFund
	}
	ix.metas = append(ix.metas, meta)
	ix.byHash[rec.Hash] = rec.Height
}

// Rollback removes the tip block (reorg). Returns the removed height.
func (ix *Index) Rollback() (int64, error) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	h := int64(len(ix.metas)) - 1
	if h < 0 {
		return -1, errors.New("index: empty")
	}
	rec, err := ix.recordLocked(h)
	if err != nil {
		return h, err
	}
	if h > 0 {
		for i := len(rec.Txs) - 1; i >= 0; i-- {
			t := &rec.Txs[i]
			id, _ := parseHash(t.ID)
			delete(ix.txLoc, id)
			delete(ix.cbTx, id)
			for _, o := range t.Outs {
				if o.Type == "nulldata" {
					continue
				}
				delete(ix.utxo, outPoint{id, o.N})
				if o.Addr != "" {
					ix.delAddrOut(o.Addr, outPoint{id, o.N})
				}
				ix.supply -= o.Value
				if a := ix.addrs[o.Addr]; o.Addr != "" && a != nil {
					a.Balance -= o.Value
					a.Received -= o.Value
					a.UTXOs--
				}
			}
			for _, in := range t.Ins {
				pid, _ := parseHash(in.TxID)
				_, cb := ix.cbTx[pid]
				ix.utxo[outPoint{pid, in.N}] = utxoVal{addr: in.Addr, value: in.Value, height: ix.txLoc[pid], cb: cb}
				if in.Addr != "" {
					ix.addAddrOut(in.Addr, outPoint{pid, in.N})
				}
				ix.supply += in.Value
				if a := ix.addrs[in.Addr]; in.Addr != "" && a != nil {
					a.Balance += in.Value
					a.Sent -= in.Value
					a.UTXOs++
				}
			}
			// history: drop this tx's entries (they are at the end of each touched address's history)
			touched := map[string]bool{}
			for _, o := range t.Outs {
				touched[o.Addr] = true
			}
			for _, in := range t.Ins {
				touched[in.Addr] = true
			}
			for addr := range touched {
				a := ix.addrs[addr]
				if addr == "" || a == nil {
					continue
				}
				if n := len(a.Hist); n > 0 && a.Hist[n-1].Height == h && a.Hist[n-1].TxID == id {
					a.Hist = a.Hist[:n-1]
				}
				if len(a.Hist) == 0 && a.Balance == 0 {
					delete(ix.addrs, addr)
				}
			}
		}
	}
	if h > 0 {
		ix.devfund -= ix.metas[h].DevFund
	}
	delete(ix.byHash, rec.Hash)
	ix.metas = ix.metas[:h]
	ix.end = ix.offsets[h]
	ix.offsets = ix.offsets[:h]
	if err := ix.f.Truncate(ix.end); err != nil {
		return h, err
	}
	ix.dirty = true
	return h, nil
}

// Wipe deletes everything (used when the node serves a different chain).
func (ix *Index) Wipe() error {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	ix.reset()
	if err := ix.f.Truncate(0); err != nil {
		return err
	}
	return ix.f.Sync()
}

// ---- helpers

func parseHash(s string) ([32]byte, bool) {
	var h [32]byte
	if len(s) != 64 {
		return h, false
	}
	if _, err := hex.Decode(h[:], []byte(s)); err != nil {
		return h, false
	}
	return h, true
}

type byteReader struct {
	b []byte
	i int
}

func (r *byteReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}

func bytesReader(b []byte) io.Reader { return &byteReader{b: b} }
