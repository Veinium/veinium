package store

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/Veinium/veinium/core/types"
)

// UtxoEntry is an unspent output.
type UtxoEntry struct {
	Value    int64
	Script   []byte
	Height   int64
	Coinbase bool
}

// SpentOutput is one undo item: the outpoint a block spent and the entry it removed.
type SpentOutput struct {
	Prev  types.OutPoint
	Entry UtxoEntry
}

// Undo is the undo data of one connected block: spent outputs in spend order.
type Undo struct {
	Spent []SpentOutput
}

// UtxoSet is the in-memory UTXO set of the main chain tip. Safe for concurrent use.
type UtxoSet struct {
	mu     sync.RWMutex
	m      map[types.OutPoint]*UtxoEntry
	tip    types.Hash
	height int64
}

func NewUtxoSet() *UtxoSet { return &UtxoSet{m: map[types.OutPoint]*UtxoEntry{}, height: -1} }

// Tip returns the block the set corresponds to (zero hash + height -1 when empty).
func (u *UtxoSet) Tip() (types.Hash, int64) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.tip, u.height
}

func (u *UtxoSet) Get(op types.OutPoint) (UtxoEntry, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	e, ok := u.m[op]
	if !ok {
		return UtxoEntry{}, false
	}
	return *e, true
}

func (u *UtxoSet) Len() int {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return len(u.m)
}

// ForEach calls f for every entry (read lock held; f must not modify the set).
func (u *UtxoSet) ForEach(f func(op types.OutPoint, e UtxoEntry)) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	for op, e := range u.m {
		f(op, *e)
	}
}

// TotalValue sums all unspent values.
func (u *UtxoSet) TotalValue() int64 {
	var t int64
	u.ForEach(func(_ types.OutPoint, e UtxoEntry) { t += e.Value })
	return t
}

// ApplyBlock mechanically connects block b at height on top of the current tip: removes spent outputs and adds
// new ones. Validation (scripts, amounts, maturity) is the caller's job; ApplyBlock only fails on a missing
// input or an output collision, in which case the set is left unchanged.
func (u *UtxoSet) ApplyBlock(b *types.Block, height int64) (*Undo, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if b.Header.PrevBlock != u.tip && u.height >= 0 {
		return nil, fmt.Errorf("utxo: block does not extend tip")
	}
	undo := &Undo{}
	added := []types.OutPoint{}
	rollback := func() {
		for _, op := range added {
			delete(u.m, op)
		}
		for i := len(undo.Spent) - 1; i >= 0; i-- {
			e := undo.Spent[i].Entry
			u.m[undo.Spent[i].Prev] = &e
		}
	}
	for _, tx := range b.Txs {
		if !tx.IsCoinbase() {
			for _, in := range tx.Inputs {
				e, ok := u.m[in.Prev]
				if !ok {
					rollback()
					return nil, fmt.Errorf("utxo: missing or spent input %s:%d", in.Prev.TxID, in.Prev.Index)
				}
				undo.Spent = append(undo.Spent, SpentOutput{Prev: in.Prev, Entry: *e})
				delete(u.m, in.Prev)
			}
		}
		id := tx.TxID()
		for i, o := range tx.Outputs {
			op := types.OutPoint{TxID: id, Index: uint32(i)}
			if _, exists := u.m[op]; exists {
				rollback()
				return nil, fmt.Errorf("utxo: output %s:%d already exists", id, i)
			}
			u.m[op] = &UtxoEntry{Value: o.Value, Script: append([]byte(nil), o.ScriptPubKey...), Height: height, Coinbase: tx.IsCoinbase()}
			added = append(added, op)
		}
	}
	u.tip = b.Hash()
	u.height = height
	return undo, nil
}

// UndoBlock disconnects block b (the current tip) using its undo data.
func (u *UtxoSet) UndoBlock(b *types.Block, undo *Undo) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if b.Hash() != u.tip {
		return errors.New("utxo: block is not the tip")
	}
	nIn := 0
	for _, tx := range b.Txs {
		if !tx.IsCoinbase() {
			nIn += len(tx.Inputs)
		}
	}
	if nIn != len(undo.Spent) {
		return errors.New("utxo: undo data does not match block")
	}
	// Reverse tx order so that outputs created and spent inside the block cancel out correctly.
	k := len(undo.Spent)
	for i := len(b.Txs) - 1; i >= 0; i-- {
		tx := b.Txs[i]
		id := tx.TxID()
		for j := range tx.Outputs {
			delete(u.m, types.OutPoint{TxID: id, Index: uint32(j)})
		}
		if tx.IsCoinbase() {
			continue
		}
		for j := len(tx.Inputs) - 1; j >= 0; j-- {
			k--
			e := undo.Spent[k].Entry
			u.m[undo.Spent[k].Prev] = &e
		}
	}
	u.tip = b.Header.PrevBlock
	u.height--
	return nil
}

// Reset empties the set.
func (u *UtxoSet) Reset() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.m = map[types.OutPoint]*UtxoEntry{}
	u.tip = types.Hash{}
	u.height = -1
}

// ---- serialization

func writeEntry(w io.Writer, e *UtxoEntry) {
	var b [17]byte
	binary.LittleEndian.PutUint64(b[0:], uint64(e.Value))
	binary.LittleEndian.PutUint64(b[8:], uint64(e.Height))
	if e.Coinbase {
		b[16] = 1
	}
	w.Write(b[:])
	types.WriteVarBytes(w, e.Script)
}

func readEntry(r io.Reader) (UtxoEntry, error) {
	var b [17]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return UtxoEntry{}, err
	}
	e := UtxoEntry{Value: int64(binary.LittleEndian.Uint64(b[0:])), Height: int64(binary.LittleEndian.Uint64(b[8:])), Coinbase: b[16] == 1}
	var err error
	e.Script, err = types.ReadVarBytes(r)
	return e, err
}

func writeOutPoint(w io.Writer, op types.OutPoint) {
	w.Write(op.TxID[:])
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], op.Index)
	w.Write(b[:])
}

func readOutPoint(r io.Reader) (types.OutPoint, error) {
	var op types.OutPoint
	var b [36]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return op, err
	}
	copy(op.TxID[:], b[:32])
	op.Index = binary.LittleEndian.Uint32(b[32:])
	return op, nil
}

// Bytes serializes undo data.
func (d *Undo) Bytes() []byte {
	var w bytes.Buffer
	types.WriteVarInt(&w, uint64(len(d.Spent)))
	for i := range d.Spent {
		writeOutPoint(&w, d.Spent[i].Prev)
		writeEntry(&w, &d.Spent[i].Entry)
	}
	return w.Bytes()
}

// DecodeUndo parses undo data.
func DecodeUndo(b []byte) (*Undo, error) {
	r := bytes.NewReader(b)
	n, err := types.ReadVarInt(r)
	if err != nil || n > 1<<24 {
		return nil, errors.New("undo: bad count")
	}
	d := &Undo{Spent: make([]SpentOutput, 0, n)}
	for i := uint64(0); i < n; i++ {
		op, err := readOutPoint(r)
		if err != nil {
			return nil, err
		}
		e, err := readEntry(r)
		if err != nil {
			return nil, err
		}
		d.Spent = append(d.Spent, SpentOutput{Prev: op, Entry: e})
	}
	if r.Len() != 0 {
		return nil, errors.New("undo: trailing data")
	}
	return d, nil
}

// ---- snapshots

const snapMagic = "VUTXOSN1"

// SaveSnapshot atomically writes the set to dir/utxo.snap (tmp file + fsync + rename).
func (u *UtxoSet) SaveSnapshot(dir string) error {
	u.mu.RLock()
	defer u.mu.RUnlock()
	final := filepath.Join(dir, "utxo.snap")
	tmp := final + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	bw := bufio.NewWriterSize(io.MultiWriter(f, h), 1<<20)
	bw.WriteString(snapMagic)
	bw.Write(u.tip[:])
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(u.height))
	bw.Write(b[:])
	binary.LittleEndian.PutUint64(b[:], uint64(len(u.m)))
	bw.Write(b[:])
	for op, e := range u.m {
		writeOutPoint(bw, op)
		writeEntry(bw, e)
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(h.Sum(nil)); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, final)
}

// LoadSnapshot replaces the set with dir/utxo.snap. Returns an error (set untouched) if the file is missing or
// inconsistent; callers then rebuild from blocks.
func (u *UtxoSet) LoadSnapshot(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "utxo.snap"))
	if err != nil {
		return err
	}
	if len(raw) < len(snapMagic)+32+16+32 {
		return errors.New("utxo snapshot: short")
	}
	body, sum := raw[:len(raw)-32], raw[len(raw)-32:]
	if s := sha256.Sum256(body); !bytes.Equal(s[:], sum) {
		return errors.New("utxo snapshot: checksum mismatch")
	}
	if string(body[:8]) != snapMagic {
		return errors.New("utxo snapshot: bad magic")
	}
	r := bytes.NewReader(body[8:])
	var tip types.Hash
	io.ReadFull(r, tip[:])
	var b [8]byte
	io.ReadFull(r, b[:])
	height := int64(binary.LittleEndian.Uint64(b[:]))
	io.ReadFull(r, b[:])
	n := binary.LittleEndian.Uint64(b[:])
	m := make(map[types.OutPoint]*UtxoEntry, n)
	for i := uint64(0); i < n; i++ {
		op, err := readOutPoint(r)
		if err != nil {
			return fmt.Errorf("utxo snapshot: %w", err)
		}
		e, err := readEntry(r)
		if err != nil {
			return fmt.Errorf("utxo snapshot: %w", err)
		}
		m[op] = &e
	}
	if r.Len() != 0 {
		return errors.New("utxo snapshot: trailing data")
	}
	u.mu.Lock()
	u.m, u.tip, u.height = m, tip, height
	u.mu.Unlock()
	return nil
}
