package store

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/Veinium/veinium/core/types"
)

const (
	recTx        = 'T'
	txRecSize    = 1 + 32 + 32 + 4 + 4 + 4 // type | txid | block hash | offset in block | length | crc
	txIndexFile  = "txindex.dat"
	txCompactMin = 4096
)

// TxLoc locates a transaction inside a stored block.
type TxLoc struct {
	Block types.Hash
	Off   uint32 // byte offset of the tx in the serialized block
	Len   uint32
}

type txLoc struct {
	blk      uint32 // index into TxIndex.blocks
	off, len uint32
}

// TxIndex is a persistent txid -> (block, offset, length) index. It is an append-only log of checksummed
// fixed-size records (the latest record of a txid wins), loaded into memory at startup; a torn or corrupt tail is
// truncated. Records are not removed when a block is disconnected: callers check that the block is still on the
// main chain. Writes are buffered by the OS; Flush (fsync) is called before every UTXO snapshot, so every block at
// or below the snapshot tip is durably indexed and later blocks are re-indexed by the snapshot replay.
type TxIndex struct {
	mu      sync.RWMutex
	path    string
	f       *os.File
	m       map[types.Hash]txLoc
	blocks  []types.Hash
	blockID map[types.Hash]uint32
	nrec    int
	noSync  bool
}

// OpenTxIndex opens (or creates) dir/txindex.dat.
func OpenTxIndex(dir string) (*TxIndex, error) {
	t := &TxIndex{path: filepath.Join(dir, txIndexFile), m: map[types.Hash]txLoc{}, blockID: map[types.Hash]uint32{}}
	var err error
	if t.f, err = os.OpenFile(t.path, os.O_RDWR|os.O_CREATE, 0o600); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.NewSectionReader(t.f, 0, 1<<62))
	if err != nil {
		t.f.Close()
		return nil, err
	}
	good := 0
	for p := 0; p+txRecSize <= len(raw); p += txRecSize {
		r := raw[p : p+txRecSize]
		if r[0] != recTx || crc32.ChecksumIEEE(r[:txRecSize-4]) != binary.LittleEndian.Uint32(r[txRecSize-4:]) {
			break
		}
		var id, bh types.Hash
		copy(id[:], r[1:33])
		copy(bh[:], r[33:65])
		t.m[id] = txLoc{blk: t.bid(bh), off: binary.LittleEndian.Uint32(r[65:]), len: binary.LittleEndian.Uint32(r[69:])}
		t.nrec++
		good = p + txRecSize
	}
	if good != len(raw) {
		if err := t.f.Truncate(int64(good)); err != nil {
			t.f.Close()
			return nil, err
		}
	}
	if _, err := t.f.Seek(int64(good), io.SeekStart); err != nil {
		t.f.Close()
		return nil, err
	}
	return t, nil
}

func (t *TxIndex) bid(h types.Hash) uint32 {
	if id, ok := t.blockID[h]; ok {
		return id
	}
	id := uint32(len(t.blocks))
	t.blocks = append(t.blocks, h)
	t.blockID[h] = id
	return id
}

// SetNoSync disables fsync in Flush (tests only).
func (t *TxIndex) SetNoSync(v bool) { t.mu.Lock(); t.noSync = v; t.mu.Unlock() }

func encodeTxRec(id, bh types.Hash, off, n uint32) []byte {
	r := make([]byte, txRecSize)
	r[0] = recTx
	copy(r[1:33], id[:])
	copy(r[33:65], bh[:])
	binary.LittleEndian.PutUint32(r[65:], off)
	binary.LittleEndian.PutUint32(r[69:], n)
	binary.LittleEndian.PutUint32(r[73:], crc32.ChecksumIEEE(r[:73]))
	return r
}

// AddBlock indexes every transaction of block b (serialized as raw = b.Bytes()).
func (t *TxIndex) AddBlock(b *types.Block, raw []byte) error {
	bh := b.Hash()
	locs := TxOffsets(b, len(raw))
	buf := make([]byte, 0, len(b.Txs)*txRecSize)
	ids := make([]types.Hash, len(b.Txs))
	for i, tx := range b.Txs {
		ids[i] = tx.TxID()
		buf = append(buf, encodeTxRec(ids[i], bh, locs[i][0], locs[i][1])...)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := t.f.Write(buf); err != nil {
		return err
	}
	id := t.bid(bh)
	for i := range ids {
		t.m[ids[i]] = txLoc{blk: id, off: locs[i][0], len: locs[i][1]}
	}
	t.nrec += len(ids)
	return nil
}

// TxOffsets returns (offset, length) of every transaction inside the serialization of b (total length n): the
// transactions are the tail of the block encoding.
func TxOffsets(b *types.Block, n int) [][2]uint32 {
	out := make([][2]uint32, len(b.Txs))
	end := n
	for i := len(b.Txs) - 1; i >= 0; i-- {
		l := len(b.Txs[i].Bytes())
		end -= l
		out[i] = [2]uint32{uint32(end), uint32(l)}
	}
	return out
}

// Get returns the location of txid (the block may no longer be on the main chain).
func (t *TxIndex) Get(id types.Hash) (TxLoc, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	l, ok := t.m[id]
	if !ok {
		return TxLoc{}, false
	}
	return TxLoc{Block: t.blocks[l.blk], Off: l.off, Len: l.len}, true
}

// Len returns the number of indexed transactions.
func (t *TxIndex) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.m)
}

// Flush fsyncs the log.
func (t *TxIndex) Flush() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.noSync {
		return nil
	}
	return t.f.Sync()
}

// NeedsCompaction reports whether the log holds many superseded records.
func (t *TxIndex) NeedsCompaction() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.nrec > txCompactMin && t.nrec > 2*len(t.m)
}

// Compact atomically rewrites the log keeping only entries whose block satisfies keep (e.g. on the main chain).
func (t *TxIndex) Compact(keep func(block types.Hash) bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	tmp := t.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	m := make(map[types.Hash]txLoc, len(t.m))
	var blocks []types.Hash
	ids := map[types.Hash]uint32{}
	buf := make([]byte, 0, 1<<20)
	for id, l := range t.m {
		bh := t.blocks[l.blk]
		if !keep(bh) {
			continue
		}
		nb, ok := ids[bh]
		if !ok {
			nb = uint32(len(blocks))
			blocks = append(blocks, bh)
			ids[bh] = nb
		}
		m[id] = txLoc{blk: nb, off: l.off, len: l.len}
		buf = append(buf, encodeTxRec(id, bh, l.off, l.len)...)
		if len(buf) >= 1<<20 {
			if _, err := f.Write(buf); err != nil {
				f.Close()
				return err
			}
			buf = buf[:0]
		}
	}
	if _, err := f.Write(buf); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	t.f.Close()
	if err := os.Rename(tmp, t.path); err != nil {
		return err
	}
	if t.f, err = os.OpenFile(t.path, os.O_RDWR, 0o600); err != nil {
		return err
	}
	if _, err := t.f.Seek(0, io.SeekEnd); err != nil {
		return err
	}
	t.m, t.blocks, t.blockID, t.nrec = m, blocks, ids, len(m)
	return nil
}

// Close closes the log (after an fsync).
func (t *TxIndex) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.f == nil {
		return nil
	}
	err := errors.Join(t.f.Sync(), t.f.Close())
	t.f = nil
	return err
}
