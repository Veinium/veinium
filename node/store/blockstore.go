// Package store implements Veinium's on-disk persistence:
//
//   - block data in rotating files blocks/blk00000.dat, blk00001.dat, ... (at most MaxFileSize bytes each) and the
//     undo data of connected blocks in the paired files blocks/rev00000.dat, ... (the undo of a block stored in
//     blkN always goes to revN, so a pair can be pruned together);
//   - a persistent block index (blockindex.dat): one checksummed fixed-size record per state change of a block
//     (header, height, status, data/undo positions, AuxPoW parent info). Startup rebuilds the block tree from it
//     without reading any block;
//   - a persistent transaction index (txindex.go) and the in-memory UTXO set with atomic snapshots (utxo.go).
//
// Crash safety: payload bytes are always written (and fsynced) before the index record that references them, and
// the index record is fsynced before the write is acknowledged. On open the index is scanned record by record;
// the first truncated or corrupt record ends the scan, the index is truncated there and every data file is
// truncated to the end of the last payload the index references. A record is therefore either durable or absent.
package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/Veinium/veinium/core/types"
)

const (
	// DefaultMaxFileSize is the size limit of one blkNNNNN.dat file.
	DefaultMaxFileSize = 128 << 20

	recIndex = 'I'

	// index record: type | hash | header80 | height | status | blk pos | rev pos | parent tag | parent hash |
	// parent prev | parent height | crc
	indexRecSize = 1 + 32 + 80 + 8 + 1 + posSize + posSize + 8 + 32 + 32 + 8 + 4
	posSize      = 16 // file u32 | offset u32 | length u32 | payload crc u32

	dataMagic = 0x314d4e56 // "VNM1" little-endian, prefixes every payload in blk/rev files
)

// Block status flags (persisted).
const (
	StatusHaveData uint8 = 1 << 0 // block payload stored
	StatusHaveUndo uint8 = 1 << 1 // undo payload stored (block was connected at least once)
	StatusInvalid  uint8 = 1 << 2 // block (or ancestor) known invalid
	StatusPruned   uint8 = 1 << 3 // payloads deleted by pruning (the block was valid)
)

var (
	// ErrNotFound is returned when a block or undo record is not stored.
	ErrNotFound = errors.New("store: not found")
	// ErrPruned is returned when the requested data was deleted by pruning.
	ErrPruned = errors.New("store: block data pruned")
	// ErrLegacyFormat is returned when dir holds the pre-Veinium single-file format.
	ErrLegacyFormat = errors.New("store: legacy blocks.dat format")
)

// Pos locates a payload in a blk/rev file.
type Pos struct {
	File uint32
	Off  uint32
	Len  uint32
	CRC  uint32
}

// BlockMeta is the persisted index entry of one block.
type BlockMeta struct {
	Hash   types.Hash
	Header types.Header
	Height int64
	Status uint8
	Data   Pos
	Undo   Pos
	// AuxPoW parent information (consensus.ParentInfo), so the registry and the block tree are rebuilt without
	// reading blocks.
	ParentTag    [8]byte
	ParentHash   types.Hash
	ParentPrev   types.Hash
	ParentHeight int64
}

func (m *BlockMeta) Has(f uint8) bool { return m.Status&f != 0 }

func (m *BlockMeta) encode() []byte {
	r := make([]byte, indexRecSize)
	r[0] = recIndex
	copy(r[1:33], m.Hash[:])
	copy(r[33:113], m.Header.Bytes())
	binary.LittleEndian.PutUint64(r[113:], uint64(m.Height))
	r[121] = m.Status
	putPos(r[122:], m.Data)
	putPos(r[138:], m.Undo)
	copy(r[154:162], m.ParentTag[:])
	copy(r[162:194], m.ParentHash[:])
	copy(r[194:226], m.ParentPrev[:])
	binary.LittleEndian.PutUint64(r[226:], uint64(m.ParentHeight))
	binary.LittleEndian.PutUint32(r[234:], crc32.ChecksumIEEE(r[:234]))
	return r
}

func decodeMeta(r []byte) (BlockMeta, bool) {
	var m BlockMeta
	if len(r) != indexRecSize || r[0] != recIndex || crc32.ChecksumIEEE(r[:234]) != binary.LittleEndian.Uint32(r[234:]) {
		return m, false
	}
	copy(m.Hash[:], r[1:33])
	h, err := types.HeaderFromBytes(r[33:113])
	if err != nil {
		return m, false
	}
	m.Header = h
	m.Height = int64(binary.LittleEndian.Uint64(r[113:]))
	m.Status = r[121]
	m.Data = getPos(r[122:])
	m.Undo = getPos(r[138:])
	copy(m.ParentTag[:], r[154:162])
	copy(m.ParentHash[:], r[162:194])
	copy(m.ParentPrev[:], r[194:226])
	m.ParentHeight = int64(binary.LittleEndian.Uint64(r[226:]))
	return m, true
}

func putPos(b []byte, p Pos) {
	binary.LittleEndian.PutUint32(b, p.File)
	binary.LittleEndian.PutUint32(b[4:], p.Off)
	binary.LittleEndian.PutUint32(b[8:], p.Len)
	binary.LittleEndian.PutUint32(b[12:], p.CRC)
}

func getPos(b []byte) Pos {
	return Pos{File: binary.LittleEndian.Uint32(b), Off: binary.LittleEndian.Uint32(b[4:]), Len: binary.LittleEndian.Uint32(b[8:]),
		CRC: binary.LittleEndian.Uint32(b[12:])}
}

// Options of a BlockStore.
type Options struct {
	MaxFileSize int64 // per blk file (default DefaultMaxFileSize)
	NoSync      bool  // skip fsync (tests / benchmarks only)
}

type fileInfo struct {
	blkEnd, revEnd int64
	maxHeight      int64 // highest block stored in blkN (-1 none)
}

// BlockStore stores blocks and undo data indexed by block hash. Safe for concurrent use.
type BlockStore struct {
	mu      sync.Mutex
	dir     string
	bdir    string
	opt     Options
	idx     *os.File
	nrec    int // records in blockindex.dat
	meta    map[types.Hash]*BlockMeta
	files   map[uint32]*fileInfo
	handles map[string]*os.File
	cur     uint32 // current blk file for appends
	pruned  int64  // highest height whose data may have been pruned (-1 none)

	// FailPutUndo, when set, is asked before each undo write and its error is returned in place of the write.
	// Tests use it to simulate a disk fault; it is never set in production.
	FailPutUndo func(types.Hash) error
}

// OpenBlockStore opens (or creates) the store in dir with default options and performs crash recovery.
func OpenBlockStore(dir string) (*BlockStore, error) { return OpenBlockStoreOpts(dir, Options{}) }

// OpenBlockStoreOpts opens (or creates) the store in dir and performs crash recovery.
func OpenBlockStoreOpts(dir string, opt Options) (*BlockStore, error) {
	if opt.MaxFileSize <= 0 {
		opt.MaxFileSize = DefaultMaxFileSize
	}
	if _, err := os.Stat(filepath.Join(dir, "blocks.dat")); err == nil {
		return nil, fmt.Errorf("%w in %s: run with a fresh data directory (pre-launch format change)", ErrLegacyFormat, dir)
	}
	s := &BlockStore{dir: dir, bdir: filepath.Join(dir, "blocks"), opt: opt, meta: map[types.Hash]*BlockMeta{},
		files: map[uint32]*fileInfo{}, handles: map[string]*os.File{}, pruned: -1}
	if err := os.MkdirAll(s.bdir, 0o700); err != nil {
		return nil, err
	}
	var err error
	if s.idx, err = os.OpenFile(filepath.Join(dir, "blockindex.dat"), os.O_RDWR|os.O_CREATE, 0o600); err != nil {
		return nil, err
	}
	if err := s.recover(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *BlockStore) fileName(kind string, n uint32) string {
	return filepath.Join(s.bdir, fmt.Sprintf("%s%05d.dat", kind, n))
}

func (s *BlockStore) fi(n uint32) *fileInfo {
	f := s.files[n]
	if f == nil {
		f = &fileInfo{maxHeight: -1}
		s.files[n] = f
	}
	return f
}

func (s *BlockStore) recover() error {
	raw, err := io.ReadAll(io.NewSectionReader(s.idx, 0, 1<<62))
	if err != nil {
		return err
	}
	good := 0
	for p := 0; p+indexRecSize <= len(raw); p += indexRecSize {
		m, ok := decodeMeta(raw[p : p+indexRecSize])
		if !ok {
			break
		}
		mm := m
		s.meta[m.Hash] = &mm
		good = p + indexRecSize
		s.nrec++
	}
	if good != len(raw) {
		if err := s.idx.Truncate(int64(good)); err != nil {
			return err
		}
	}
	sizes := map[string]int64{}
	if ents, err := os.ReadDir(s.bdir); err == nil {
		for _, e := range ents {
			if st, err := e.Info(); err == nil {
				sizes[e.Name()] = st.Size()
			}
		}
	}
	present := func(kind string, p Pos) bool {
		sz, ok := sizes[fmt.Sprintf("%s%05d.dat", kind, p.File)]
		return ok && sz >= int64(p.Off)+8+int64(p.Len)
	}
	// Payloads lost (cannot happen with the fsync ordering unless the disk lied, or a file was deleted by hand):
	// forget them so the chain re-downloads / re-connects the blocks.
	for h, m := range s.meta {
		if m.Has(StatusPruned) {
			continue
		}
		if m.Has(StatusHaveUndo) && !present("rev", m.Undo) {
			m.Status &^= StatusHaveUndo
			m.Undo = Pos{}
		}
		if m.Has(StatusHaveData) && !present("blk", m.Data) {
			if m.Has(StatusInvalid) {
				m.Status &^= StatusHaveData
			} else {
				delete(s.meta, h)
			}
		}
	}
	// Referenced extents per file.
	for _, m := range s.meta {
		if m.Has(StatusPruned) {
			if m.Height > s.pruned {
				s.pruned = m.Height
			}
			continue
		}
		if m.Has(StatusHaveData) {
			f := s.fi(m.Data.File)
			f.blkEnd = max(f.blkEnd, int64(m.Data.Off)+8+int64(m.Data.Len))
			f.maxHeight = max(f.maxHeight, m.Height)
		}
		if m.Has(StatusHaveUndo) {
			f := s.fi(m.Undo.File)
			f.revEnd = max(f.revEnd, int64(m.Undo.Off)+8+int64(m.Undo.Len))
		}
	}
	// Truncate unreferenced tails (torn writes) and find the append file.
	ents, err := os.ReadDir(s.bdir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		var kind string
		var n uint32
		if _, err := fmt.Sscanf(e.Name(), "blk%05d.dat", &n); err == nil {
			kind = "blk"
		} else if _, err := fmt.Sscanf(e.Name(), "rev%05d.dat", &n); err == nil {
			kind = "rev"
		} else {
			continue
		}
		f := s.fi(n)
		want := f.blkEnd
		if kind == "rev" {
			want = f.revEnd
		}
		st, err := e.Info()
		if err != nil {
			return err
		}
		if st.Size() != want {
			if err := os.Truncate(filepath.Join(s.bdir, e.Name()), want); err != nil {
				return err
			}
		}
		if kind == "blk" && n > s.cur {
			s.cur = n
		}
	}
	for n := range s.files {
		if n > s.cur && s.files[n].blkEnd > 0 {
			s.cur = n
		}
	}
	if _, err := s.idx.Seek(int64(good), io.SeekStart); err != nil {
		return err
	}
	// Compact the log when it is mostly superseded records.
	if s.nrec > 2*len(s.meta)+1024 {
		return s.compactLocked()
	}
	return nil
}

// compactLocked rewrites blockindex.dat with one record per block (sorted by height), atomically.
func (s *BlockStore) compactLocked() error {
	ms := s.sortedLocked()
	p := filepath.Join(s.dir, "blockindex.dat")
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	buf := make([]byte, 0, len(ms)*indexRecSize)
	for _, m := range ms {
		buf = append(buf, m.encode()...)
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
	s.idx.Close()
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	if s.idx, err = os.OpenFile(p, os.O_RDWR, 0o600); err != nil {
		return err
	}
	s.nrec = len(ms)
	_, err = s.idx.Seek(0, io.SeekEnd)
	return err
}

func (s *BlockStore) sortedLocked() []*BlockMeta {
	ms := make([]*BlockMeta, 0, len(s.meta))
	for _, m := range s.meta {
		ms = append(ms, m)
	}
	sort.Slice(ms, func(i, j int) bool {
		if ms[i].Height != ms[j].Height {
			return ms[i].Height < ms[j].Height
		}
		return bytes.Compare(ms[i].Hash[:], ms[j].Hash[:]) < 0
	})
	return ms
}

// SetNoSync disables fsync (tests only).
func (s *BlockStore) SetNoSync(v bool) {
	s.mu.Lock()
	s.opt.NoSync = v
	s.mu.Unlock()
}

func (s *BlockStore) handle(kind string, n uint32) (*os.File, error) {
	name := s.fileName(kind, n)
	if f := s.handles[name]; f != nil {
		return f, nil
	}
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	s.handles[name] = f
	return f, nil
}

// appendPayload writes magic|len|payload at the end of kind file n and fsyncs it.
func (s *BlockStore) appendPayload(kind string, n uint32, end *int64, payload []byte) (Pos, error) {
	f, err := s.handle(kind, n)
	if err != nil {
		return Pos{}, err
	}
	if *end+8+int64(len(payload)) > 1<<32-1 {
		return Pos{}, errors.New("store: data file offset overflow")
	}
	buf := make([]byte, 8+len(payload))
	binary.LittleEndian.PutUint32(buf, dataMagic)
	binary.LittleEndian.PutUint32(buf[4:], uint32(len(payload)))
	copy(buf[8:], payload)
	if _, err := f.WriteAt(buf, *end); err != nil {
		return Pos{}, err
	}
	if !s.opt.NoSync {
		if err := f.Sync(); err != nil {
			return Pos{}, err
		}
	}
	p := Pos{File: n, Off: uint32(*end), Len: uint32(len(payload)), CRC: crc32.ChecksumIEEE(payload)}
	*end += int64(len(buf))
	return p, nil
}

func (s *BlockStore) writeMeta(m *BlockMeta) error {
	if _, err := s.idx.Write(m.encode()); err != nil {
		return err
	}
	if !s.opt.NoSync {
		if err := s.idx.Sync(); err != nil {
			return err
		}
	}
	s.nrec++
	cp := *m
	s.meta[m.Hash] = &cp
	return nil
}

// PutBlock stores a block (idempotent). meta carries the height and the AuxPoW parent info; its Hash, Header,
// Status and positions are filled here.
func (s *BlockStore) PutBlock(b *types.Block, meta BlockMeta) error {
	h := b.Hash()
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.meta[h]
	if old != nil && old.Has(StatusHaveData) && !old.Has(StatusPruned) {
		return nil
	}
	payload := b.Bytes()
	f := s.fi(s.cur)
	if f.blkEnd > 0 && f.blkEnd+8+int64(len(payload)) > s.opt.MaxFileSize {
		s.cur++
		f = s.fi(s.cur)
	}
	pos, err := s.appendPayload("blk", s.cur, &f.blkEnd, payload)
	if err != nil {
		return err
	}
	f.maxHeight = max(f.maxHeight, meta.Height)
	meta.Hash, meta.Header, meta.Data = h, b.Header, pos
	meta.Status = StatusHaveData
	if old != nil {
		meta.Status |= old.Status & StatusInvalid
	}
	return s.writeMeta(&meta)
}

// PutUndo stores undo data for a connected block (replaces the previous undo record if any).
func (s *BlockStore) PutUndo(h types.Hash, undo []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.meta[h]
	if m == nil || !m.Has(StatusHaveData) {
		return ErrNotFound
	}
	if m.Has(StatusPruned) {
		return ErrPruned
	}
	if s.FailPutUndo != nil {
		if err := s.FailPutUndo(h); err != nil {
			return err
		}
	}
	f := s.fi(m.Data.File)
	pos, err := s.appendPayload("rev", m.Data.File, &f.revEnd, undo)
	if err != nil {
		return err
	}
	nm := *m
	nm.Undo = pos
	nm.Status |= StatusHaveUndo
	return s.writeMeta(&nm)
}

// MarkInvalid persistently flags a block as invalid (hdr may be nil when the header is unknown to the store).
func (s *BlockStore) MarkInvalid(h types.Hash, hdr *types.Header, height int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.meta[h]
	if m != nil && m.Has(StatusInvalid) {
		return nil
	}
	var nm BlockMeta
	if m != nil {
		nm = *m
	} else {
		nm = BlockMeta{Hash: h, Height: height, ParentHeight: -1}
		if hdr != nil {
			nm.Header = *hdr
		}
	}
	nm.Status |= StatusInvalid
	return s.writeMeta(&nm)
}

func (s *BlockStore) IsInvalid(h types.Hash) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.meta[h]
	return m != nil && m.Has(StatusInvalid)
}

// HasBlock reports whether the block was stored (its data may have been pruned since).
func (s *BlockStore) HasBlock(h types.Hash) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.meta[h]
	return m != nil && m.Has(StatusHaveData)
}

// HaveBlockData reports whether the block payload is readable (stored and not pruned).
func (s *BlockStore) HaveBlockData(h types.Hash) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.meta[h]
	return m != nil && m.Has(StatusHaveData) && !m.Has(StatusPruned)
}

// Meta returns a copy of the index entry of h.
func (s *BlockStore) Meta(h types.Hash) (BlockMeta, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.meta[h]
	if m == nil {
		return BlockMeta{}, false
	}
	return *m, true
}

// Index returns copies of all index entries sorted by height (parents before children).
func (s *BlockStore) Index() []BlockMeta {
	s.mu.Lock()
	defer s.mu.Unlock()
	ms := s.sortedLocked()
	out := make([]BlockMeta, len(ms))
	for i, m := range ms {
		out[i] = *m
	}
	return out
}

func (s *BlockStore) readPos(kind string, p Pos, off, n uint32, verify bool) ([]byte, error) {
	f, err := s.handle(kind, p.File)
	if err != nil {
		return nil, err
	}
	if !verify {
		if off+n > p.Len {
			return nil, errors.New("store: range outside payload")
		}
		buf := make([]byte, n)
		if _, err := f.ReadAt(buf, int64(p.Off)+8+int64(off)); err != nil {
			return nil, err
		}
		return buf, nil
	}
	buf := make([]byte, 8+int(p.Len))
	if _, err := f.ReadAt(buf, int64(p.Off)); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(buf) != dataMagic || binary.LittleEndian.Uint32(buf[4:]) != p.Len {
		return nil, errors.New("store: bad record header")
	}
	pl := buf[8:]
	if crc32.ChecksumIEEE(pl) != p.CRC {
		return nil, errors.New("store: record checksum mismatch")
	}
	return pl, nil
}

func (s *BlockStore) lookup(h types.Hash, undo bool) (*BlockMeta, error) {
	m := s.meta[h]
	if m == nil || !m.Has(StatusHaveData) {
		return nil, ErrNotFound
	}
	if m.Has(StatusPruned) {
		return nil, ErrPruned
	}
	if undo && !m.Has(StatusHaveUndo) {
		return nil, ErrNotFound
	}
	return m, nil
}

// GetBlock reads a block by hash.
func (s *BlockStore) GetBlock(h types.Hash) (*types.Block, error) {
	raw, err := s.GetBlockBytes(h)
	if err != nil {
		return nil, err
	}
	return types.DeserializeBlock(bytes.NewReader(raw))
}

// GetBlockBytes returns the raw serialized block (checksum verified).
func (s *BlockStore) GetBlockBytes(h types.Hash) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.lookup(h, false)
	if err != nil {
		return nil, err
	}
	return s.readPos("blk", m.Data, 0, 0, true)
}

// ReadBlockRange returns n bytes at offset off of the serialized block h (no checksum: callers verify the
// content, e.g. by txid).
func (s *BlockStore) ReadBlockRange(h types.Hash, off, n uint32) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.lookup(h, false)
	if err != nil {
		return nil, err
	}
	return s.readPos("blk", m.Data, off, n, false)
}

// GetUndo reads the undo data of a block.
func (s *BlockStore) GetUndo(h types.Hash) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.lookup(h, true)
	if err != nil {
		return nil, err
	}
	return s.readPos("rev", m.Undo, 0, 0, true)
}

// DiskUsage returns the total size of the blk/rev files.
func (s *BlockStore) DiskUsage() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var t int64
	for _, f := range s.files {
		t += f.blkEnd + f.revEnd
	}
	return t
}

// PruneHeight returns the highest height whose data may have been pruned (-1 if nothing was pruned).
func (s *BlockStore) PruneHeight() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pruned
}

// FileCount returns the number of blk files holding data.
func (s *BlockStore) FileCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, f := range s.files {
		if f.blkEnd > 0 {
			n++
		}
	}
	return n
}

// Prune deletes the oldest blk/rev file pairs whose blocks are all below belowHeight until the disk usage is at
// most target bytes. The file being appended to is never deleted. Index entries of the deleted blocks are
// flagged StatusPruned (they stay in the index: headers, heights and status survive). Returns the number of file
// pairs deleted.
func (s *BlockStore) Prune(target int64, belowHeight int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var usage int64
	var nums []uint32
	for n, f := range s.files {
		usage += f.blkEnd + f.revEnd
		if n != s.cur && f.blkEnd > 0 && f.maxHeight < belowHeight {
			nums = append(nums, n)
		}
	}
	sort.Slice(nums, func(i, j int) bool { return nums[i] < nums[j] })
	deleted := 0
	for _, n := range nums {
		if usage <= target {
			break
		}
		f := s.files[n]
		// Flag the entries first (durable), then delete the files: a crash in between leaves orphan files that the
		// next prune removes, never index entries pointing to missing data.
		for _, m := range s.meta {
			if m.Has(StatusHaveData) && !m.Has(StatusPruned) && m.Data.File == n {
				nm := *m
				nm.Status |= StatusPruned
				nm.Status &^= StatusHaveUndo
				nm.Undo = Pos{}
				if _, err := s.idx.Write(nm.encode()); err != nil {
					return deleted, err
				}
				s.nrec++
				*m = nm
				if nm.Height > s.pruned {
					s.pruned = nm.Height
				}
			}
		}
		if !s.opt.NoSync {
			if err := s.idx.Sync(); err != nil {
				return deleted, err
			}
		}
		for _, kind := range []string{"blk", "rev"} {
			name := s.fileName(kind, n)
			if h := s.handles[name]; h != nil {
				h.Close()
				delete(s.handles, name)
			}
			if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
				return deleted, err
			}
		}
		usage -= f.blkEnd + f.revEnd
		delete(s.files, n)
		deleted++
	}
	return deleted, nil
}

// Close closes the files.
func (s *BlockStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for k, f := range s.handles {
		errs = append(errs, f.Close())
		delete(s.handles, k)
	}
	if s.idx != nil {
		errs = append(errs, s.idx.Close())
		s.idx = nil
	}
	return errors.Join(errs...)
}

func (s *BlockStore) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fmt.Sprintf("BlockStore(%s, %d blocks)", s.dir, len(s.meta))
}
