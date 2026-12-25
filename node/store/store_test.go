package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

func coinbase(height int64, value int64, tag byte) *types.Tx {
	sig := make([]byte, 9)
	sig[0] = 8
	binary.LittleEndian.PutUint64(sig[1:], uint64(height))
	return &types.Tx{Version: 1,
		Inputs:  []types.TxIn{{Prev: types.OutPoint{Index: 0xFFFFFFFF}, ScriptSig: append(sig, tag), Sequence: 0xFFFFFFFF}},
		Outputs: []types.TxOut{{Value: value, ScriptPubKey: []byte{0x51, tag}}}}
}

func mkBlock(prev types.Hash, height int64, txs ...*types.Tx) *types.Block {
	b := &types.Block{Header: types.Header{Version: 1, PrevBlock: prev, Time: uint32(1000 + height), Bits: 0x207fffff}}
	b.Txs = append([]*types.Tx{coinbase(height, 50, byte(height))}, txs...)
	b.Header.MerkleRoot = b.TxMerkleRoot()
	return b
}

func spend(op types.OutPoint, value int64) *types.Tx {
	return &types.Tx{Version: 1, Inputs: []types.TxIn{{Prev: op, Sequence: 0xFFFFFFFF}},
		Outputs: []types.TxOut{{Value: value, ScriptPubKey: []byte{0x52}}}}
}

func put(t *testing.T, s *BlockStore, b *types.Block, height int64) {
	t.Helper()
	if err := s.PutBlock(b, BlockMeta{Height: height, ParentHeight: -1}); err != nil {
		t.Fatal(err)
	}
}

func TestBlockStoreRoundTripAndReopen(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenBlockStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	var prev types.Hash
	var hashes []types.Hash
	for i := int64(0); i < 5; i++ {
		b := mkBlock(prev, i)
		if err := s.PutBlock(b, BlockMeta{Height: i, ParentTag: [8]byte{'L', 'T', 'C'}, ParentPrev: types.Hash{byte(i)}, ParentHeight: 100 + i}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutUndo(b.Hash(), []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		prev = b.Hash()
		hashes = append(hashes, prev)
	}
	s.MarkInvalid(hashes[4], nil, 4)
	unknown := types.Hash{0xee}
	s.MarkInvalid(unknown, &types.Header{Version: 9}, 7)
	s.Close()

	s, err = OpenBlockStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ix := s.Index()
	if len(ix) != 6 || ix[2].Hash != hashes[2] || ix[2].Height != 2 {
		t.Fatalf("index mismatch: %d entries", len(ix))
	}
	for i, h := range hashes {
		b, err := s.GetBlock(h)
		if err != nil || b.Hash() != h {
			t.Fatalf("block %d: %v", i, err)
		}
		u, err := s.GetUndo(h)
		if err != nil || len(u) != 1 || u[0] != byte(i) {
			t.Fatalf("undo %d: %v %v", i, u, err)
		}
		m, _ := s.Meta(h)
		if m.Header != b.Header || m.ParentHeight != 100+int64(i) || m.ParentPrev[0] != byte(i) || m.ParentTag[0] != 'L' {
			t.Fatalf("meta %d not persisted: %+v", i, m)
		}
	}
	if !s.IsInvalid(hashes[4]) || s.IsInvalid(hashes[3]) || !s.IsInvalid(unknown) || s.HasBlock(unknown) {
		t.Fatal("invalid flags not persisted")
	}
	// Idempotent PutBlock.
	b0, _ := s.GetBlock(hashes[0])
	put(t, s, b0, 0)
	if s.DiskUsage() == 0 || s.FileCount() != 1 {
		t.Fatal("usage")
	}
}

func TestBlockStoreRotationAndRanges(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenBlockStoreOpts(dir, Options{MaxFileSize: 1000, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	var prev types.Hash
	var blocks []*types.Block
	for i := int64(0); i < 30; i++ {
		b := mkBlock(prev, i, spend(types.OutPoint{TxID: types.Hash{byte(i)}}, 10))
		put(t, s, b, i)
		s.PutUndo(b.Hash(), bytes.Repeat([]byte{byte(i)}, 50))
		prev = b.Hash()
		blocks = append(blocks, b)
	}
	if s.FileCount() < 5 {
		t.Fatalf("expected rotation, got %d files", s.FileCount())
	}
	for _, e := range mustReadDir(t, filepath.Join(dir, "blocks")) {
		if st, _ := e.Info(); strings.HasPrefix(e.Name(), "blk") && st.Size() > 1000 {
			t.Fatalf("%s is %d bytes", e.Name(), st.Size())
		}
	}
	// Tx ranges.
	b := blocks[7]
	raw := b.Bytes()
	for i, l := range TxOffsets(b, len(raw)) {
		got, err := s.ReadBlockRange(b.Hash(), l[0], l[1])
		if err != nil || !bytes.Equal(got, b.Txs[i].Bytes()) {
			t.Fatalf("range %d: %v", i, err)
		}
	}
	if _, err := s.ReadBlockRange(b.Hash(), 0, uint32(len(raw)+1)); err == nil {
		t.Fatal("out of range read accepted")
	}
	s.Close()
	s, err = OpenBlockStoreOpts(dir, Options{MaxFileSize: 1000})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i, b := range blocks {
		if got, err := s.GetBlock(b.Hash()); err != nil || got.Hash() != b.Hash() {
			t.Fatalf("block %d after reopen: %v", i, err)
		}
	}
	// Appends continue in the last file.
	put(t, s, mkBlock(prev, 30), 30)
}

func TestBlockStorePrune(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenBlockStoreOpts(dir, Options{MaxFileSize: 600, NoSync: true})
	var prev types.Hash
	var hashes []types.Hash
	for i := int64(0); i < 40; i++ {
		b := mkBlock(prev, i)
		put(t, s, b, i)
		s.PutUndo(b.Hash(), []byte{1, 2, 3})
		prev = b.Hash()
		hashes = append(hashes, prev)
	}
	files, usage := s.FileCount(), s.DiskUsage()
	n, err := s.Prune(usage/2, 20)
	if err != nil || n == 0 {
		t.Fatalf("prune: %d %v", n, err)
	}
	if s.FileCount() != files-n || s.DiskUsage() >= usage {
		t.Fatal("files not deleted")
	}
	ph := s.PruneHeight()
	if ph < 0 || ph >= 20 {
		t.Fatalf("prune height %d", ph)
	}
	if _, err := s.GetBlock(hashes[0]); !errors.Is(err, ErrPruned) {
		t.Fatalf("pruned block readable: %v", err)
	}
	if !s.HasBlock(hashes[0]) || s.HaveBlockData(hashes[0]) {
		t.Fatal("pruned status wrong")
	}
	for _, h := range hashes[20:] {
		if _, err := s.GetBlock(h); err != nil {
			t.Fatalf("kept block unreadable: %v", err)
		}
		if _, err := s.GetUndo(h); err != nil {
			t.Fatalf("kept undo unreadable: %v", err)
		}
	}
	s.Close()
	s, err = OpenBlockStoreOpts(dir, Options{MaxFileSize: 600})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.PruneHeight() != ph || len(s.Index()) != 40 {
		t.Fatalf("prune state not persisted: %d vs %d, %d entries", s.PruneHeight(), ph, len(s.Index()))
	}
	if _, err := s.GetBlock(hashes[0]); !errors.Is(err, ErrPruned) {
		t.Fatal("pruned after reopen")
	}
}

func TestBlockStoreCrashRecovery(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenBlockStore(dir)
	var prev types.Hash
	var hashes []types.Hash
	for i := int64(0); i < 3; i++ {
		b := mkBlock(prev, i)
		put(t, s, b, i)
		prev = b.Hash()
		hashes = append(hashes, prev)
	}
	s.Close()

	// Simulate a crash mid-write: garbage appended to the data file (payload written, index record missing)
	// and a torn (half-written) index record.
	df, _ := os.OpenFile(filepath.Join(dir, "blocks", "blk00000.dat"), os.O_APPEND|os.O_WRONLY, 0)
	df.Write([]byte("partial block payload that was never indexed"))
	df.Close()
	xf, _ := os.OpenFile(filepath.Join(dir, "blockindex.dat"), os.O_APPEND|os.O_WRONLY, 0)
	xf.Write([]byte{recIndex, 1, 2, 3, 4, 5})
	xf.Close()

	s, err := OpenBlockStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Index()) != 3 {
		t.Fatalf("expected 3 blocks after recovery, got %d", len(s.Index()))
	}
	// The store must still be appendable and consistent after recovery.
	b := mkBlock(prev, 3)
	put(t, s, b, 3)
	s.Close()
	s, _ = OpenBlockStore(dir)
	defer s.Close()
	if len(s.Index()) != 4 {
		t.Fatalf("expected 4 blocks, got %d", len(s.Index()))
	}
	for _, h := range append(hashes, b.Hash()) {
		if _, err := s.GetBlock(h); err != nil {
			t.Fatalf("read %s: %v", h, err)
		}
	}
	st, _ := os.Stat(filepath.Join(dir, "blockindex.dat"))
	if st.Size()%indexRecSize != 0 {
		t.Fatal("index not truncated to a record boundary")
	}
}

func TestBlockStoreCorruptIndexRecord(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenBlockStore(dir)
	var prev types.Hash
	for i := int64(0); i < 3; i++ {
		b := mkBlock(prev, i)
		put(t, s, b, i)
		prev = b.Hash()
	}
	s.Close()
	// Flip a byte inside the 3rd index record: it and everything after must be dropped.
	p := filepath.Join(dir, "blockindex.dat")
	raw, _ := os.ReadFile(p)
	raw[2*indexRecSize+10] ^= 0xff
	os.WriteFile(p, raw, 0o600)
	s, _ = OpenBlockStore(dir)
	defer s.Close()
	if n := len(s.Index()); n != 2 {
		t.Fatalf("expected 2 blocks, got %d", n)
	}
	// Data of the dropped block was truncated away.
	st, _ := os.Stat(filepath.Join(dir, "blocks", "blk00000.dat"))
	if st.Size() != s.DiskUsage() {
		t.Fatalf("data file %d bytes, referenced %d", st.Size(), s.DiskUsage())
	}
}

func TestBlockStoreIndexCompaction(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenBlockStoreOpts(dir, Options{NoSync: true})
	b := mkBlock(types.Hash{}, 0)
	put(t, s, b, 0)
	for i := 0; i < 1100; i++ { // superseded undo records
		s.PutUndo(b.Hash(), []byte{byte(i)})
	}
	s.Close()
	s, _ = OpenBlockStore(dir)
	defer s.Close()
	st, _ := os.Stat(filepath.Join(dir, "blockindex.dat"))
	if st.Size() != indexRecSize {
		t.Fatalf("index not compacted: %d bytes", st.Size())
	}
	if u, err := s.GetUndo(b.Hash()); err != nil || u[0] != byte(1099%256) {
		t.Fatalf("latest undo lost: %v", err)
	}
}

func TestBlockStoreLegacyRefused(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "blocks.dat"), []byte("x"), 0o600)
	if _, err := OpenBlockStore(dir); !errors.Is(err, ErrLegacyFormat) {
		t.Fatalf("legacy format: %v", err)
	}
}

func TestTxIndex(t *testing.T) {
	dir := t.TempDir()
	ti, err := OpenTxIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	b1 := mkBlock(types.Hash{}, 1, spend(types.OutPoint{TxID: types.Hash{1}}, 5))
	b2 := mkBlock(b1.Hash(), 2, b1.Txs[1]) // same tx re-mined in another block: latest wins
	if err := ti.AddBlock(b1, b1.Bytes()); err != nil {
		t.Fatal(err)
	}
	ti.AddBlock(b2, b2.Bytes())
	id := b1.Txs[1].TxID()
	if l, ok := ti.Get(id); !ok || l.Block != b2.Hash() {
		t.Fatal("latest record not used")
	}
	raw := b2.Bytes()
	l, _ := ti.Get(id)
	if !bytes.Equal(raw[l.Off:l.Off+l.Len], b1.Txs[1].Bytes()) {
		t.Fatal("bad offsets")
	}
	ti.Close()
	// Torn tail.
	f, _ := os.OpenFile(filepath.Join(dir, txIndexFile), os.O_APPEND|os.O_WRONLY, 0)
	f.Write([]byte{recTx, 9, 9})
	f.Close()
	ti, err = OpenTxIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ti.Len() != 3 {
		t.Fatalf("len %d", ti.Len())
	}
	if l, _ := ti.Get(id); l.Block != b2.Hash() {
		t.Fatal("reload lost the latest record")
	}
	// Compaction keeps only entries of kept blocks.
	if err := ti.Compact(func(h types.Hash) bool { return h == b2.Hash() }); err != nil {
		t.Fatal(err)
	}
	if _, ok := ti.Get(b1.Txs[0].TxID()); ok {
		t.Fatal("compaction kept a dropped block")
	}
	ti.Close()
	ti, _ = OpenTxIndex(dir)
	defer ti.Close()
	if ti.Len() != 2 {
		t.Fatalf("after compaction len %d", ti.Len())
	}
}

func mustReadDir(t *testing.T, d string) []os.DirEntry {
	es, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func TestUtxoApplyUndo(t *testing.T) {
	u := NewUtxoSet()
	g := mkBlock(types.Hash{}, 0)
	if _, err := u.ApplyBlock(g, 0); err != nil {
		t.Fatal(err)
	}
	cbOut := types.OutPoint{TxID: g.Txs[0].TxID(), Index: 0}
	before := snapshotMap(u)

	tx1 := spend(cbOut, 40)
	tx2 := spend(types.OutPoint{TxID: tx1.TxID(), Index: 0}, 30) // spends an output created in the same block
	b1 := mkBlock(g.Hash(), 1, tx1, tx2)
	undo, err := u.ApplyBlock(b1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := u.Get(cbOut); ok {
		t.Fatal("spent output still present")
	}
	if e, ok := u.Get(types.OutPoint{TxID: tx2.TxID()}); !ok || e.Value != 30 || e.Height != 1 {
		t.Fatal("new output missing")
	}
	// Undo must round-trip through serialization.
	undo2, err := DecodeUndo(undo.Bytes())
	if err != nil || len(undo2.Spent) != 2 {
		t.Fatalf("undo decode: %v", err)
	}
	if err := u.UndoBlock(b1, undo2); err != nil {
		t.Fatal(err)
	}
	if !sameMap(before, snapshotMap(u)) {
		t.Fatal("undo did not restore the set")
	}
	if tip, h := u.Tip(); tip != g.Hash() || h != 0 {
		t.Fatal("tip not restored")
	}
	// Redo.
	if _, err := u.ApplyBlock(b1, 1); err != nil {
		t.Fatal(err)
	}
	// Double spend in a later block must fail and leave the set unchanged.
	after := snapshotMap(u)
	bad := mkBlock(b1.Hash(), 2, spend(cbOut, 1))
	if _, err := u.ApplyBlock(bad, 2); err == nil {
		t.Fatal("double spend accepted")
	}
	if !sameMap(after, snapshotMap(u)) {
		t.Fatal("failed apply modified the set")
	}
}

func TestUtxoSnapshot(t *testing.T) {
	dir := t.TempDir()
	u := NewUtxoSet()
	var prev types.Hash
	for i := int64(0); i < 10; i++ {
		b := mkBlock(prev, i)
		u.ApplyBlock(b, i)
		prev = b.Hash()
	}
	if err := u.SaveSnapshot(dir); err != nil {
		t.Fatal(err)
	}
	v := NewUtxoSet()
	if err := v.LoadSnapshot(dir); err != nil {
		t.Fatal(err)
	}
	if !sameMap(snapshotMap(u), snapshotMap(v)) {
		t.Fatal("snapshot mismatch")
	}
	if tip, h := v.Tip(); tip != prev || h != 9 {
		t.Fatal("snapshot tip mismatch")
	}
	// Corrupt snapshot -> load error, set untouched.
	p := filepath.Join(dir, "utxo.snap")
	raw, _ := os.ReadFile(p)
	raw[50] ^= 1
	os.WriteFile(p, raw, 0o600)
	w := NewUtxoSet()
	if err := w.LoadSnapshot(dir); err == nil {
		t.Fatal("corrupt snapshot loaded")
	}
	if w.Len() != 0 {
		t.Fatal("set modified by failed load")
	}
}

func snapshotMap(u *UtxoSet) map[types.OutPoint]UtxoEntry {
	m := map[types.OutPoint]UtxoEntry{}
	u.ForEach(func(op types.OutPoint, e UtxoEntry) { m[op] = e })
	return m
}

func sameMap(a, b map[types.OutPoint]UtxoEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		w, ok := b[k]
		if !ok || w.Value != v.Value || w.Height != v.Height || w.Coinbase != v.Coinbase || string(w.Script) != string(v.Script) {
			return false
		}
	}
	return true
}
