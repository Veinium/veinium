package chain_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/store"
)

func utxoMap(c *chain.Chain) map[types.OutPoint]store.UtxoEntry {
	m := map[types.OutPoint]store.UtxoEntry{}
	c.Utxo().ForEach(func(op types.OutPoint, e store.UtxoEntry) { m[op] = e })
	return m
}

func sameUtxo(t *testing.T, a, b map[types.OutPoint]store.UtxoEntry) {
	t.Helper()
	if len(a) != len(b) {
		t.Fatalf("utxo size %d != %d", len(a), len(b))
	}
	for k, v := range a {
		w, ok := b[k]
		if !ok || w.Value != v.Value || w.Height != v.Height || w.Coinbase != v.Coinbase || string(w.Script) != string(v.Script) {
			t.Fatalf("utxo mismatch at %v", k)
		}
	}
}

func TestMineAndReopen(t *testing.T) {
	dir := t.TempDir()
	clk := testutil.NewClock()
	c := testutil.OpenChain(t, dir, clk)
	testutil.MineN(t, c, nil, clk, 20, testutil.OpScript)
	if c.Height() != 20 {
		t.Fatalf("height %d", c.Height())
	}
	tip := c.Tip().Hash
	before := utxoMap(c)
	if got := c.Utxo().TotalValue(); got != c.Tip().Supply {
		t.Fatalf("utxo total %d != supply %d", got, c.Tip().Supply)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c = testutil.OpenChain(t, dir, clk)
	defer c.Close()
	if c.Tip().Hash != tip {
		t.Fatal("tip changed after reopen")
	}
	sameUtxo(t, before, utxoMap(c))
	// Tx index rebuilt.
	b, _ := c.GetBlock(tip)
	if tx, idx, err := c.FindTx(b.Txs[0].TxID()); err != nil || idx.Hash != tip || tx.TxID() != b.Txs[0].TxID() {
		t.Fatalf("FindTx: %v", err)
	}
}

// Crash after the snapshot: blocks written later must be replayed from the block store.
func TestCrashRecoveryReplay(t *testing.T) {
	dir := t.TempDir()
	clk := testutil.NewClock()
	c := testutil.OpenChain(t, dir, clk)
	testutil.MineN(t, c, nil, clk, 5, testutil.OpScript)
	if err := c.FlushSnapshot(); err != nil {
		t.Fatal(err)
	}
	testutil.MineN(t, c, nil, clk, 7, testutil.OpScript)
	tip := c.Tip().Hash
	want := utxoMap(c)
	// "Crash": close files without writing a final snapshot.
	c.CloseWithoutSnapshot()

	c = testutil.OpenChain(t, dir, clk)
	if c.Tip().Hash != tip || c.Height() != 12 {
		t.Fatalf("replay: height %d", c.Height())
	}
	sameUtxo(t, want, utxoMap(c))
	c.Close()

	// Corrupt snapshot -> full rebuild from blocks.
	p := filepath.Join(dir, "utxo.snap")
	raw, _ := os.ReadFile(p)
	raw[len(raw)/2] ^= 0xff
	os.WriteFile(p, raw, 0o600)
	c = testutil.OpenChain(t, dir, clk)
	if c.Tip().Hash != tip {
		t.Fatal("rebuild: wrong tip")
	}
	sameUtxo(t, want, utxoMap(c))
	c.Close()

	// Missing snapshot -> full rebuild.
	os.Remove(p)
	c = testutil.OpenChain(t, dir, clk)
	defer c.Close()
	if c.Tip().Hash != tip {
		t.Fatal("rebuild (missing): wrong tip")
	}
	sameUtxo(t, want, utxoMap(c))
}

// Snapshot on a branch that later lost: restart must undo the stale branch and replay the winner.
func TestCrashRecoveryAcrossReorg(t *testing.T) {
	clk := testutil.NewClock()
	a := testutil.OpenChain(t, t.TempDir(), clk)
	defer a.Close()
	b := testutil.OpenChain(t, t.TempDir(), clk)
	defer b.Close()
	common := testutil.MineN(t, a, nil, clk, 3, testutil.OpScript)
	for _, blk := range common {
		if err := b.ProcessBlock(blk); err != nil {
			t.Fatal(err)
		}
	}
	other := consensus.P2PKHScript([20]byte{9})
	testutil.MineN(t, a, nil, clk, 2, testutil.OpScript)
	long := testutil.MineN(t, b, nil, clk, 4, other)

	dirC := t.TempDir()
	c := testutil.OpenChain(t, dirC, clk)
	for i := int64(1); i <= a.Height(); i++ {
		blk, _ := a.GetBlock(a.AtHeight(i).Hash)
		if err := c.ProcessBlock(blk); err != nil {
			t.Fatal(err)
		}
	}
	c.FlushSnapshot() // snapshot on the short branch
	for _, blk := range long {
		if err := c.ProcessBlock(blk); err != nil {
			t.Fatal(err)
		}
	}
	if c.Tip().Hash != b.Tip().Hash {
		t.Fatal("did not reorg to the long branch")
	}
	c.CloseWithoutSnapshot() // crash
	c = testutil.OpenChain(t, dirC, clk)
	defer c.Close()
	if c.Tip().Hash != b.Tip().Hash {
		t.Fatalf("restart tip %d wrong", c.Height())
	}
	sameUtxo(t, utxoMap(b), utxoMap(c))
}

func TestReorgUndo(t *testing.T) {
	clk := testutil.NewClock()
	a := testutil.OpenChain(t, t.TempDir(), clk)
	defer a.Close()
	b := testutil.OpenChain(t, t.TempDir(), clk)
	defer b.Close()
	common := testutil.MineN(t, a, nil, clk, 4, testutil.OpScript)
	for _, blk := range common {
		if err := b.ProcessBlock(blk); err != nil {
			t.Fatal(err)
		}
	}
	testutil.MineN(t, a, nil, clk, 3, testutil.OpScript)
	aTip := a.Tip().Hash
	other := consensus.P2PKHScript([20]byte{7})
	long := testutil.MineN(t, b, nil, clk, 5, other)

	var events []string
	a.Subscribe(listener{&events})
	for i, blk := range long {
		err := a.ProcessBlock(blk)
		if err != nil {
			t.Fatalf("block %d: %v", i, err)
		}
	}
	if a.Tip().Hash != b.Tip().Hash || a.Height() != 9 {
		t.Fatalf("no reorg: height %d", a.Height())
	}
	if a.InMainChain(aTip) {
		t.Fatal("old tip still in main chain")
	}
	sameUtxo(t, utxoMap(b), utxoMap(a))
	// 3 disconnects then 5 connects must have been reported (the switch happens when b's branch gets heavier).
	nd, nc := 0, 0
	for _, e := range events {
		if e == "d" {
			nd++
		} else {
			nc++
		}
	}
	if nd != 3 || nc < 5 {
		t.Fatalf("events: %d disconnects, %d connects", nd, nc)
	}
	// Duplicate.
	if err := a.ProcessBlock(long[0]); !errors.Is(err, chain.ErrDuplicate) {
		t.Fatalf("want duplicate, got %v", err)
	}
}

type listener struct{ ev *[]string }

func (l listener) BlockConnected(*types.Block, *consensus.BlockIndex)    { *l.ev = append(*l.ev, "c") }
func (l listener) BlockDisconnected(*types.Block, *consensus.BlockIndex) { *l.ev = append(*l.ev, "d") }

func TestOrphanBlocks(t *testing.T) {
	clk := testutil.NewClock()
	a := testutil.OpenChain(t, t.TempDir(), clk)
	defer a.Close()
	blocks := testutil.MineN(t, a, nil, clk, 6, testutil.OpScript)
	b := testutil.OpenChain(t, t.TempDir(), clk)
	defer b.Close()
	// Deliver in reverse order: all but the first are orphans until the first arrives.
	for i := len(blocks) - 1; i >= 1; i-- {
		if err := b.ProcessBlock(blocks[i]); !errors.Is(err, chain.ErrOrphan) {
			t.Fatalf("want orphan, got %v", err)
		}
	}
	if err := b.ProcessBlock(blocks[0]); err != nil {
		t.Fatal(err)
	}
	if b.Tip().Hash != a.Tip().Hash {
		t.Fatalf("orphans not connected: height %d", b.Height())
	}
}

func TestInvalidBlocks(t *testing.T) {
	clk := testutil.NewClock()
	c := testutil.OpenChain(t, t.TempDir(), clk)
	defer c.Close()
	testutil.MineN(t, c, nil, clk, 3, testutil.OpScript)
	tip := c.Tip().Hash

	// Coinbase pays more than reward + fees: sanity/contextual pass, UTXO validation fails.
	b := testutil.BuildBlock(t, c, nil, clk, testutil.AlgoFor(c.Height()+1), false, testutil.OpScript)
	b.Txs[0].Outputs[0].Value++
	b.Header.MerkleRoot = b.TxMerkleRoot()
	resolve(t, b)
	err := c.ProcessBlock(b)
	if chain.BanScore(err) < 100 {
		t.Fatalf("overpaying coinbase: want ban, got %v", err)
	}
	if c.Tip().Hash != tip {
		t.Fatal("tip moved")
	}
	if err := c.ProcessBlock(b); !errors.Is(err, chain.ErrKnownInvalid) {
		t.Fatalf("resubmission: want known invalid, got %v", err)
	}

	// Spending an immature coinbase.
	cb0, _ := c.GetBlock(c.AtHeight(1).Hash)
	b = testutil.BuildBlock(t, c, nil, clk, testutil.AlgoFor(c.Height()+1), false, testutil.OpScript)
	spend := &types.Tx{Version: 1, Inputs: []types.TxIn{{Prev: types.OutPoint{TxID: cb0.Txs[0].TxID()}, Sequence: 0xffffffff}},
		Outputs: []types.TxOut{{Value: 1000, ScriptPubKey: testutil.OpScript}}}
	b.Txs = append(b.Txs, spend)
	b.Header.MerkleRoot = b.TxMerkleRoot()
	resolve(t, b)
	if err := c.ProcessBlock(b); chain.BanScore(err) < 100 {
		t.Fatalf("immature spend: want ban, got %v", err)
	}

	// Bad merkle root -> sanity failure.
	b = testutil.BuildBlock(t, c, nil, clk, testutil.AlgoFor(c.Height()+1), false, testutil.OpScript)
	b.Header.MerkleRoot[0] ^= 1
	resolve(t, b)
	if err := c.ProcessBlock(b); chain.BanScore(err) < 100 {
		t.Fatalf("bad merkle: want ban, got %v", err)
	}

	// Wrong bits -> header rejected.
	b = testutil.BuildBlock(t, c, nil, clk, testutil.AlgoFor(c.Height()+1), false, testutil.OpScript)
	b.Header.Bits = 0x1f00ffff
	resolve(t, b)
	if err := c.ProcessBlock(b); chain.BanScore(err) < 100 {
		t.Fatalf("bad bits: want ban, got %v", err)
	}
	if c.Tip().Hash != tip {
		t.Fatal("tip moved after invalid blocks")
	}
	// The chain still works.
	testutil.MineN(t, c, nil, clk, 2, testutil.OpScript)
	if c.Height() != 5 {
		t.Fatalf("height %d", c.Height())
	}
}

func resolve(t *testing.T, b *types.Block) {
	t.Helper()
	b.Header.Nonce = 0
	if err := solve(b); err != nil {
		t.Fatal(err)
	}
}

// Multi-family finality: once a block is final, a heavier competing branch forking below it is refused.
func TestFinalityRefusesDeepReorg(t *testing.T) {
	clk := testutil.NewClock()
	a := testutil.OpenChain(t, t.TempDir(), clk)
	defer a.Close()
	b := testutil.OpenChain(t, t.TempDir(), clk)
	defer b.Close()
	base := testutil.MineN(t, a, nil, clk, 2, testutil.OpScript)
	for _, blk := range base {
		b.ProcessBlock(blk)
	}
	// Chain a: alternate ASIC (sha256d/scrypt) and GPU (kawpow aux) blocks so finality is reached.
	for i := 0; i < 14; i++ {
		h := a.Height() + 1
		if i%3 == 2 {
			testutil.Mine(t, a, nil, clk, types.AlgoKawPow, true, testutil.OpScript)
		} else {
			testutil.Mine(t, a, nil, clk, testutil.AlgoFor(h), false, testutil.OpScript)
		}
	}
	lf := a.LastFinal()
	if lf == nil || lf.Height < 2 {
		t.Fatalf("expected a final block, got %v", lf)
	}
	if ok, _ := a.IsFinal(a.AtHeight(2).Hash); !ok {
		t.Fatal("height 2 should be final")
	}
	tip := a.Tip().Hash
	// Competing branch from height 2 (below the final block), much longer.
	other := consensus.P2PKHScript([20]byte{5})
	long := testutil.MineN(t, b, nil, clk, 30, other)
	for _, blk := range long {
		if err := a.ProcessBlock(blk); err != nil && chain.BanScore(err) > 0 {
			t.Fatalf("unexpected ban-worthy error: %v", err)
		}
	}
	if a.Tip().Hash != tip {
		t.Fatalf("reorganized below a final block (height %d)", a.Height())
	}
}

// The persistent tx index survives restarts, follows reorgs and is rebuilt when deleted.
func TestTxIndexPersistenceAndReorg(t *testing.T) {
	clk := testutil.NewClock()
	dir := t.TempDir()
	a := testutil.OpenChain(t, dir, clk)
	b := testutil.OpenChain(t, t.TempDir(), clk)
	defer b.Close()
	common := testutil.MineN(t, a, nil, clk, 3, testutil.OpScript)
	for _, blk := range common {
		b.ProcessBlock(blk)
	}
	short := testutil.MineN(t, a, nil, clk, 1, testutil.OpScript)
	shortCB := short[0].Txs[0].TxID()
	if _, _, err := a.FindTx(shortCB); err != nil {
		t.Fatal(err)
	}
	long := testutil.MineN(t, b, nil, clk, 3, consensus.P2PKHScript([20]byte{4}))
	for _, blk := range long {
		a.ProcessBlock(blk)
	}
	if a.Tip().Hash != b.Tip().Hash {
		t.Fatal("no reorg")
	}
	if _, _, err := a.FindTx(shortCB); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("tx of a disconnected block still found: %v", err)
	}
	cb := long[2].Txs[0].TxID()
	if _, idx, err := a.FindTx(cb); err != nil || idx.Hash != long[2].Hash() {
		t.Fatalf("FindTx after reorg: %v", err)
	}
	a.Close()
	a = testutil.OpenChain(t, dir, clk)
	if _, idx, err := a.FindTx(cb); err != nil || idx.Hash != long[2].Hash() {
		t.Fatalf("FindTx after restart: %v", err)
	}
	a.Close()
	os.Remove(filepath.Join(dir, "txindex.dat"))
	a = testutil.OpenChain(t, dir, clk)
	defer a.Close()
	if _, _, err := a.FindTx(common[1].Txs[0].TxID()); err != nil {
		t.Fatalf("FindTx after index rebuild: %v", err)
	}
	// Disabled index.
	c, err := chain.OpenWithOptions(t.TempDir(), consensus.RegTestParams(), testutil.Logger(t), chain.Options{NoTxIndex: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.TxIndexEnabled() {
		t.Fatal("index should be disabled")
	}
}

// Pruning deletes old block files only below the last final block and tip-MinBlocksToKeep, keeps the node
// working across restarts, and refuses to serve pruned blocks.
func TestPruning(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	clk := testutil.NewClock()
	dir := t.TempDir()
	opt := chain.Options{PruneTarget: 20_000, MaxBlockFile: 4_000, NoSync: true}
	c, err := chain.OpenWithOptions(dir, consensus.RegTestParams(), testutil.Logger(t), opt)
	if err != nil {
		t.Fatal(err)
	}
	c.Now = clk.Now
	for i := 0; i < chain.MinBlocksToKeep+60; i++ {
		h := c.Height() + 1
		if i%3 == 2 {
			testutil.Mine(t, c, nil, clk, types.AlgoKawPow, true, testutil.OpScript)
		} else {
			testutil.Mine(t, c, nil, clk, testutil.AlgoFor(h), false, testutil.OpScript)
		}
	}
	if err := c.PruneNow(); err != nil {
		t.Fatal(err)
	}
	ph := c.PruneHeight()
	if ph <= 0 {
		t.Fatalf("nothing pruned (usage %d)", c.DiskUsage())
	}
	if lf := c.LastFinal(); ph >= lf.Height || ph >= c.Height()-chain.MinBlocksToKeep {
		t.Fatalf("pruned too much: %d (final %d, tip %d)", ph, lf.Height, c.Height())
	}
	if _, err := c.GetBlock(c.AtHeight(1).Hash); !errors.Is(err, store.ErrPruned) {
		t.Fatalf("pruned block served: %v", err)
	}
	if _, err := c.GetBlock(c.Tip().Hash); err != nil {
		t.Fatal(err)
	}
	tip := c.Tip().Hash
	want := utxoMap(c)
	reg := len(c.Registry().Tags())
	c.Close()
	c, err = chain.OpenWithOptions(dir, consensus.RegTestParams(), testutil.Logger(t), opt)
	if err != nil {
		t.Fatal(err)
	}
	c.Now = clk.Now
	if c.Tip().Hash != tip || c.PruneHeight() != ph || len(c.Registry().Tags()) != reg {
		t.Fatal("state lost after restart")
	}
	sameUtxo(t, want, utxoMap(c))
	testutil.MineN(t, c, nil, clk, 2, testutil.OpScript)
	// Without a usable snapshot a pruned node cannot rebuild: clear error instead of a wrong state.
	c.Close()
	os.Remove(filepath.Join(dir, "utxo.snap"))
	if _, err := chain.OpenWithOptions(dir, consensus.RegTestParams(), testutil.Logger(t), opt); err == nil {
		t.Fatal("pruned node rebuilt without blocks")
	}
	if _, err := chain.OpenWithOptions(t.TempDir(), consensus.RegTestParams(), nil, chain.Options{PruneTarget: 1 << 20}); err == nil {
		t.Fatal("prune target below the minimum accepted")
	}
}
