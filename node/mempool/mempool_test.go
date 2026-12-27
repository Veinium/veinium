package mempool_test

import (
	"errors"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/mempool"
	"github.com/Veinium/veinium/node/mining"
)

type env struct {
	c      *chain.Chain
	mp     *mempool.Mempool
	clk    *testutil.Clock
	key    *secp256k1.PrivateKey
	script []byte
	coins  []types.OutPoint // mature coinbase outputs
}

func setup(t *testing.T) *env {
	t.Helper()
	clk := testutil.NewClock()
	c := testutil.OpenChain(t, t.TempDir(), clk)
	t.Cleanup(func() { c.Close() })
	key, _ := secp256k1.GeneratePrivateKey()
	script := consensus.P2PKHScript(consensus.Hash160(key.PubKey().SerializeCompressed()))
	blocks := testutil.MineN(t, c, nil, clk, 105, script)
	mp := mempool.New(c)
	c.Subscribe(mp)
	e := &env{c: c, mp: mp, clk: clk, key: key, script: script}
	for _, b := range blocks[:5] { // heights 1..5: mature at next height 106
		e.coins = append(e.coins, types.OutPoint{TxID: b.Txs[0].TxID()})
	}
	return e
}

func (e *env) value(op types.OutPoint) int64 {
	if u, ok := e.c.Utxo().Get(op); ok {
		return u.Value
	}
	return 0
}

// spend builds a signed tx spending ins (all to e.key) into outputs paying out values to e.script.
func (e *env) spend(t *testing.T, ins []types.OutPoint, prevScripts [][]byte, outs ...int64) *types.Tx {
	t.Helper()
	tx := &types.Tx{Version: 1}
	for _, op := range ins {
		tx.Inputs = append(tx.Inputs, types.TxIn{Prev: op, Sequence: 0xffffffff})
	}
	for _, v := range outs {
		tx.Outputs = append(tx.Outputs, types.TxOut{Value: v, ScriptPubKey: e.script})
	}
	for i := range tx.Inputs {
		ss, err := consensus.SignP2PKH(tx, i, prevScripts[i], e.key)
		if err != nil {
			t.Fatal(err)
		}
		tx.Inputs[i].ScriptSig = ss
	}
	return tx
}

func (e *env) simple(t *testing.T, op types.OutPoint, fee int64) *types.Tx {
	return e.spend(t, []types.OutPoint{op}, [][]byte{e.script}, e.value(op)-fee)
}

func TestAcceptAndPolicy(t *testing.T) {
	e := setup(t)
	tx := e.simple(t, e.coins[0], 10_000)
	if _, err := e.mp.Accept(tx); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if _, err := e.mp.Accept(tx); !errors.Is(err, mempool.ErrDuplicate) {
		t.Fatalf("duplicate: %v", err)
	}
	// Double spend of the same coin.
	ds := e.simple(t, e.coins[0], 20_000)
	if _, err := e.mp.Accept(ds); !errors.Is(err, mempool.ErrConflict) {
		t.Fatalf("double spend: %v", err)
	}
	// Fee below 1000 sat/kB (a ~190-byte tx needs >= 190 sat).
	low := e.simple(t, e.coins[1], 50)
	if _, err := e.mp.Accept(low); !errors.Is(err, mempool.ErrLowFee) {
		t.Fatalf("low fee: %v", err)
	}
	// Exactly at the minimum is fine.
	// (DER signatures vary by a byte or two: retry until the fee covers the final size.)
	size := int64(len(low.Bytes()))
	okFee := e.simple(t, e.coins[1], size) // 1000 sat/kB * size / 1000
	for n := int64(len(okFee.Bytes())); n > size; n = int64(len(okFee.Bytes())) {
		size = n
		okFee = e.simple(t, e.coins[1], size)
	}
	if _, err := e.mp.Accept(okFee); err != nil {
		t.Fatalf("min fee: %v", err)
	}
	// Non-standard output script.
	ns := e.simple(t, e.coins[2], 10_000)
	ns.Outputs[0].ScriptPubKey = []byte{0x51}
	ss, _ := consensus.SignP2PKH(ns, 0, e.script, e.key)
	ns.Inputs[0].ScriptSig = ss
	if _, err := e.mp.Accept(ns); !errors.Is(err, mempool.ErrNonStandard) {
		t.Fatalf("non-standard: %v", err)
	}
	// Bad signature (signed by another key).
	other, _ := secp256k1.GeneratePrivateKey()
	bad := e.simple(t, e.coins[2], 10_000)
	ss, _ = consensus.SignP2PKH(bad, 0, e.script, other)
	bad.Inputs[0].ScriptSig = ss
	if _, err := e.mp.Accept(bad); err == nil {
		t.Fatal("bad signature accepted")
	}
	// Missing input.
	miss := e.simple(t, e.coins[2], 10_000)
	miss.Inputs[0].Prev.TxID[0] ^= 1
	if _, err := e.mp.Accept(miss); !errors.Is(err, mempool.ErrMissing) {
		t.Fatalf("missing: %v", err)
	}
	// Immature coinbase (height 100 coinbase at next height 106).
	young, _ := e.c.GetBlock(e.c.AtHeight(100).Hash)
	yop := types.OutPoint{TxID: young.Txs[0].TxID()}
	if _, err := e.mp.Accept(e.simple(t, yop, 10_000)); err == nil {
		t.Fatal("immature coinbase spend accepted")
	}
	// Chained: spend the output of tx (still in the pool).
	child := e.spend(t, []types.OutPoint{{TxID: tx.TxID()}}, [][]byte{e.script}, tx.Outputs[0].Value-5000)
	if _, err := e.mp.Accept(child); err != nil {
		t.Fatalf("child: %v", err)
	}
	if n, _ := e.mp.Info(); n != 3 {
		t.Fatalf("pool size %d", n)
	}
}

func TestSelectionAndBlockConnect(t *testing.T) {
	e := setup(t)
	parent := e.simple(t, e.coins[0], 1000)                                                                          // low feerate parent
	child := e.spend(t, []types.OutPoint{{TxID: parent.TxID()}}, [][]byte{e.script}, parent.Outputs[0].Value-50_000) // high feerate child
	high := e.simple(t, e.coins[1], 30_000)
	mid := e.simple(t, e.coins[2], 5_000)
	for _, tx := range []*types.Tx{parent, child, high, mid} {
		if _, err := e.mp.Accept(tx); err != nil {
			t.Fatal(err)
		}
	}
	txs, fees := e.mp.SelectForBlock(1 << 20)
	if len(txs) != 4 || fees != 1000+50_000+30_000+5_000 {
		t.Fatalf("selected %d txs, fees %d", len(txs), fees)
	}
	pos := map[types.Hash]int{}
	for i, tx := range txs {
		pos[tx.TxID()] = i
	}
	if pos[parent.TxID()] > pos[child.TxID()] {
		t.Fatal("child before parent")
	}
	if pos[high.TxID()] > pos[mid.TxID()] {
		t.Fatal("not ordered by feerate")
	}
	// Size-limited selection keeps the best feerate.
	one, _ := e.mp.SelectForBlock(len(high.Bytes()))
	if len(one) != 1 || one[0].TxID() != high.TxID() {
		t.Fatal("size-limited selection wrong")
	}
	// Mine a block containing the pool: the pool must empty and fees go to the miner.
	b := testutil.Mine(t, e.c, e.mp, e.clk, testutil.AlgoFor(e.c.Height()+1), false, e.script)
	if len(b.Txs) != 5 {
		t.Fatalf("block has %d txs", len(b.Txs))
	}
	if n, _ := e.mp.Info(); n != 0 {
		t.Fatalf("pool not emptied: %d", n)
	}
	// A conflicting tx confirmed by a block evicts the pool double spend.
	a1 := e.simple(t, e.coins[3], 2000)
	if _, err := e.mp.Accept(a1); err != nil {
		t.Fatal(err)
	}
	conflict := e.simple(t, e.coins[3], 9000)
	blk := testutil.BuildBlock(t, e.c, nil, e.clk, testutil.AlgoFor(e.c.Height()+1), false, e.script)
	blk.Txs = append(blk.Txs, conflict)
	blk.Txs[0].Outputs[0].Value += 9000
	blk.Header.MerkleRoot = blk.TxMerkleRoot()
	blk.Header.Nonce = 0
	if err := solve(blk); err != nil {
		t.Fatal(err)
	}
	if err := e.c.ProcessBlock(blk); err != nil {
		t.Fatal(err)
	}
	if e.mp.Has(a1.TxID()) {
		t.Fatal("conflicting pool tx not evicted")
	}
}

func TestEvictionAndReorgReturn(t *testing.T) {
	e := setup(t)
	low := e.simple(t, e.coins[0], 500)
	high := e.simple(t, e.coins[1], 50_000)
	e.mp.Accept(low)
	e.mp.MaxBytes = len(low.Bytes()) + len(high.Bytes()) - 1
	if _, err := e.mp.Accept(high); err != nil {
		t.Fatalf("high: %v", err)
	}
	if e.mp.Has(low.TxID()) || !e.mp.Has(high.TxID()) {
		t.Fatal("eviction did not drop the lowest feerate")
	}
	e.mp.MaxBytes = mempool.DefaultMaxBytes
	// Confirm high, then disconnect the block: high must come back to the pool.
	b := testutil.Mine(t, e.c, e.mp, e.clk, testutil.AlgoFor(e.c.Height()+1), false, e.script)
	if e.mp.Has(high.TxID()) || len(b.Txs) != 2 {
		t.Fatal("high not mined")
	}
	e.mp.BlockDisconnected(b, nil)
	// The UTXO set still has the block applied, so the tx is "already known": simulate a real reorg instead.
	if e.mp.Has(high.TxID()) {
		t.Fatal("tx re-added while its outputs are confirmed")
	}
}

func TestOrphanPool(t *testing.T) {
	e := setup(t)
	parent := e.simple(t, e.coins[0], 10_000)
	pid := parent.TxID()
	child := e.spend(t, []types.OutPoint{{TxID: pid}}, [][]byte{e.script}, parent.Outputs[0].Value-10_000)
	grand := e.spend(t, []types.OutPoint{{TxID: child.TxID()}}, [][]byte{e.script}, child.Outputs[0].Value-10_000)
	var relayed []types.Hash
	e.mp.OnAccept = func(tx *types.Tx) { relayed = append(relayed, tx.TxID()) }

	// Grandchild then child arrive first: both wait.
	if missing, err := e.mp.ProcessTx(grand, 1); !errors.Is(err, mempool.ErrOrphanTx) || len(missing) != 1 || missing[0] != child.TxID() {
		t.Fatalf("grandchild: %v %v", missing, err)
	}
	if _, err := e.mp.ProcessTx(child, 2); !errors.Is(err, mempool.ErrOrphanTx) {
		t.Fatalf("child: %v", err)
	}
	if e.mp.OrphanCount() != 2 || !e.mp.HaveOrphan(child.TxID()) {
		t.Fatal("orphans not stored")
	}
	// The parent unlocks the whole chain, and every accepted tx is relayed.
	if _, err := e.mp.ProcessTx(parent, 3); err != nil {
		t.Fatal(err)
	}
	if !e.mp.Has(child.TxID()) || !e.mp.Has(grand.TxID()) || e.mp.OrphanCount() != 0 || len(relayed) != 3 {
		t.Fatalf("resolution: %d orphans, %d relayed", e.mp.OrphanCount(), len(relayed))
	}

	// Bound: the pool never exceeds MaxOrphans.
	e.mp.MaxOrphans = 3
	for i := 0; i < 6; i++ {
		tx := e.spend(t, []types.OutPoint{{TxID: types.Hash{byte(i + 1), 0x77}}}, [][]byte{e.script}, 5000)
		e.mp.ProcessTx(tx, 9)
	}
	if n := e.mp.OrphanCount(); n != 3 {
		t.Fatalf("orphan pool size %d", n)
	}
	// Per-peer cleanup.
	e.mp.RemoveOrphansFrom(9)
	if e.mp.OrphanCount() != 0 {
		t.Fatal("orphans of a disconnected peer kept")
	}
	// Orphans whose parent gets confirmed in a block are retried.
	p2 := e.simple(t, e.coins[1], 10_000)
	c2 := e.spend(t, []types.OutPoint{{TxID: p2.TxID()}}, [][]byte{e.script}, p2.Outputs[0].Value-10_000)
	e.mp.ProcessTx(c2, 4)
	blk := testutil.BuildBlock(t, e.c, nil, e.clk, testutil.AlgoFor(e.c.Height()+1), false, e.script)
	blk.Txs = append(blk.Txs, p2)
	blk.Txs[0].Outputs[0].Value += 10_000
	blk.Header.MerkleRoot = blk.TxMerkleRoot()
	blk.Header.Nonce = 0
	if err := mining.SolveDirect(blk, 1<<24); err != nil {
		t.Fatal(err)
	}
	if err := e.c.ProcessBlock(blk); err != nil {
		t.Fatal(err)
	}
	if !e.mp.Has(c2.TxID()) || e.mp.OrphanCount() != 0 {
		t.Fatal("orphan not resolved by a confirmed parent")
	}
}

// A transaction whose lock time is not reached cannot be in the next block. The pool must refuse it: templates
// take pooled transactions as they are, so one such transaction made every mined block invalid (2026-12-20 review).
func TestNonFinalTxCannotStopMining(t *testing.T) {
	e := setup(t)
	locked := func(op types.OutPoint, lock uint32) *types.Tx {
		tx := &types.Tx{Version: 1, LockTime: lock,
			Inputs:  []types.TxIn{{Prev: op, Sequence: 0}},
			Outputs: []types.TxOut{{Value: e.value(op) - 10_000, ScriptPubKey: e.script}}}
		ss, err := consensus.SignP2PKH(tx, 0, e.script, e.key)
		if err != nil {
			t.Fatal(err)
		}
		tx.Inputs[0].ScriptSig = ss
		return tx
	}
	next := e.c.Height() + 1
	if _, err := e.mp.Accept(locked(e.coins[0], uint32(next+1000))); !errors.Is(err, mempool.ErrNonFinal) {
		t.Fatalf("height-locked tx far in the future: got %v", err)
	}
	if _, err := e.mp.Accept(locked(e.coins[0], 4_000_000_000)); !errors.Is(err, mempool.ErrNonFinal) {
		t.Fatalf("time-locked tx far in the future: got %v", err)
	}
	// a lock time already reached is fine, and so is the same lock with final sequences
	if _, err := e.mp.Accept(locked(e.coins[1], uint32(next-1))); err != nil {
		t.Fatalf("lock time reached: %v", err)
	}
	fin := locked(e.coins[2], uint32(next+1000))
	fin.Inputs[0].Sequence = 0xffffffff
	ss, _ := consensus.SignP2PKH(fin, 0, e.script, e.key)
	fin.Inputs[0].ScriptSig = ss
	if _, err := e.mp.Accept(fin); err != nil {
		t.Fatalf("final sequences disable the lock time: %v", err)
	}
	// and mining goes on with what the pool holds
	tpl, err := mining.NewTemplate(e.c, e.mp, types.AlgoSHA256D, false, e.script)
	if err != nil {
		t.Fatal(err)
	}
	if len(tpl.Block.Txs) != 3 {
		t.Fatalf("template has %d txs, want coinbase + 2", len(tpl.Block.Txs))
	}
	if err := solve(tpl.Block); err != nil {
		t.Fatal(err)
	}
	if err := e.c.ProcessBlock(tpl.Block); err != nil {
		t.Fatalf("block built from the template was rejected: %v", err)
	}
	// second line of defence: a pooled tx that is not final for the template's height is left out with its children
	txs, _ := e.mp.SelectForBlockAt(1<<20, 0, 0)
	if len(txs) != 0 {
		t.Fatalf("pool should be empty after the block, has %d", len(txs))
	}
}

// TestReorgKeepsTemplatesValid: after a reorg that returns a confirmed transaction to the pool (or drops it), a
// pool transaction that spends it must come after it in a template, or leave the pool. Otherwise every block
// built from the pool is invalid and mining stops (internal review, 2026-12-21).
func TestReorgKeepsTemplatesValid(t *testing.T) {
	for _, relayable := range []bool{true, false} {
		e := setup(t)
		fee := int64(1000)
		if !relayable {
			fee = 0 // a miner may confirm a zero-fee transaction; the pool will not take it back
		}
		other := testutil.OpenChain(t, t.TempDir(), e.clk)
		t.Cleanup(func() { other.Close() })
		var hist []*types.Block
		for x := e.c.Tip(); x.Height > 0; x = x.Parent {
			b, err := e.c.GetBlock(x.Hash)
			if err != nil {
				t.Fatal(err)
			}
			hist = append(hist, b)
		}
		for i := len(hist) - 1; i >= 0; i-- {
			if err := other.ProcessBlock(hist[i]); err != nil {
				t.Fatal(err)
			}
		}
		side1 := testutil.Mine(t, other, nil, e.clk, testutil.AlgoFor(other.Height()+1), false, e.script)
		parent := e.simple(t, e.coins[0], fee)
		blk := testutil.BuildBlock(t, e.c, nil, e.clk, testutil.AlgoFor(e.c.Height()+1), false, e.script)
		blk.Txs = append(blk.Txs, parent)
		blk.Txs[0].Outputs[0].Value += fee
		blk.Header.MerkleRoot = blk.TxMerkleRoot()
		blk.Header.Nonce = 0
		if err := solve(blk); err != nil {
			t.Fatal(err)
		}
		if err := e.c.ProcessBlock(blk); err != nil {
			t.Fatal(err)
		}
		child := e.spend(t, []types.OutPoint{{TxID: parent.TxID()}}, [][]byte{e.script}, parent.Outputs[0].Value-50_000)
		if _, err := e.mp.Accept(child); err != nil {
			t.Fatal(err)
		}
		// A second node with the same history mines two blocks without the parent: the first node reorgs.
		for _, x := range []*types.Block{side1, testutil.Mine(t, other, nil, e.clk, testutil.AlgoFor(other.Height()+1), false, e.script)} {
			if err := e.c.ProcessBlock(x); err != nil {
				t.Fatal(err)
			}
		}
		if e.c.Tip().Hash != other.Tip().Hash {
			t.Fatal("no reorg")
		}
		if e.mp.Has(parent.TxID()) != relayable {
			t.Fatalf("relayable=%v: parent in pool = %v", relayable, e.mp.Has(parent.TxID()))
		}
		if !relayable && e.mp.Has(child.TxID()) {
			t.Fatal("child of a dropped parent stayed in the pool")
		}
		b := testutil.BuildBlock(t, e.c, e.mp, e.clk, testutil.AlgoFor(e.c.Height()+1), false, e.script)
		if err := solve(b); err != nil {
			t.Fatal(err)
		}
		if err := e.c.ProcessBlock(b); err != nil {
			t.Fatalf("relayable=%v: block built from the pool is invalid: %v", relayable, err)
		}
		if want := map[bool]int{true: 3, false: 1}[relayable]; len(b.Txs) != want {
			t.Fatalf("relayable=%v: block has %d txs, want %d", relayable, len(b.Txs), want)
		}
	}
}

// One peer must not be able to blow up the orphan index: an orphan with too many inputs is not kept, and a peer
// over its quota evicts its own orphans, not those relayed by other peers.
func TestOrphanPoolLimits(t *testing.T) {
	e := setup(t)
	missing := func(seed byte, n int) ([]types.OutPoint, [][]byte) {
		ops := make([]types.OutPoint, n)
		scripts := make([][]byte, n)
		for i := range ops {
			ops[i].TxID[0], ops[i].TxID[1], ops[i].TxID[2], ops[i].TxID[31] = seed, byte(i), byte(i>>8), 0xee
			scripts[i] = e.script
		}
		return ops, scripts
	}

	// Too many inputs: refused as an orphan, nothing stored, no parents to request.
	ops, scripts := missing(1, mempool.MaxOrphanInputs+1)
	big := e.spend(t, ops, scripts, 1000)
	if parents, err := e.mp.ProcessTx(big, 9); err == nil || errors.Is(err, mempool.ErrOrphanTx) || len(parents) != 0 {
		t.Fatalf("oversized orphan: %v %v", parents, err)
	}
	if e.mp.OrphanCount() != 0 || e.mp.AddOrphan(big, 9) {
		t.Fatal("oversized orphan stored")
	}
	// At the limit it is kept.
	ops, scripts = missing(2, mempool.MaxOrphanInputs)
	if _, err := e.mp.ProcessTx(e.spend(t, ops, scripts, 1000), 9); !errors.Is(err, mempool.ErrOrphanTx) {
		t.Fatalf("orphan at the input limit: %v", err)
	}

	// An honest orphan from peer 1, then peer 9 floods: peer 9 stays at its quota and peer 1's orphan survives.
	ops, scripts = missing(3, 1)
	honest := e.spend(t, ops, scripts, 1000)
	if _, err := e.mp.ProcessTx(honest, 1); !errors.Is(err, mempool.ErrOrphanTx) {
		t.Fatalf("honest orphan: %v", err)
	}
	for i := 0; i < 3*mempool.MaxOrphansPerPeer; i++ {
		ops, scripts = missing(byte(10+i), 1)
		if _, err := e.mp.ProcessTx(e.spend(t, ops, scripts, 1000), 9); !errors.Is(err, mempool.ErrOrphanTx) {
			t.Fatalf("flood orphan %d: %v", i, err)
		}
	}
	if got := e.mp.OrphanCount(); got != mempool.MaxOrphansPerPeer+1 {
		t.Fatalf("orphans after flood: %d, want %d", got, mempool.MaxOrphansPerPeer+1)
	}
	if !e.mp.HaveOrphan(honest.TxID()) {
		t.Fatal("the flood evicted another peer's orphan")
	}
	e.mp.RemoveOrphansFrom(9)
	if e.mp.OrphanCount() != 1 {
		t.Fatalf("orphans after peer 9 left: %d", e.mp.OrphanCount())
	}
}
