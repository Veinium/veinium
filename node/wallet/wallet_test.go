package wallet_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/mempool"
	"github.com/Veinium/veinium/node/wallet"
)

type pool struct{ mp *mempool.Mempool }

func (p pool) IsSpent(op types.OutPoint) bool { return p.mp.IsSpent(op) }
func (p pool) Get(id types.Hash) *types.Tx    { return p.mp.Get(id) }
func (p pool) Accept(tx *types.Tx) error {
	_, err := p.mp.Accept(tx)
	return err
}

func TestWalletSendReceive(t *testing.T) {
	clk := testutil.NewClock()
	dir := t.TempDir()
	c := testutil.OpenChain(t, filepath.Join(dir, "chain"), clk)
	defer c.Close()
	mp := mempool.New(c)
	c.Subscribe(mp)
	w, err := wallet.Open(dir, c, pool{mp})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	addr, err := w.NewAddress()
	if err != nil {
		t.Fatal(err)
	}
	pkh, err := consensus.DecodeAddress(addr, c.Params())
	if err != nil || !w.IsMine(pkh) {
		t.Fatalf("address %s not ours: %v", addr, err)
	}
	// File permissions / content.
	raw, err := os.ReadFile(filepath.Join(dir, wallet.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var fd map[string]any
	if json.Unmarshal(raw, &fd) != nil || fd["seed"] == nil || fd["network"] != "regtest" {
		t.Fatalf("bad wallet file: %s", raw)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(filepath.Join(dir, wallet.FileName))
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("wallet perms %v", st.Mode().Perm())
		}
	}

	script := consensus.P2PKHScript(pkh)
	testutil.MineN(t, c, mp, clk, 102, script)
	spend, immature := w.Balance(1)
	// Coinbases of heights 1..3 are mature at next height 103 (103 - 3 >= maturity 100). The wallet gets the
	// miner share: subsidy minus the 3 % development fund output (SPEC §6.1).
	minerSupply := func(h int64) int64 {
		var s int64
		for i := int64(1); i <= h; i++ {
			sub := c.AtHeight(i).Supply - c.AtHeight(i-1).Supply
			s += sub - consensus.DevFundAt(i, sub, c.Params())
		}
		return s
	}
	if want := minerSupply(3); spend != want {
		t.Fatalf("spendable %d, want %d", spend, want)
	}
	if want := minerSupply(c.Tip().Height); spend+immature != want {
		t.Fatalf("total %d != miner share of the supply %d", spend+immature, want)
	}

	// Send to a foreign address.
	dest := consensus.EncodeAddress([20]byte{0xaa}, c.Params())
	amount := int64(3 * consensus.CoinUnit)
	txid, err := w.Send(dest, amount)
	if err != nil {
		t.Fatal(err)
	}
	if !mp.Has(txid) {
		t.Fatal("tx not in mempool")
	}
	tx := mp.Get(txid)
	if len(tx.Outputs) != 2 || tx.Outputs[0].Value != amount {
		t.Fatalf("unexpected outputs %+v", tx.Outputs)
	}
	// Spent coins are excluded while pending.
	after, _ := w.Balance(1)
	if after >= spend {
		t.Fatal("pending spend still counted")
	}
	// Insufficient funds.
	if _, err := w.Send(dest, 1000*consensus.CoinUnit); !errors.Is(err, wallet.ErrInsufficientFunds) {
		t.Fatalf("want insufficient funds, got %v", err)
	}
	// Bad address / wrong network.
	main := consensus.EncodeAddress([20]byte{1}, consensus.MainNetParams())
	if _, err := w.Send(main, amount); err == nil {
		t.Fatal("mainnet address accepted on regtest")
	}

	// Confirm: the change comes back to the wallet, dest receives amount, fee is reasonable.
	testutil.Mine(t, c, mp, clk, testutil.AlgoFor(c.Height()+1), false, consensus.P2PKHScript([20]byte{3}))
	if mp.Has(txid) {
		t.Fatal("tx not mined")
	}
	destOut, ok := c.Utxo().Get(types.OutPoint{TxID: txid, Index: 0})
	if !ok || destOut.Value != amount {
		t.Fatal("destination output missing")
	}
	size := int64(len(tx.Bytes()))
	gotFee := int64(0)
	// The wallet pays FeeRate (2000 sat/kB) over an upper-bound size estimate.
	for _, u := range txInputsValue(t, c, tx) {
		gotFee += u
	}
	gotFee -= tx.Outputs[0].Value + tx.Outputs[1].Value
	if gotFee*1000 < 1000*size || gotFee > 20_000 {
		t.Fatalf("fee %d for %d bytes", gotFee, size)
	}

	// Reopen: same keys, same balance.
	w2, err := wallet.Open(dir, c, pool{mp})
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	b1, _ := w.Balance(1)
	b2, _ := w2.Balance(1)
	if b1 != b2 || !w2.IsMine(pkh) {
		t.Fatalf("reopened wallet differs: %d vs %d", b1, b2)
	}
	// Listing.
	us := w2.ListUnspent(1)
	if len(us) == 0 || us[0].Address == "" {
		t.Fatal("listunspent empty")
	}
}

// txInputsValue looks up the values spent by tx (now confirmed) from the blocks that created them.
func txInputsValue(t *testing.T, c interface {
	FindTx(types.Hash) (*types.Tx, *consensus.BlockIndex, error)
}, tx *types.Tx) []int64 {
	var vs []int64
	for _, in := range tx.Inputs {
		ptx, _, err := c.FindTx(in.Prev.TxID)
		if err != nil {
			t.Fatal(err)
		}
		vs = append(vs, ptx.Outputs[in.Prev.Index].Value)
	}
	return vs
}

func TestWalletWrongNetworkFile(t *testing.T) {
	clk := testutil.NewClock()
	dir := t.TempDir()
	c := testutil.OpenChain(t, filepath.Join(dir, "chain"), clk)
	defer c.Close()
	os.WriteFile(filepath.Join(dir, wallet.FileName), []byte(`{"version":1,"network":"mainnet","seed":"00","next":0}`), 0o600)
	if _, err := wallet.Open(dir, c, nil); err == nil {
		t.Fatal("opened a mainnet wallet on regtest")
	}
}

// More payments than mature coins: the wallet must chain through its own unconfirmed change, and concurrent sends
// must never conflict.
func TestWalletChainsChangeAndConcurrentSends(t *testing.T) {
	clk := testutil.NewClock()
	dir := t.TempDir()
	c := testutil.OpenChain(t, filepath.Join(dir, "chain"), clk)
	defer c.Close()
	mp := mempool.New(c)
	c.Subscribe(mp)
	w, err := wallet.Open(dir, c, pool{mp})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	addr, _ := w.NewAddress()
	pkh, _ := consensus.DecodeAddress(addr, c.Params())
	testutil.MineN(t, c, mp, clk, 101, consensus.P2PKHScript(pkh)) // exactly 2 mature coinbases
	if n := len(w.ListUnspent(1)); n == 0 {
		t.Fatal("no coins")
	}
	dest := consensus.EncodeAddress([20]byte{0xcd}, c.Params())
	for i := 0; i < 12; i++ {
		if _, err := w.Send(dest, consensus.CoinUnit/10); err != nil {
			t.Fatalf("sequential send %d: %v", i, err)
		}
	}
	if w.PendingChange() <= 0 {
		t.Fatal("no pending change tracked")
	}
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			_, err := w.Send(dest, consensus.CoinUnit/10)
			errs <- err
		}()
	}
	for i := 0; i < 8; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent send: %v", err)
		}
	}
	if n, _ := mp.Info(); n != 20 {
		t.Fatalf("mempool has %d txs, want 20", n)
	}
	// Everything confirms in one block.
	b := testutil.Mine(t, c, mp, clk, testutil.AlgoFor(c.Height()+1), false, testutil.OpScript)
	if len(b.Txs) != 21 {
		t.Fatalf("block has %d txs", len(b.Txs))
	}
	if w.PendingChange() != 0 {
		t.Fatal("pending change not cleared after confirmation")
	}
}
