package wallet_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/mempool"
	"github.com/Veinium/veinium/node/wallet"
)

func init() { wallet.ScryptN = 1 << 10 } // fast KDF in tests

type wenv struct {
	dir string
	clk *testutil.Clock
	c   *chain.Chain
	mp  *mempool.Mempool
	w   *wallet.Wallet
}

func openEnv(t *testing.T, dir string, clk *testutil.Clock) *wenv {
	t.Helper()
	e := &wenv{dir: dir, clk: clk}
	e.c = testutil.OpenChain(t, filepath.Join(dir, "chain"), clk)
	e.mp = mempool.New(e.c)
	e.c.Subscribe(e.mp)
	var err error
	if e.w, err = wallet.Open(dir, e.c, pool{e.mp}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *wenv) close() {
	e.w.Close()
	e.c.Close()
}

func (e *wenv) fund(t *testing.T, blocks int) [20]byte {
	t.Helper()
	addr, err := e.w.NewAddress()
	if err != nil {
		t.Fatal(err)
	}
	pkh, _ := consensus.DecodeAddress(addr, e.c.Params())
	testutil.MineN(t, e.c, e.mp, e.clk, blocks, consensus.P2PKHScript(pkh))
	return pkh
}

func TestWalletEncryption(t *testing.T) {
	e := openEnv(t, t.TempDir(), testutil.NewClock())
	defer e.close()
	e.fund(t, 101)
	dest := consensus.EncodeAddress([20]byte{0x42}, e.c.Params())
	if err := e.w.Lock(); !errors.Is(err, wallet.ErrNotEncrypted) {
		t.Fatalf("lock unencrypted: %v", err)
	}
	if err := e.w.Encrypt("correct horse"); err != nil {
		t.Fatal(err)
	}
	if err := e.w.Encrypt("again"); !errors.Is(err, wallet.ErrAlreadyEncrypted) {
		t.Fatal("double encryption")
	}
	if !e.w.IsEncrypted() || !e.w.IsLocked() {
		t.Fatal("not locked after encryption")
	}
	raw, _ := os.ReadFile(filepath.Join(e.dir, wallet.FileName))
	if bytes.Contains(raw, []byte(`"seed"`)) || !bytes.Contains(raw, []byte(`"crypted"`)) {
		t.Fatal("plaintext seed still in wallet.dat")
	}
	// Locked: receiving addresses come from the key pool, spending is refused.
	if _, err := e.w.NewAddress(); err != nil {
		t.Fatalf("address while locked: %v", err)
	}
	if _, err := e.w.Send(dest, consensus.CoinUnit); !errors.Is(err, wallet.ErrLocked) {
		t.Fatalf("send while locked: %v", err)
	}
	if err := e.w.Unlock("wrong", time.Minute); !errors.Is(err, wallet.ErrBadPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if err := e.w.Unlock("correct horse", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := e.w.Send(dest, consensus.CoinUnit); err != nil {
		t.Fatalf("send unlocked: %v", err)
	}
	if e.w.UnlockedUntil().IsZero() {
		t.Fatal("unlocked_until")
	}
	// Timed relock.
	if err := e.w.Unlock("correct horse", time.Second); err != nil {
		t.Fatal(err)
	}
	testutil.Eventually(t, 5*time.Second, "relock", e.w.IsLocked)
	// Passphrase change (while locked).
	if err := e.w.ChangePassphrase("wrong", "new pass"); !errors.Is(err, wallet.ErrBadPassphrase) {
		t.Fatal("change with a wrong passphrase")
	}
	if err := e.w.ChangePassphrase("correct horse", "new pass"); err != nil || !e.w.IsLocked() {
		t.Fatalf("change: %v", err)
	}
	if err := e.w.Unlock("correct horse", time.Minute); !errors.Is(err, wallet.ErrBadPassphrase) {
		t.Fatal("old passphrase still works")
	}
	// Reopen: encrypted and locked, same keys, unlock works.
	e.w.Close()
	w2, err := wallet.Open(e.dir, e.c, pool{e.mp})
	if err != nil {
		t.Fatal(err)
	}
	e.w = w2
	if !w2.IsLocked() {
		t.Fatal("reopened unlocked")
	}
	if bal, _ := w2.Balance(1); bal == 0 {
		t.Fatal("balance lost (key pool not persisted)")
	}
	if err := w2.Unlock("new pass", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := w2.Send(dest, consensus.CoinUnit); err != nil {
		t.Fatalf("send after reopen: %v", err)
	}
	// Key pool exhaustion while locked.
	w2.Lock()
	for i := 0; i < wallet.DefaultKeypoolSize+5; i++ {
		if _, err := w2.NewAddress(); err != nil {
			if !errors.Is(err, wallet.ErrKeypoolRanOut) {
				t.Fatal(err)
			}
			if err := w2.KeypoolRefill(0); !errors.Is(err, wallet.ErrLocked) {
				t.Fatal("refill while locked")
			}
			w2.Unlock("new pass", time.Minute)
			if err := w2.KeypoolRefill(0); err != nil || w2.KeypoolSize() != wallet.DefaultKeypoolSize {
				t.Fatalf("refill: %v %d", err, w2.KeypoolSize())
			}
			return
		}
	}
	t.Fatal("key pool never ran out")
}

func TestWalletBackupAndLabels(t *testing.T) {
	e := openEnv(t, t.TempDir(), testutil.NewClock())
	defer e.close()
	a1, _ := e.w.NewAddress("savings")
	a2, _ := e.w.NewAddress()
	foreign := consensus.EncodeAddress([20]byte{9}, e.c.Params())
	if err := e.w.SetLabel(a2, "savings"); err != nil {
		t.Fatal(err)
	}
	e.w.SetLabel(foreign, "exchange")
	if err := e.w.SetLabel("bogus", "x"); err == nil {
		t.Fatal("bad address labelled")
	}
	if ls := e.w.Labels(); len(ls) != 2 || ls[0] != "exchange" || ls[1] != "savings" {
		t.Fatalf("labels %v", ls)
	}
	if as := e.w.AddressesByLabel("savings"); len(as) != 2 {
		t.Fatalf("by label %v", as)
	}
	bdir := t.TempDir()
	if err := e.w.Backup(bdir); err != nil {
		t.Fatal(err)
	}
	if err := e.w.Backup(filepath.Join(e.dir, wallet.FileName)); err == nil {
		t.Fatal("backup over the wallet itself")
	}
	orig, _ := os.ReadFile(filepath.Join(e.dir, wallet.FileName))
	cp, _ := os.ReadFile(filepath.Join(bdir, wallet.FileName))
	if !bytes.Equal(orig, cp) {
		t.Fatal("backup differs")
	}
	// Restore the backup into a new data dir: same keys and labels.
	rdir := t.TempDir()
	os.WriteFile(filepath.Join(rdir, wallet.FileName), cp, 0o600)
	c2 := testutil.OpenChain(t, filepath.Join(rdir, "chain"), testutil.NewClock())
	defer c2.Close()
	w2, err := wallet.Open(rdir, c2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	pkh, _ := consensus.DecodeAddress(a1, c2.Params())
	if !w2.IsMine(pkh) || w2.Label(a1) != "savings" || w2.Label(foreign) != "exchange" {
		t.Fatal("restored wallet differs")
	}
}

func TestWalletHistory(t *testing.T) {
	e := openEnv(t, t.TempDir(), testutil.NewClock())
	defer e.close()
	pkh := e.fund(t, 102)
	addr := consensus.EncodeAddress(pkh, e.c.Params())
	e.w.SetLabel(addr, "mining")
	dest := consensus.EncodeAddress([20]byte{0x55}, e.c.Params())
	txid, err := e.w.Send(dest, 2*consensus.CoinUnit)
	if err != nil {
		t.Fatal(err)
	}
	ti, ok := e.w.GetTransaction(txid)
	if !ok || ti.Confirmations != 0 || !ti.Trusted || ti.Fee >= 0 || ti.Amount != -2*consensus.CoinUnit {
		t.Fatalf("unconfirmed send: %+v", ti)
	}
	if len(ti.Details) != 1 || ti.Details[0].Category != "send" || ti.Details[0].Address != dest {
		t.Fatalf("send details %+v (change must be hidden)", ti.Details)
	}
	testutil.Mine(t, e.c, e.mp, e.clk, testutil.AlgoFor(e.c.Height()+1), false, testutil.OpScript)
	ti, _ = e.w.GetTransaction(txid)
	if ti.Confirmations != 1 || ti.BlockHash != e.c.Tip().Hash {
		t.Fatalf("confirmed send: %+v", ti)
	}
	all := e.w.ListTransactions("*", 1000, 0)
	cats := map[string]int{}
	for _, en := range all {
		cats[en.Category]++
	}
	if cats["generate"] != 4 || cats["immature"] != 98 || cats["send"] != 1 {
		t.Fatalf("categories %v", cats)
	}
	if last := e.w.ListTransactions("*", 1, 0); len(last) != 1 || last[0].ID != txid {
		t.Fatal("most recent entry is not the send")
	}
	if l := e.w.ListTransactions("mining", 5, 0); len(l) != 5 || l[0].Label != "mining" {
		t.Fatalf("label filter: %d", len(l))
	}
	if l := e.w.ListTransactions("*", 10, 2000); len(l) != 0 {
		t.Fatal("skip beyond the end")
	}
	if _, ok := e.w.GetTransaction(types.Hash{1}); ok {
		t.Fatal("foreign tx found")
	}
	// Restart: history persisted; blocks mined while the wallet was closed are caught up.
	n := e.w.TxCount()
	e.w.Close()
	testutil.MineN(t, e.c, e.mp, e.clk, 3, consensus.P2PKHScript(pkh))
	w2, err := wallet.Open(e.dir, e.c, pool{e.mp})
	if err != nil {
		t.Fatal(err)
	}
	e.w = w2
	if w2.TxCount() != n+3 {
		t.Fatalf("history after restart: %d, want %d", w2.TxCount(), n+3)
	}
	// History file removed: full rescan from the chain.
	w2.Close()
	os.Remove(filepath.Join(e.dir, "wallettx.dat"))
	w3, err := wallet.Open(e.dir, e.c, pool{e.mp})
	if err != nil {
		t.Fatal(err)
	}
	e.w = w3
	if w3.TxCount() != n+3 {
		t.Fatalf("rescan: %d, want %d", w3.TxCount(), n+3)
	}
	if ti, ok := w3.GetTransaction(txid); !ok || ti.Details[0].Category != "send" {
		t.Fatal("send not found by rescan")
	}
}

// The wallet's unconfirmed transactions (and so its trusted change) survive a restart.
func TestWalletPendingSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	clk := testutil.NewClock()
	e := openEnv(t, dir, clk)
	e.fund(t, 100) // a single mature coinbase
	dest := consensus.EncodeAddress([20]byte{0x66}, e.c.Params())
	id1, err := e.w.Send(dest, consensus.CoinUnit)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := e.w.Send(dest, consensus.CoinUnit) // spends id1's change
	if err != nil {
		t.Fatal(err)
	}
	e.close() // the mempool is not persisted
	e = openEnv(t, dir, clk)
	defer e.close()
	if !e.mp.Has(id1) || !e.mp.Has(id2) {
		t.Fatal("pending transactions not resubmitted")
	}
	if e.w.PendingChange() <= 0 {
		t.Fatal("trusted change lost")
	}
	if _, err := e.w.Send(dest, consensus.CoinUnit); err != nil {
		t.Fatalf("spending restored change: %v", err)
	}
	if n := len(e.w.PendingTxs()); n != 3 {
		t.Fatalf("pending %d", n)
	}
}
