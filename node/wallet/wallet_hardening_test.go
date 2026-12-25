package wallet_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/node/internal/testutil"
)

// A passphrase change whose save fails must return the error and keep the old passphrase: it used to report
// success, so a user could discard the only passphrase that still opened the wallet.
func TestChangePassphraseReportsAFailedSave(t *testing.T) {
	dir := t.TempDir()
	e := openEnv(t, dir, testutil.NewClock())
	defer e.close()
	if err := e.w.Encrypt("old"); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(dir, "wallet.dat.tmp") // the atomic save writes here first: a directory makes it fail
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := e.w.ChangePassphrase("old", "new"); err == nil {
		t.Fatal("the save failed and ChangePassphrase reported success")
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := e.w.Unlock("new", time.Minute); err == nil {
		t.Fatal("the new passphrase opens the wallet although it was never saved")
	}
	if err := e.w.Unlock("old", time.Minute); err != nil {
		t.Fatalf("the old passphrase no longer opens the wallet: %v", err)
	}
	if err := e.w.ChangePassphrase("old", "new"); err != nil {
		t.Fatalf("change with a working disk: %v", err)
	}
	if err := e.w.Unlock("new", time.Minute); err != nil {
		t.Fatalf("new passphrase after a successful change: %v", err)
	}
}

// A wallet restored from a backup taken before its last addresses were handed out must still recognise them.
func TestRestoredBackupWatchesLaterKeys(t *testing.T) {
	dir := t.TempDir()
	clk := testutil.NewClock()
	e := openEnv(t, dir, clk)
	if _, err := e.w.NewAddress(); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "old-wallet.dat")
	if err := e.w.Backup(backup); err != nil {
		t.Fatal(err)
	}
	var last string
	for i := 0; i < 40; i++ {
		a, err := e.w.NewAddress()
		if err != nil {
			t.Fatal(err)
		}
		last = a
	}
	pkh, err := consensus.DecodeAddress(last, e.c.Params())
	if err != nil {
		t.Fatal(err)
	}
	e.close()
	raw, err := os.ReadFile(backup)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "wallet.dat"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	e = openEnv(t, dir, clk)
	defer e.close()
	if !e.w.IsMine(pkh) {
		t.Fatal("an address handed out after the backup is not recognised after the restore")
	}
}
