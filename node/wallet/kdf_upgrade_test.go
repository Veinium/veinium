package wallet_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/wallet"
)

func fileN(t *testing.T, dir string) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "wallet.dat"))
	if err != nil {
		t.Fatal(err)
	}
	var fd struct {
		Crypted *struct {
			N int `json:"n"`
		} `json:"crypted"`
	}
	if err := json.Unmarshal(raw, &fd); err != nil || fd.Crypted == nil {
		t.Fatalf("no crypted seed: %v", err)
	}
	return fd.Crypted.N
}

// The default scrypt cost must make an offline guess at a stolen wallet.dat expensive: N >= 2^18 with r = 8
// (256 MiB per guess). A wallet sealed with an older, lighter N still opens with its stored parameters, and a
// passphrase change re-seals it with the current one.
func TestScryptCostAndUpgrade(t *testing.T) {
	if wallet.DefaultScryptN < 1<<18 || wallet.ScryptR < 8 {
		t.Fatalf("default scrypt N=%d r=%d, want N >= 2^18, r >= 8", wallet.DefaultScryptN, wallet.ScryptR)
	}
	saved := wallet.ScryptN
	defer func() { wallet.ScryptN = saved }()

	dir := t.TempDir()
	wallet.ScryptN = 1 << 10 // the "old" wallet
	e := openEnv(t, dir, testutil.NewClock())
	if err := e.w.Encrypt("correct horse"); err != nil {
		t.Fatal(err)
	}
	if n := fileN(t, dir); n != 1<<10 {
		t.Fatalf("sealed with N=%d", n)
	}
	wallet.ScryptN = 1 << 11 // a newer build
	if err := e.w.Unlock("correct horse", time.Minute); err != nil {
		t.Fatalf("old wallet no longer opens: %v", err)
	}
	if err := e.w.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := e.w.ChangePassphrase("correct horse", "battery staple"); err != nil {
		t.Fatal(err)
	}
	if n := fileN(t, dir); n != 1<<11 {
		t.Fatalf("after a passphrase change N=%d, want the current %d", n, 1<<11)
	}
	if err := e.w.Unlock("battery staple", time.Minute); err != nil {
		t.Fatal(err)
	}
	e.close()
}

// A passphrase change runs two scrypt derivations back to back under the wallet lock. At the default cost each
// needs 256 MiB; the first buffer must be released before the second is taken, so the process never holds two.
func TestPassphraseChangeHoldsOneScryptBuffer(t *testing.T) {
	if testing.Short() {
		t.Skip("uses 256 MiB")
	}
	saved := wallet.ScryptN
	defer func() { wallet.ScryptN = saved }()
	wallet.ScryptN = wallet.DefaultScryptN
	e := openEnv(t, t.TempDir(), testutil.NewClock())
	defer e.close()
	if err := e.w.Encrypt("correct horse"); err != nil {
		t.Fatal(err)
	}
	if err := e.w.ChangePassphrase("correct horse", "battery staple"); err != nil {
		t.Fatal(err)
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	buf := uint64(128 * wallet.ScryptR * wallet.DefaultScryptN)
	if m.HeapSys >= buf+buf/2 {
		t.Fatalf("heap reached %d MiB for %d MiB scrypt buffers: two were held at once", m.HeapSys>>20, buf>>20)
	}
	if m.HeapSys-m.HeapReleased >= buf/2 {
		t.Fatalf("%d MiB still retained after the change", (m.HeapSys-m.HeapReleased)>>20)
	}
}
