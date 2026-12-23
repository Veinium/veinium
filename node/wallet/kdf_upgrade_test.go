package wallet_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vein/node/internal/testutil"
	"vein/node/wallet"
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
