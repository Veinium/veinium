package wallet_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/wallet"
)

// Key-pool tampering (private report by cezo484, 2026-12-25).
//
// wallet.dat of an encrypted wallet keeps the public keys of its key pool in clear, so that a locked wallet can
// hand out addresses. Someone who can write the file, without the passphrase, replaced pubkeys[1:] with a key of
// his own: unlocking checked key 0 only, kept the foreign keys, and the next payment sent its change to him.
//
// Unlock now checks every pool key against the seed. On a mismatch it rebuilds the pool from the seed, saves it,
// stays locked and returns ErrKeypoolTampered once; the next unlock works on the repaired pool.
func TestKeypoolTamperCaughtAtUnlock(t *testing.T) {
	dir := t.TempDir()
	clk := testutil.NewClock()
	e := openEnv(t, dir, clk)
	defer func() { e.close() }()
	e.fund(t, 101)
	if err := e.w.Encrypt("correct horse"); err != nil {
		t.Fatal(err)
	}
	e.w.Close()

	// The attacker: write access to wallet.dat, no passphrase.
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	evil := priv.PubKey().SerializeCompressed()
	evilPKH := consensus.Hash160(evil)
	evilScript := consensus.P2PKHScript(evilPKH)
	evilAddr := consensus.EncodeAddress(evilPKH, e.c.Params())
	path := filepath.Join(dir, "wallet.dat")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fd map[string]any
	if err := json.Unmarshal(raw, &fd); err != nil {
		t.Fatal(err)
	}
	pubs := fd["pubkeys"].([]any)
	for i := 1; i < len(pubs); i++ {
		pubs[i] = hex.EncodeToString(evil)
	}
	if raw, err = json.Marshal(fd); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	if e.w, err = wallet.Open(dir, e.c, pool{e.mp}); err != nil {
		t.Fatal(err)
	}
	// A locked wallet has no secret to check its pool with: this address is the attacker's. Known limit, the
	// unlock below is where it is found out.
	locked, err := e.w.NewAddress()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("pool of %d keys tampered; address handed out while locked is the attacker's: %v", len(pubs), locked == evilAddr)

	if err := e.w.Unlock("correct horse", time.Minute); !errors.Is(err, wallet.ErrKeypoolTampered) {
		t.Errorf("unlock of a tampered pool: want ErrKeypoolTampered, got %v", err)
	} else {
		t.Logf("first unlock: %v", err)
		if !e.w.IsLocked() {
			t.Error("the wallet is unlocked after a tamper report")
		}
		if err := e.w.Unlock("correct horse", time.Minute); err != nil {
			t.Fatalf("unlock of the repaired pool: %v", err)
		}
	}
	if e.w.IsMine(evilPKH) {
		t.Error("the attacker's key is still a wallet key")
	}
	dest := consensus.EncodeAddress([20]byte{0x42}, e.c.Params())
	tx, _, err := e.w.CreateSend(dest, 1e8)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range tx.Outputs {
		if bytes.Equal(o.ScriptPubKey, evilScript) {
			t.Errorf("an output of %d.%08d VNM pays the attacker", o.Value/1e8, o.Value%1e8)
		}
	}
	if a, err := e.w.NewAddress(); err != nil || a == evilAddr {
		t.Errorf("address after unlock: %v, attacker's=%v", err, a == evilAddr)
	}
	// The repaired pool is what is on disk: a restart unlocks without a report.
	e.w.Close()
	if e.w, err = wallet.Open(dir, e.c, pool{e.mp}); err != nil {
		t.Fatal(err)
	}
	if err := e.w.Unlock("correct horse", time.Minute); err != nil {
		t.Errorf("unlock after the repair and a restart: %v", err)
	}
	if raw, _ = os.ReadFile(path); bytes.Contains(raw, []byte(hex.EncodeToString(evil))) {
		t.Error("the attacker's key is still in wallet.dat")
	}
}

// A modified key 0 goes through the same repair: it used to fail every unlock with a generic error, and the
// wallet could not be opened until the file was fixed by hand. A wrong passphrase is still just that.
// Noted by cezo484 in his review of the fix above.
func TestKeypoolTamperFirstKeyIsRepaired(t *testing.T) {
	dir := t.TempDir()
	e := openEnv(t, dir, testutil.NewClock())
	defer func() { e.close() }()
	if err := e.w.Encrypt("correct horse"); err != nil {
		t.Fatal(err)
	}
	e.w.Close()
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	evil := hex.EncodeToString(priv.PubKey().SerializeCompressed())
	path := filepath.Join(dir, "wallet.dat")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fd map[string]any
	if err := json.Unmarshal(raw, &fd); err != nil {
		t.Fatal(err)
	}
	fd["pubkeys"].([]any)[0] = evil
	if raw, err = json.Marshal(fd); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if e.w, err = wallet.Open(dir, e.c, pool{e.mp}); err != nil {
		t.Fatal(err)
	}
	if err := e.w.Unlock("wrong", time.Minute); !errors.Is(err, wallet.ErrBadPassphrase) {
		t.Fatalf("wrong passphrase on a tampered file: want ErrBadPassphrase, got %v", err)
	}
	if raw, _ = os.ReadFile(path); !bytes.Contains(raw, []byte(evil)) {
		t.Fatal("a wrong passphrase rewrote wallet.dat")
	}
	if err := e.w.Unlock("correct horse", time.Minute); !errors.Is(err, wallet.ErrKeypoolTampered) {
		t.Fatalf("first unlock: want ErrKeypoolTampered, got %v", err)
	}
	if err := e.w.Unlock("correct horse", time.Minute); err != nil {
		t.Fatalf("unlock of the repaired pool: %v", err)
	}
	if raw, _ = os.ReadFile(path); bytes.Contains(raw, []byte(evil)) {
		t.Fatal("the foreign key 0 is still in wallet.dat")
	}
}
