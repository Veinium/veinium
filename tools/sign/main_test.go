package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
)

func TestKeygenSignVerify(t *testing.T) {
	dir := t.TempDir()
	priv, pub := filepath.Join(dir, "k.key"), filepath.Join(dir, "k.pub")
	sums := filepath.Join(dir, "SHA256SUMS")
	if err := cmdKeygen([]string{"-priv", priv, "-pub", pub}); err != nil {
		t.Fatal(err)
	}
	if err := cmdKeygen([]string{"-priv", priv, "-pub", pub}); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
	os.WriteFile(filepath.Join(dir, "a.zip"), []byte("archive"), 0o644)
	// sha256("archive")
	os.WriteFile(sums, []byte("2c8ad2e6c8a9fb4b8e3a5d1c2c5b9ad85ca8d8b0e6e9f0c1b0a5c7d3d2c4a1f0  a.zip\n"), 0o644)
	if err := cmdSign([]string{"-key", priv, "-pub", pub, "-in", sums}); err != nil {
		t.Fatal(err)
	}
	if err := cmdVerify([]string{"-pub", pub, "-in", sums}); err != nil {
		t.Fatal(err)
	}
	if err := cmdVerify([]string{"-pub", pub, "-in", sums, "-checkfiles"}); err == nil {
		t.Fatal("wrong checksum accepted")
	}
	// Tampered file.
	os.WriteFile(sums, []byte("00  a.zip\n"), 0o644)
	if err := cmdVerify([]string{"-pub", pub, "-in", sums}); err == nil {
		t.Fatal("tampered SHA256SUMS verified")
	}
	// Other key.
	other, _, _ := ed25519.GenerateKey(nil)
	pp, _ := MarshalPublic(other)
	os.WriteFile(pub, pp, 0o644)
	if err := cmdSign([]string{"-key", priv, "-pub", pub, "-in", sums}); err == nil {
		t.Fatal("signed with a key that does not match -pub")
	}
}

func TestCheckFiles(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.zip"), []byte("abc"), 0o644)
	sums := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a.zip\n" +
		"0000000000000000000000000000000000000000000000000000000000000000  missing.tar.gz\n"
	if err := checkFiles(filepath.Join(dir, "SHA256SUMS"), []byte(sums)); err != nil {
		t.Fatal(err)
	}
	if err := checkFiles(filepath.Join(dir, "SHA256SUMS"), []byte("ba78  ../a.zip\n")); err == nil {
		t.Fatal("path traversal accepted")
	}
}

func TestFingerprintGrouping(t *testing.T) {
	if g := GroupFingerprint("abcdef0123"); g != "ABCD EF01 23" {
		t.Fatal(g)
	}
}
