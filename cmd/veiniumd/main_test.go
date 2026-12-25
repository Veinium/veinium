package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Veinium/veinium/node"
)

func TestParseArgsConfAndOverride(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "veinium.conf")
	body := "# test\nrpcuser=alice\nprune=600\ntxindex=0\n[regtest]\nport=29999\nseednode=1.2.3.4:27740\n[test]\nport=1\n"
	if err := os.WriteFile(conf, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	o, err := parseArgs([]string{"-regtest", "-conf", conf, "-rpcuser", "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if o.net() != "regtest" {
		t.Fatalf("net = %s", o.net())
	}
	if *o.rpcuser != "bob" {
		t.Fatalf("command line must override conf, rpcuser = %q", *o.rpcuser)
	}
	if *o.port != 29999 || *o.prune != 600 || *o.txindex {
		t.Fatalf("conf not applied: port=%d prune=%d txindex=%v", *o.port, *o.prune, *o.txindex)
	}
	if len(o.seednode) != 1 || o.seednode[0] != "1.2.3.4:27740" {
		t.Fatalf("seednode = %v", o.seednode)
	}
}

func TestParseArgsDatadirConf(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "veinium.conf"), []byte("dnsseed=0\nbanloopback=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o, err := parseArgs([]string{"-regtest", "-datadir", dir})
	if err != nil {
		t.Fatal(err)
	}
	if *o.dnsseed || !*o.banloopback {
		t.Fatalf("datadir conf not applied: dnsseed=%v banloopback=%v", *o.dnsseed, *o.banloopback)
	}
}

func TestParseArgsErrors(t *testing.T) {
	if _, err := parseArgs([]string{"-conf", filepath.Join(t.TempDir(), "missing.conf")}); err == nil {
		t.Fatal("missing explicit conf must fail")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "veinium.conf")
	_ = os.WriteFile(conf, []byte("nosuchoption=1\n"), 0o600)
	if _, err := parseArgs([]string{"-conf", conf}); err == nil {
		t.Fatal("unknown conf key must fail")
	}
}

// An unreadable default config file must not stop a node that has its own -datadir (GitHub issue 16): only an
// explicit -conf is required to be readable.
func TestParseArgsUnreadableDefaultConf(t *testing.T) {
	if _, err := parseArgs([]string{"-regtest", "-conf", filepath.Join(t.TempDir(), "missing.conf")}); err == nil {
		t.Fatal("explicit missing -conf accepted")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("APPDATA", home)
	p := node.DefaultConfPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("dnsseed=0\n"), 0o000); err != nil { // Unix, not root: open is refused
		t.Fatal(err)
	}
	if _, err := node.ConfArgs(p, "regtest"); !errors.Is(err, os.ErrPermission) {
		os.Remove(p)
		if err := os.Mkdir(p, 0o700); err != nil { // Windows: opening a directory is "Access is denied"
			t.Fatal(err)
		}
		if _, err := node.ConfArgs(p, "regtest"); !errors.Is(err, os.ErrPermission) {
			t.Skipf("cannot make an unreadable file on this platform (%v)", err)
		}
	}
	if _, err := parseArgs([]string{"-regtest", "-datadir", t.TempDir()}); err != nil {
		t.Fatalf("unreadable default conf stopped the node: %v", err)
	}
}
