package rpc_test

import (
	"bytes"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Veinium/veinium/node"
	"github.com/Veinium/veinium/node/internal/testutil"
)

// lockedBuf is a log sink that can be read while the node writes to it.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Bitcoin block 982,144, header time 1798538679 (see consensus/launchanchor_test.go).
const launchBTCHeader = "0000002e300bebd590facb0ed83367a3e54305ce67a2e45674cd000000000000000000000ccb0a84f455bbd7870180a5c13378de41ddfec078ff3e96bb2191318a8a5918b785336bda3802179a1392b3"

// TestLaunchBlockRPC: a regtest node started as a launch rehearsal behaves like mainnet at its launch. Every
// mining command answers -10 before the launch time and until block 1 exists; launchblock checks its header and
// makes block 1; work follows.
func TestLaunchBlockRPC(t *testing.T) {
	const launch = 1798538679
	clk := testutil.NewClock()
	clk.Set(launch - 100)
	var logs lockedBuf
	n, err := node.New(node.Config{Network: "regtest", RehearsalLaunch: launch, DataDir: t.TempDir(), Listen: true,
		ListenAddr: "127.0.0.1", Port: -1, RPCPort: -1, RPCUser: "u", RPCPassword: "p", Log: log.New(&logs, "", 0),
		DialInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	n.Chain.Now = clk.Now
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Stop)
	u, p := n.RPC.Credentials()
	tn := &tnode{n: n, url: "http://" + n.RPC.Addr().String() + "/", user: u, pass: p, clk: clk}
	var addr string
	tn.call(t, &addr, "getnewaddress")

	wantErr := func(when, sub string, method string, params ...any) {
		t.Helper()
		err := tn.try(t, nil, method, params...)
		if err == nil || !strings.Contains(err.Error(), sub) {
			t.Fatalf("%s: %s: got %v, want an error containing %q", when, method, err, sub)
		}
	}
	gbt := map[string]any{"algo": "sha256d"}
	wantErr("before the launch", "code -10: mining has not started: regtest mining starts at", "getblocktemplate", gbt)
	wantErr("before the launch", "code -10", "launchblock", launchBTCHeader, addr)
	wantErr("before the launch", "mining has not started", "generatetoaddress", 1, addr)

	clk.Set(launch + 5)
	wantErr("before block 1", "code -10: mining has not started: waiting for the launch block", "getblocktemplate", gbt)
	wantErr("before block 1", "code -10", "createauxblock", addr, "kawpow")
	wantErr("before block 1", "waiting for the launch block", "generatetoaddress", 1, addr)
	var info map[string]any
	tn.call(t, &info, "getblockchaininfo")
	if w := info["warnings"].(string); !strings.Contains(w, "waiting for block 1") {
		t.Fatalf("warnings before block 1: %q", w)
	}
	wantErr("bad header", "80 bytes of hex", "launchblock", "00", addr)
	wantErr("bad header", "proof of work is invalid", "launchblock", launchBTCHeader[:158]+"00", addr)
	wantErr("bad address", "", "launchblock", launchBTCHeader, "not-an-address")

	var h1 string
	tn.call(t, &h1, "launchblock", launchBTCHeader, addr)
	var blk map[string]any
	tn.call(t, &blk, "getblock", h1, 2)
	if blk["height"].(float64) != 1 {
		t.Fatalf("launch block height %v", blk["height"])
	}
	wantErr("after block 1", "already started", "launchblock", launchBTCHeader, addr)
	wantLog := "chain: launch block " + h1 + " connected at height 1, anchored to Bitcoin block " +
		"000000000000000000017bfa42d4226bdee9295bcfbe7d8d6c4b40bc4af2a26c stamped 2026-12-29 10:04:39 UTC"
	for i := 0; !strings.Contains(logs.String(), wantLog); i++ {
		if i == 100 {
			t.Fatalf("no log line for the launch block; log:\n%s", logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	tn.call(t, &info, "getblockchaininfo")
	if w := info["warnings"].(string); strings.Contains(w, "waiting for block 1") {
		t.Fatalf("warnings after block 1: %q", w)
	}
	var tpl map[string]any
	tn.call(t, &tpl, "getblocktemplate", gbt)
	if tpl["height"].(float64) != 2 {
		t.Fatalf("template height %v", tpl["height"])
	}
	var hs []string
	tn.call(t, &hs, "generatetoaddress", 3, addr)
	var count int
	tn.call(t, &count, "getblockcount")
	if count != 4 {
		t.Fatalf("height %d", count)
	}
}
