//go:build integration

// End-to-end test of the wallet UI server against a real regtest veiniumd that the wallet starts itself
// ("run a node for me"). The node uses P2P 27950 / RPC 27951 (override: VEIN_WALLET_E2E_P2P / _RPC), cookie
// authentication, GOMEMLIMIT 300 MiB, and a datadir under <repo>/../data/wallet-e2e (override:
// VEIN_WALLET_E2E_DIR). Only the node started by this test is stopped.
//
// With VEIN_WALLET_SHOTS=<dir> and Chrome or Edge installed, desktop screenshots of every page are written there.
//
//	GOMAXPROCS=4 GOMEMLIMIT=1500MiB GOFLAGS=-p=1 go test -tags integration -v -timeout 20m ./walletui/
package walletui

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func repoRoot() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Clean(filepath.Join(filepath.Dir(f), ".."))
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}

func TestEndToEnd(t *testing.T) {
	root := repoRoot()
	base := os.Getenv("VEIN_WALLET_E2E_DIR")
	if base == "" {
		base = filepath.Join(root, "..", "data", "wallet-e2e")
	}
	base, _ = filepath.Abs(base)
	p2pPort, rpcPort := envInt("VEIN_WALLET_E2E_P2P", 27950), envInt("VEIN_WALLET_E2E_RPC", 27951)
	for _, p := range []int{p2pPort, rpcPort} {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			t.Fatalf("port %d is busy: refusing to touch whatever runs there", p)
		}
		l.Close()
	}
	nodeDir := filepath.Join(base, "node")
	if !strings.HasPrefix(strings.ToLower(nodeDir), strings.ToLower(base)) {
		t.Fatal("bad datadir")
	}
	os.RemoveAll(nodeDir) // our own throw-away regtest datadir
	binDir := filepath.Join(base, "bin-test")
	os.MkdirAll(binDir, 0o755)
	nodeBin := filepath.Join(binDir, "veiniumd")
	if runtime.GOOS == "windows" {
		nodeBin += ".exe"
	}
	build := exec.Command("go", "build", "-o", nodeBin, "./cmd/veiniumd")
	build.Dir = root
	build.Env = append(os.Environ(), "GOFLAGS=-p=1", "GOMAXPROCS=4", "GOMEMLIMIT=1500MiB")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build veiniumd: %v\n%s", err, out)
	}

	rpc := NewRPCClient(fmt.Sprintf("http://127.0.0.1:%d/", rpcPort), "", "", CookieFile(nodeDir))
	mgr := &NodeManager{Binary: nodeBin, Network: "regtest", DataDir: nodeDir, LogPath: filepath.Join(base, "veiniumd-e2e.log"),
		Args: []string{"-port", strconv.Itoa(p2pPort), "-bind", "127.0.0.1", "-listen=false", "-rpcbind", "127.0.0.1",
			"-rpcport", strconv.Itoa(rpcPort), "-dnsseed=false"},
		Env: []string{"GOMEMLIMIT=300MiB", "GOMAXPROCS=2"}}
	t.Cleanup(func() {
		if err := mgr.Stop(rpc, 30*time.Second); err != nil {
			t.Log(err)
		}
	})
	s, err := New(Config{Network: "regtest", RPC: rpc, Node: mgr, Version: "e2e", DataDir: nodeDir,
		AddrBook: filepath.Join(base, "addresses-regtest.json")})
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(base, "addresses-regtest.json"))
	go s.Serve()
	t.Cleanup(func() { s.Close() })
	h := &harness{t: t, s: s, base: s.Origin()}
	h.session = h.exchange(launchToken(t, s.LaunchURL("")))
	if h.session == "" {
		t.Fatal("no session")
	}

	// ---- node down -> "run a node for me"
	_, st := h.do("GET", "/api/state", nil)
	if st["node_up"] != false || st["can_run_node"] != true {
		t.Fatalf("expected a stopped node: %v", st)
	}
	if code, m := h.do("POST", "/api/node/start", nil); code != 200 {
		t.Fatalf("node start: %d %v", code, m)
	}
	if code, m := h.do("POST", "/api/node/start", nil); code != 400 {
		t.Fatalf("second node start: %d %v", code, m)
	}
	waitFor(t, 90*time.Second, "node up", func() bool {
		_, st = h.do("GET", "/api/state", nil)
		return st["node_up"] == true
	})
	if st["network"] != "regtest" || st["managed"].(map[string]any)["running"] != true {
		t.Fatalf("state: %v", st)
	}

	// ---- receive
	_, a1 := h.do("POST", "/api/addresses", map[string]any{"label": "Main"})
	_, a2 := h.do("POST", "/api/addresses", map[string]any{"label": "Friend"})
	_, a3 := h.do("POST", "/api/addresses", map[string]any{"label": ""})
	addr1, addr2, addr3 := a1["address"].(string), a2["address"].(string), a3["address"].(string)
	if !strings.HasPrefix(addr1, "t") {
		t.Fatalf("address %q", addr1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var hashes []string
	if err := rpc.CallLong(ctx, 5*time.Minute, "generatetoaddress", []any{105, addr1}, &hashes); err != nil || len(hashes) != 105 {
		t.Fatalf("generate: %v", err)
	}
	// ---- mining through the UI (one scrypt block, one kawpow merged-mined block)
	for _, algo := range []string{"scrypt", "kawpow"} {
		if code, m := h.do("POST", "/api/mining/generate", map[string]any{"algo": algo}); code != 202 {
			t.Fatalf("ui mine %s: %d %v", algo, code, m)
		}
		var job map[string]any
		waitFor(t, 3*time.Minute, "mining job", func() bool {
			_, m := h.do("GET", "/api/mining", nil)
			job, _ = m["job"].(map[string]any)
			return job != nil && job["state"] != "running"
		})
		if job["state"] != "done" {
			t.Fatalf("mining %s: %v", algo, job)
		}
	}
	_, st = h.do("GET", "/api/state", nil)
	w := st["wallet"].(map[string]any)
	if w["balance"] == "0.00000000" || w["immature"] == "0.00000000" {
		t.Fatalf("wallet after mining: %v", w)
	}
	_, ov := h.do("GET", "/api/overview", nil)
	if len(ov["algos"].([]any)) < 3 || len(ov["recent"].([]any)) == 0 { // regtest enables every algo
		t.Fatalf("overview %v", ov)
	}

	// ---- send 12.5 VNM to our "Friend" address
	code, p := h.do("POST", "/api/send/prepare", map[string]any{"address": addr2, "amount": "12,5"})
	if code != 200 || p["ismine"] != true || p["label"] != "Friend" {
		t.Fatalf("prepare: %d %v", code, p)
	}
	code, r := h.do("POST", "/api/send/confirm", map[string]any{"id": p["id"]})
	if code != 200 {
		t.Fatalf("confirm: %d %v", code, r)
	}
	txid := r["txid"].(string)
	_, pend := h.do("GET", "/api/transactions?category=pending", nil)
	if items := pend["items"].([]any); len(items) == 0 || items[0].(map[string]any)["txid"] != txid {
		t.Fatalf("pending: %v", pend)
	}
	var fee map[string]any
	_, fee = h.do("GET", "/api/transactions/"+txid, nil)
	if fee["fee"] != "-"+p["fee"].(string) || fee["confirmations"].(float64) != 0 {
		t.Fatalf("tx detail fee %v vs prepared %v", fee["fee"], p["fee"])
	}
	if err := rpc.Call(ctx, "generatetoaddress", []any{1, addr3}, &hashes); err != nil {
		t.Fatal(err)
	}
	_, d := h.do("GET", "/api/transactions/"+txid, nil)
	if d["confirmations"].(float64) != 1 || len(d["details"].([]any)) < 2 {
		t.Fatalf("detail: %v", d)
	}
	_, list := h.do("GET", "/api/addresses", nil)
	found := map[string]map[string]any{}
	for _, it := range list["addresses"].([]any) {
		m := it.(map[string]any)
		found[m["address"].(string)] = m
	}
	if found[addr2] == nil || found[addr2]["balance"] != "12.50000000" || found[addr2]["label"] != "Friend" || found[addr3] == nil {
		t.Fatalf("addresses: %v", list)
	}
	_, qr := h.do("GET", "/api/qr?"+url.Values{"address": {addr2}, "amount": {"1.5"}}.Encode(), nil)
	if !strings.HasPrefix(qr["svg"].(string), "<svg") {
		t.Fatal("qr")
	}
	_, txs := h.do("GET", "/api/transactions?count=5", nil)
	if txs["more"] != true || len(txs["items"].([]any)) != 5 {
		t.Fatalf("paging: %v", txs["more"])
	}

	shots := os.Getenv("VEIN_WALLET_SHOTS")
	if shots != "" {
		screenshots(t, s, shots, "", []string{"overview", "send", "receive", "transactions", "security", "mining"})
		screenshots(t, s, shots, "fr", []string{"overview", "receive"})
	}

	// ---- security
	pass := "e2e passphrase one"
	if code, m := h.do("POST", "/api/security/encrypt", map[string]any{"passphrase": pass}); code != 200 {
		t.Fatalf("encrypt: %d %v", code, m)
	}
	_, st = h.do("GET", "/api/state", nil)
	if w := st["wallet"].(map[string]any); w["encrypted"] != true || w["locked"] != true {
		t.Fatalf("after encrypt: %v", w)
	}
	_, p = h.do("POST", "/api/send/prepare", map[string]any{"address": addr2, "amount": "1"})
	if p["needs_unlock"] != true {
		t.Fatalf("needs_unlock: %v", p)
	}
	if code, m := h.do("POST", "/api/send/confirm", map[string]any{"id": p["id"]}); code != 400 || errCodeOf(m) != "wallet_locked" {
		t.Fatalf("locked send: %d %v", code, m)
	}
	_, p = h.do("POST", "/api/send/prepare", map[string]any{"address": addr2, "amount": "1"})
	if code, m := h.do("POST", "/api/send/confirm", map[string]any{"id": p["id"], "passphrase": pass}); code != 200 {
		t.Fatalf("send with passphrase: %d %v", code, m)
	}
	_, st = h.do("GET", "/api/state", nil)
	if st["wallet"].(map[string]any)["locked"] != true {
		t.Fatal("wallet not relocked after a one-payment unlock")
	}
	if code, m := h.do("POST", "/api/security/unlock", map[string]any{"passphrase": "wrong passphrase", "timeout": 60}); code != 400 || errCodeOf(m) != "wrong_passphrase" {
		t.Fatalf("wrong unlock: %d %v", code, m)
	}
	if code, _ := h.do("POST", "/api/security/unlock", map[string]any{"passphrase": pass, "timeout": 60}); code != 200 {
		t.Fatal("unlock")
	}
	_, st = h.do("GET", "/api/state", nil)
	if w := st["wallet"].(map[string]any); w["locked"] != false || w["unlocked_until"].(float64) < float64(time.Now().Unix()+30) {
		t.Fatalf("after unlock: %v", w)
	}
	if code, _ := h.do("POST", "/api/security/lock", nil); code != 200 {
		t.Fatal("lock")
	}
	pass2 := "e2e passphrase two"
	if code, m := h.do("POST", "/api/security/change", map[string]any{"old": pass, "new": pass2}); code != 200 {
		t.Fatalf("change: %d %v", code, m)
	}
	if code, _ := h.do("POST", "/api/security/unlock", map[string]any{"passphrase": pass2, "timeout": 30}); code != 200 {
		t.Fatal("unlock with the new passphrase")
	}
	bdir := filepath.Join(base, "backup")
	os.RemoveAll(bdir)
	os.MkdirAll(bdir, 0o700)
	bfile := filepath.Join(bdir, "veinium-wallet-e2e.dat")
	if code, m := h.do("POST", "/api/security/backup", map[string]any{"path": bfile}); code != 200 {
		t.Fatalf("backup: %d %v", code, m)
	}
	if st, err := os.Stat(bfile); err != nil || st.Size() == 0 {
		t.Fatalf("backup file: %v", err)
	}
	if code, m := h.do("POST", "/api/security/backup", map[string]any{"path": bfile}); code != 400 || errCodeOf(m) != "file_exists" {
		t.Fatalf("backup exists: %d %v", code, m)
	}
	if shots != "" {
		h.do("POST", "/api/security/lock", nil)
		screenshots(t, s, shots, "", []string{"security"}, "security-encrypted")
	}

	// ---- quit: the node started by the wallet is stopped
	if code, _ := h.do("POST", "/api/quit", nil); code != 200 {
		t.Fatal("quit")
	}
	<-s.Done()
	if err := mgr.Stop(rpc, 60*time.Second); err != nil {
		t.Fatal(err)
	}
	if st := mgr.Status(); st.Running {
		t.Fatal("node still running")
	}
	var n int64
	if err := rpc.Call(context.Background(), "getblockcount", nil, &n); err == nil {
		t.Fatal("node still answers after stop")
	}
	raw, _ := json.Marshal(mgr.Status())
	t.Logf("node stopped: %s", raw)
}

func waitFor(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func findBrowser() string {
	for _, p := range []string{
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		"/usr/bin/google-chrome", "/usr/bin/chromium",
	} {
		if fileExists(p) {
			return p
		}
	}
	return ""
}

// screenshots opens each page with a fresh one-time launch link in headless Chrome/Edge (one process at a time,
// own temporary profile) and saves <dir>/<page>[-lang].png.
func screenshots(t *testing.T, s *Server, dir, lang string, pages []string, names ...string) {
	t.Helper()
	bin := findBrowser()
	if bin == "" {
		t.Log("no Chrome/Edge: screenshots skipped")
		return
	}
	os.MkdirAll(dir, 0o755)
	for i, p := range pages {
		name := p
		if i < len(names) {
			name = names[i]
		}
		if lang != "" {
			name += "-" + lang
		}
		u := s.LaunchURL(p)
		l := lang
		if l == "" {
			l = "en"
		}
		u = strings.Replace(u, "/?k=", "/?lang="+l+"&k=", 1)
		out := filepath.Join(dir, name+".png")
		prof := t.TempDir()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		cmd := exec.CommandContext(ctx, bin, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
			"--no-default-browser-check", "--disable-extensions", "--force-device-scale-factor=1", "--window-size=1440,1000",
			"--virtual-time-budget=6000", "--user-data-dir="+prof, "--screenshot="+out, u)
		b, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Logf("screenshot %s: %v %s", name, err, tail(string(b), 400))
			continue
		}
		t.Logf("screenshot %s", out)
	}
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
