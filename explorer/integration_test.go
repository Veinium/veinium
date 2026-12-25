//go:build integration

// End-to-end test: builds the node (cmd/veiniumd, or cmd/veind before the rename) and cmd/veinium-explorer,
// starts ONE regtest node on 127.0.0.1 (GOMEMLIMIT 300 MiB), mines blocks on the three algos with
// generatetoaddress (kawpow = merged-mined with a fake "REGT" parent), sends a payment, runs the explorer binary,
// checks its pages and API, then restarts the explorer to check the index survives. Only the processes it
// started are stopped (by PID).
//
//	GOMAXPROCS=4 GOMEMLIMIT=1500MiB GOFLAGS=-p=1 go test -tags integration -v -timeout 20m ./explorer/
package explorer_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Veinium/veinium/explorer"
)

func repoRoot() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Clean(filepath.Join(filepath.Dir(f), ".."))
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func exe(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

func goBuild(t *testing.T, pkg, out string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = repoRoot()
	cmd.Env = append(os.Environ(), "GOFLAGS=-p=1", "GOMAXPROCS=4", "GOMEMLIMIT=1500MiB")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, b)
	}
}

type proc struct {
	cmd *exec.Cmd
	log *bytes.Buffer
}

func start(t *testing.T, bin string, env []string, args ...string) *proc {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	cmd.Env = append(os.Environ(), env...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Logf("started %s pid %d", filepath.Base(bin), cmd.Process.Pid)
	p := &proc{cmd: cmd, log: &buf}
	t.Cleanup(func() { p.kill(t) })
	return p
}

// kill stops our own child process immediately (by PID) and reaps it.
func (p *proc) kill(t *testing.T) {
	if p.cmd.ProcessState == nil {
		_ = p.cmd.Process.Kill()
	}
	p.stop(t)
}

func (p *proc) stop(t *testing.T) {
	if p.cmd.ProcessState != nil {
		return
	}
	done := make(chan struct{})
	go func() { p.cmd.Wait(); close(done) }()
	select {
	case <-done:
		return
	case <-time.After(10 * time.Second):
	}
	t.Logf("killing pid %d", p.cmd.Process.Pid)
	_ = p.cmd.Process.Kill() // only our own PID
	<-done
}

func httpGet(t *testing.T, url string) (int, string) {
	t.Helper()
	c := &http.Client{Timeout: 20 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func mustHave(t *testing.T, what, body string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !strings.Contains(body, s) {
			t.Errorf("%s: missing %q", what, s)
		}
	}
}

func TestEndToEnd(t *testing.T) {
	root := repoRoot()
	tmp := t.TempDir()
	nodePkg := ""
	for _, name := range []string{"veiniumd", "veind"} {
		if _, err := os.Stat(filepath.Join(root, "cmd", name, "main.go")); err == nil {
			nodePkg = "./cmd/" + name
			break
		}
	}
	if nodePkg == "" {
		t.Fatal("no node command (cmd/veiniumd or cmd/veind)")
	}
	nodeBin := filepath.Join(tmp, exe("node"))
	explBin := filepath.Join(tmp, exe("veinium-explorer"))
	goBuild(t, nodePkg, nodeBin) // one build at a time
	goBuild(t, "./cmd/veinium-explorer", explBin)
	t.Logf("node package %s", nodePkg)

	rpcPort, p2pPort, httpPort := freePort(t), freePort(t), freePort(t)
	node := start(t, nodeBin, []string{"GOMEMLIMIT=300MiB", "GOMAXPROCS=2"}, "-regtest", "-datadir", filepath.Join(tmp, "node"),
		"-port", fmt.Sprint(p2pPort), "-bind", "127.0.0.1", "-listen=false", "-rpcbind", "127.0.0.1",
		"-rpcport", fmt.Sprint(rpcPort), "-rpcuser", "e2e", "-rpcpassword", "e2e-pass")
	rpc := explorer.NewClient(fmt.Sprintf("http://127.0.0.1:%d/", rpcPort), "e2e", "e2e-pass", "", 5*time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	call := func(method string, out any, params ...any) {
		t.Helper()
		if err := rpc.Call(ctx, method, params, out); err != nil {
			t.Fatalf("%s: %v\nnode log:\n%s", method, err, tail(node.log.String()))
		}
	}
	defer func() {
		_ = rpc.Call(context.Background(), "stop", nil, nil)
		node.stop(t)
	}()
	var h int64
	for i := 0; ; i++ {
		if err := rpc.Call(ctx, "getblockcount", nil, &h); err == nil {
			break
		}
		if i > 120 {
			t.Fatalf("node did not start:\n%s", tail(node.log.String()))
		}
		time.Sleep(500 * time.Millisecond)
	}

	var addr, addr2 string
	call("getnewaddress", &addr)
	call("getnewaddress", &addr2)
	var hashes []string
	gen := func(n int, algo ...any) {
		t.Helper()
		params := []any{n, addr}
		params = append(params, algo...)
		var hs []string
		if err := rpc.Call(ctx, "generatetoaddress", params, &hs); err != nil {
			t.Fatalf("generatetoaddress %v: %v\n%s", params, err, tail(node.log.String()))
		}
		hashes = append(hashes, hs...)
	}
	// ASIC blocks (default rotation sha256d/scrypt), GPU kawpow blocks spread out (merged-mined, tag REGT),
	// one merged-mined scrypt block, enough depth for coinbase maturity (100) and multi-hardware finality.
	t0 := time.Now()
	gen(20)
	gen(1, "kawpow")
	gen(30)
	gen(1, "kawpow")
	gen(1, "scrypt", true)
	gen(50)
	gen(1, "kawpow")
	gen(4)
	gen(1, "kawpow")
	gen(12)
	t.Logf("mined %d blocks in %v", len(hashes), time.Since(t0).Round(time.Millisecond))

	var txid string
	call("sendtoaddress", &txid, addr2, 12.5)
	gen(1)
	var tip int64
	call("getblockcount", &tip)

	expl := start(t, explBin, nil, "-rpc", fmt.Sprintf("http://127.0.0.1:%d/", rpcPort), "-rpcuser", "e2e", "-rpcpassword", "e2e-pass",
		"-listen", fmt.Sprintf("127.0.0.1:%d", httpPort), "-datadir", filepath.Join(tmp, "explorer"), "-poll", "300ms")
	base := fmt.Sprintf("http://127.0.0.1:%d", httpPort)
	waitSynced := func(want int64) map[string]any {
		t.Helper()
		var st map[string]any
		for i := 0; i < 240; i++ {
			c := &http.Client{Timeout: 5 * time.Second}
			if resp, err := c.Get(base + "/api/status"); err == nil {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if json.Unmarshal(b, &st) == nil {
					if s, ok := st["sync"].(map[string]any); ok && int64(s["indexheight"].(float64)) == want {
						return st
					}
				}
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatalf("explorer did not reach height %d:\n%s", want, tail(expl.log.String()))
		return nil
	}
	st := waitSynced(tip)

	// ---- API
	algos := st["algos"].(map[string]any)
	for _, a := range []string{"sha256d", "scrypt", "kawpow"} {
		row, ok := algos[a].(map[string]any)
		if !ok || row["rewardsat"].(float64) <= 0 || row["difficulty"].(float64) <= 0 {
			t.Errorf("status algo %s: %v", a, algos[a])
		}
	}
	if k := algos["kawpow"].(map[string]any); k["blocks_window"].(float64) != 4 || k["multiplier"].(float64) <= 1 {
		t.Errorf("kawpow under-represented: expected 4 blocks and a reward multiplier > 1, got %v", k)
	}
	fin := st["finality"].(map[string]any)
	lf, _ := fin["lastfinal"].(map[string]any)
	if lf == nil || lf["height"].(float64) <= 0 {
		t.Errorf("no multi-hardware finality reached: %v", fin)
	}
	var wi struct {
		Balance  float64 `json:"balance"`
		Immature float64 `json:"immature_balance"`
	}
	call("getwalletinfo", &wi)
	// Every coin is ours except the 3 % development fund outputs (SPEC §6.1), which the explorer totals.
	var sup struct {
		DevFundSat int64 `json:"devfundsat"`
	}
	_, supJSON := httpGet(t, base+"/api/supply")
	if err := json.Unmarshal([]byte(supJSON), &sup); err != nil || sup.DevFundSat <= 0 {
		t.Errorf("api/supply devfund: %v %s", err, supJSON)
	}
	_, supTxt := httpGet(t, base+"/api/supply/circulating")
	wantSup := explorer.FormatVNMPlain(explorer.Sat(wi.Balance) + explorer.Sat(wi.Immature) + sup.DevFundSat)
	if supTxt != wantSup {
		t.Errorf("circulating supply %s, wallet total + development fund %s", supTxt, wantSup)
	}
	code, body := httpGet(t, base+"/api/address/"+addr2)
	if code != 200 || !strings.Contains(body, `"balance": "12.50000000"`) {
		t.Errorf("address2 API %d: %s", code, body)
	}
	code, body = httpGet(t, base+"/api/tx/"+txid)
	if code != 200 || !strings.Contains(body, addr2) || !strings.Contains(body, `"confirmations": 1`) {
		t.Errorf("tx API %d: %s", code, body)
	}
	code, body = httpGet(t, base+"/api/block/"+fmt.Sprint(tip))
	if code != 200 || !strings.Contains(body, txid) {
		t.Errorf("block API %d: %.300s", code, body)
	}
	code, body = httpGet(t, base+"/api/parents")
	if code != 200 || !strings.Contains(body, `"tag": "REGT"`) {
		t.Errorf("parents API %d: %.300s", code, body)
	}

	// ---- pages
	code, body = httpGet(t, base+"/")
	if code != 200 {
		t.Fatalf("home %d", code)
	}
	mustHave(t, "home", body, "badge algo-sha256d", "badge algo-scrypt", "badge algo-kawpow", "REGT", "Multi-hardware finality",
		"Circulating supply", "regtest", "Algorithm rotation")
	kawH := int64(-1)
	var blocks []map[string]any
	_, bl := httpGet(t, base+"/api/blocks?limit=30")
	json.Unmarshal([]byte(bl), &blocks)
	for _, b := range blocks {
		if b["algo"] == "kawpow" {
			kawH = int64(b["height"].(float64))
			break
		}
	}
	if kawH < 0 {
		t.Fatal("no kawpow block in the last 30")
	}
	code, body = httpGet(t, base+"/block/"+fmt.Sprint(kawH))
	if code != 200 {
		t.Fatalf("kawpow block page %d", code)
	}
	mustHave(t, "kawpow block", body, "kawpow", "merged-mined (AuxPoW)", "REGT", "GPU", "Auto-balancing")
	code, body = httpGet(t, base+"/tx/"+txid)
	mustHave(t, "tx page", body, addr2, "12.50", "1 confirmation")
	code, body = httpGet(t, base+"/address/"+addr2)
	mustHave(t, "address page", body, `id="balance">12.50 VNM`, "/qr/"+addr2, txid[:10])
	code, body = httpGet(t, base+"/qr/"+addr2)
	if code != 200 || !strings.HasPrefix(body, "<svg") {
		t.Errorf("qr %d", code)
	}
	code, body = httpGet(t, base+"/parents")
	mustHave(t, "parents page", body, "REGT", "No parent-chain reorganization observed")
	code, body = httpGet(t, base+"/network")
	mustHave(t, "network page", body, "Peers", "Mempool", addr)
	for _, q := range []string{fmt.Sprint(kawH), hashes[3], txid, addr2} {
		c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Get(base + "/search?q=" + q)
		if err != nil || resp.StatusCode != http.StatusSeeOther {
			t.Errorf("search %s: %v %v", q, err, resp)
		} else {
			resp.Body.Close()
		}
	}
	if code, _ := httpGet(t, base+"/block/zz"); code != 400 {
		t.Errorf("bad block id: %d", code)
	}

	// ---- restart: the index is reloaded from disk and catches up with new blocks
	expl.kill(t) // our own explorer PID (on Windows there is no SIGINT for child processes)
	gen(3)
	tip += 3
	expl2 := start(t, explBin, nil, "-rpc", fmt.Sprintf("http://127.0.0.1:%d/", rpcPort), "-rpcuser", "e2e", "-rpcpassword", "e2e-pass",
		"-listen", fmt.Sprintf("127.0.0.1:%d", httpPort), "-datadir", filepath.Join(tmp, "explorer"), "-poll", "300ms")
	expl = expl2
	waitSynced(tip)
	if !strings.Contains(expl2.log.String(), fmt.Sprintf("opened at height %d", tip-3)) {
		t.Errorf("index not reloaded from disk:\n%s", tail(expl2.log.String()))
	}
	_, body = httpGet(t, base+"/api/address/"+addr2)
	if !strings.Contains(body, `"balance": "12.50000000"`) {
		t.Errorf("address2 after restart: %s", body)
	}
	t.Logf("explorer log:\n%s", tail(expl2.log.String()))
}

func tail(s string) string {
	if len(s) > 3000 {
		return s[len(s)-3000:]
	}
	return s
}
