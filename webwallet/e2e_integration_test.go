//go:build integration

// End-to-end test of the user wallet against a real regtest node:
//
//	recovery phrase -> BIP44 address (walletcore, the code compiled to wasm) -> mine to it -> coinbase matures ->
//	UTXOs through the PWA server's /api proxy -> explorer -> build + sign in walletcore -> broadcast through the
//	proxy -> mine -> confirmed; then a "send max" spending every coin, and a double-spend that must be refused.
//
// It builds cmd/veiniumd (or cmd/veind), cmd/veinium-explorer and cmd/veinium-webwallet (wasm must have been built
// with `go run ./webwallet/build`), starts one regtest node bound to 127.0.0.1 (GOMEMLIMIT 300 MiB) and stops only
// the processes it started.
//
//	GOMAXPROCS=4 GOMEMLIMIT=1500MiB GOFLAGS=-p=1 go test -tags integration -v -timeout 20m -run TestWalletE2E ./webwallet/
//
// Browser tests: with VNM_WEBWALLET_HOLD=<file> the stack stays up after the test; <file> receives the PWA URL,
// a block is mined every 4 s, an address written to <file>.fund is paid 25 VNM, and creating <file>.stop (or 15
// minutes) ends it.
package webwallet_test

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
	"github.com/Veinium/veinium/hd"
	"github.com/Veinium/veinium/webwallet/walletcore"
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
	t.Cleanup(func() { p.stop(t, true) })
	return p
}

// stop waits for our own child process (by PID), killing it when asked or after 10 s.
func (p *proc) stop(t *testing.T, kill bool) {
	if p.cmd.ProcessState != nil {
		return
	}
	if kill {
		_ = p.cmd.Process.Kill()
	}
	done := make(chan struct{})
	go func() { p.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = p.cmd.Process.Kill()
		<-done
	}
}

func tail(s string) string {
	if len(s) > 3000 {
		return s[len(s)-3000:]
	}
	return s
}

// api calls the PWA server's proxy exactly like the browser does (same-origin POSTs carry Origin).
type api struct {
	t    *testing.T
	base string
	net  string
}

func (a api) do(method, path string, in, out any) (int, string) {
	a.t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, a.base+"/api/"+a.net+path, body)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", a.base)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode == 200 {
		if err := json.Unmarshal(b, out); err != nil {
			a.t.Fatalf("%s %s: %v\n%s", method, path, err, b)
		}
	}
	return resp.StatusCode, string(b)
}

type syncAddr struct {
	Address string `json:"address"`
	Tip     int64  `json:"tip"`
	UTXOs   []struct {
		TxID          string `json:"txid"`
		Vout          uint32 `json:"vout"`
		Value         int64  `json:"value"`
		Height        int64  `json:"height"`
		Confirmations int64  `json:"confirmations"`
		Coinbase      bool   `json:"coinbase"`
	} `json:"utxos"`
	Confirmed int64 `json:"confirmed"`
	Immature  int64 `json:"immature"`
	PendingIn int64 `json:"pending_in"`
	History   []struct {
		TxID   string `json:"txid"`
		Height int64  `json:"height"`
		Delta  int64  `json:"delta"`
	} `json:"history"`
}

func TestWalletE2E(t *testing.T) {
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
		t.Fatal("no node command")
	}
	if _, err := os.Stat(filepath.Join(root, "webwallet", "static", "wallet.wasm")); err != nil {
		t.Fatal("build the signing engine first: go run ./webwallet/build")
	}
	nodeBin, explBin, wwBin := filepath.Join(tmp, exe("node")), filepath.Join(tmp, exe("veinium-explorer")), filepath.Join(tmp, exe("veinium-webwallet"))
	goBuild(t, nodePkg, nodeBin) // one build at a time
	goBuild(t, "./cmd/veinium-explorer", explBin)
	goBuild(t, "./cmd/veinium-webwallet", wwBin)

	rpcPort, p2pPort, explPort, wwPort := freePort(t), freePort(t), freePort(t), freePort(t)
	node := start(t, nodeBin, []string{"GOMEMLIMIT=300MiB", "GOMAXPROCS=2"}, "-regtest", "-datadir", filepath.Join(tmp, "node"),
		"-port", fmt.Sprint(p2pPort), "-bind", "127.0.0.1", "-listen=false", "-rpcbind", "127.0.0.1",
		"-rpcport", fmt.Sprint(rpcPort), "-rpcuser", "e2e", "-rpcpassword", "e2e-pass")
	rpc := explorer.NewClient(fmt.Sprintf("http://127.0.0.1:%d/", rpcPort), "e2e", "e2e-pass", "", 5*time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Minute)
	defer cancel()
	call := func(method string, out any, params ...any) {
		t.Helper()
		if err := rpc.Call(ctx, method, params, out); err != nil {
			t.Fatalf("%s: %v\nnode log:\n%s", method, err, tail(node.log.String()))
		}
	}
	defer func() {
		_ = rpc.Call(context.Background(), "stop", nil, nil)
		node.stop(t, false)
	}()
	for i := 0; ; i++ {
		var h int64
		if err := rpc.Call(ctx, "getblockcount", nil, &h); err == nil {
			break
		}
		if i > 120 {
			t.Fatalf("node did not start:\n%s", tail(node.log.String()))
		}
		time.Sleep(500 * time.Millisecond)
	}

	// ---- the user's wallet: a fresh 12-word phrase, BIP44 regtest account (coin type 1)
	mnemonic, err := walletcore.NewMnemonic(12)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := walletcore.Open(mnemonic, "", "regtest", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	recv, _ := sess.Addresses(hd.External, 0, 3)
	change, _ := sess.Addresses(hd.Internal, 0, 2)
	t.Logf("account %s, receive/0 %s, change/0 %s", sess.Info().AccountPath, recv[0].Address, change[0].Address)
	if recv[0].Path != "m/44'/1'/0'/0/0" {
		t.Fatalf("path %s", recv[0].Path)
	}
	var nodeAddr string
	call("getnewaddress", &nodeAddr)

	// ---- mine to the derived address: 110 blocks, so the first 11 coinbases are mature and 99 are not
	t0 := time.Now()
	var hs []string
	call("generatetoaddress", &hs, 110, recv[0].Address)
	t.Logf("mined %d blocks to the wallet in %v", len(hs), time.Since(t0).Round(time.Millisecond))
	var tip int64
	call("getblockcount", &tip)

	expl := start(t, explBin, nil, "-rpc", fmt.Sprintf("http://127.0.0.1:%d/", rpcPort), "-rpcuser", "e2e", "-rpcpassword", "e2e-pass",
		"-listen", fmt.Sprintf("127.0.0.1:%d", explPort), "-datadir", filepath.Join(tmp, "explorer"), "-poll", "300ms",
		"-broadcastrate", "5", "-broadcastburst", "20")
	ww := start(t, wwBin, nil, "-listen", fmt.Sprintf("127.0.0.1:%d", wwPort),
		"-regtest", fmt.Sprintf("http://127.0.0.1:%d", explPort), "-regtest-public", fmt.Sprintf("http://127.0.0.1:%d", explPort), "-default", "regtest")
	base := fmt.Sprintf("http://127.0.0.1:%d", wwPort)
	A := api{t, base, "regtest"}

	waitSynced := func(want int64) {
		t.Helper()
		for i := 0; i < 240; i++ {
			var st struct {
				Sync struct {
					IndexHeight int64 `json:"indexheight"`
				} `json:"sync"`
			}
			if req, err := http.Get(base + "/api/regtest/status"); err == nil {
				b, _ := io.ReadAll(req.Body)
				req.Body.Close()
				if json.Unmarshal(b, &st) == nil && st.Sync.IndexHeight == want {
					return
				}
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatalf("explorer did not reach %d\nexplorer:\n%s\nwebwallet:\n%s", want, tail(expl.log.String()), tail(ww.log.String()))
	}
	waitSynced(tip)

	// the PWA shell and its config come from the same server

	resp, err := http.Get(base + "/config.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Default  string `json:"default"`
		Networks map[string]struct {
			API  string `json:"api"`
			Open bool   `json:"open"`
		} `json:"networks"`
	}
	json.NewDecoder(resp.Body).Decode(&cfg)
	resp.Body.Close()
	if cfg.Default != "regtest" || !cfg.Networks["regtest"].Open || cfg.Networks["regtest"].API != "/api/regtest" {
		t.Fatalf("config %+v", cfg)
	}

	// sync returns what the browser turns into walletcore UTXOs
	all := append(append([]walletcore.Address{}, recv...), change...)
	syncWallet := func() ([]walletcore.UTXO, []syncAddr) {
		t.Helper()
		var addrs []string
		for _, a := range all {
			addrs = append(addrs, a.Address)
		}
		var res struct {
			Tip       int64      `json:"tip"`
			Maturity  int        `json:"maturity"`
			Addresses []syncAddr `json:"addresses"`
		}
		if code, body := A.do("POST", "/wallet/sync", map[string]any{"addresses": addrs}, &res); code != 200 {
			t.Fatalf("sync %d %s", code, body)
		}
		out := res.Addresses
		var us []walletcore.UTXO
		for i, sa := range out {
			if sa.Address != all[i].Address {
				t.Fatalf("sync order")
			}
			for _, u := range sa.UTXOs {
				us = append(us, walletcore.UTXO{TxID: u.TxID, Vout: u.Vout, Value: u.Value, Address: sa.Address, Chain: all[i].Chain,
					Index: all[i].Index, Height: u.Height, Confirmations: u.Confirmations, Coinbase: u.Coinbase})
			}
		}
		return us, out
	}
	maturity := sess.Info().Maturity
	us, _ := syncWallet()
	conf, pend, imm := walletcore.Balances(us, maturity)
	t.Logf("after mining: %d utxos, confirmed %s, pending %s, immature %s VNM", len(us), walletcore.FormatAmount(conf),
		walletcore.FormatAmount(pend), walletcore.FormatAmount(imm))
	if len(us) != 110 || conf <= 0 || imm <= 0 || pend != 0 {
		t.Fatalf("unexpected balances")
	}
	var fee struct {
		FeeRate  int64 `json:"feerate"`
		MinRelay int64 `json:"minrelay"`
	}
	if code, body := A.do("GET", "/fee", nil, &fee); code != 200 || fee.FeeRate < fee.MinRelay || fee.MinRelay <= 0 {
		t.Fatalf("fee %d %s", code, body)
	}

	// ---- send 12.5 VNM to receive/1 and 3 VNM to the node, change to change/0
	signed, err := sess.BuildAndSign(walletcore.SendRequest{UTXOs: us, FeeRate: fee.FeeRate,
		Outputs:       []walletcore.Output{{Address: recv[1].Address, Value: 1_250_000_000}, {Address: nodeAddr, Value: 300_000_000}},
		ChangeAddress: change[0].Address, ChangeIndex: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("signed %s: %d inputs, %d bytes, fee %d sat (%d sat/kB), change %d", signed.TxID, signed.Inputs, signed.Size,
		signed.Fee, signed.FeeRate, signed.Change)
	var bres struct {
		TxID string `json:"txid"`
	}
	if code, body := A.do("POST", "/tx/broadcast", map[string]string{"hex": signed.Hex}, &bres); code != 200 || bres.TxID != signed.TxID {
		t.Fatalf("broadcast %d %s\nexplorer:\n%s", code, body, tail(expl.log.String()))
	}
	// pending is visible before the block
	_, out := syncWallet()
	if out[1].PendingIn != 1_250_000_000 || len(out[1].History) == 0 || out[1].History[0].Height != -1 {
		t.Fatalf("pending receive not visible: %+v", out[1])
	}
	// a conflicting spend of the same coins is refused with a clear message
	dbl, err := sess.BuildAndSign(walletcore.SendRequest{UTXOs: us, FeeRate: fee.FeeRate * 3,
		Outputs: []walletcore.Output{{Address: nodeAddr, Value: 1_250_000_000}}, ChangeAddress: change[0].Address})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := A.do("POST", "/tx/broadcast", map[string]string{"hex": dbl.Hex}, nil); code != 422 || !strings.Contains(body, "rejected by the node") {
		t.Fatalf("double spend: %d %s", code, body)
	}
	t.Logf("double spend refused: OK")

	call("generatetoaddress", &hs, 1, nodeAddr)
	tip++
	waitSynced(tip)
	var vtx struct {
		Confirmations int64 `json:"confirmations"`
	}
	call("getrawtransaction", &vtx, signed.TxID, 1)
	if vtx.Confirmations != 1 {
		t.Fatalf("tx confirmations %d", vtx.Confirmations)
	}
	us, out = syncWallet()
	if out[1].Confirmed != 1_250_000_000 || out[3].Confirmed != signed.Change {
		t.Fatalf("after confirmation: receive/1 %d, change/0 %d (want %d)", out[1].Confirmed, out[3].Confirmed, signed.Change)
	}
	t.Logf("payment confirmed: receive/1 holds 12.5 VNM, change/0 holds %s VNM", walletcore.FormatAmount(signed.Change))

	// ---- send max: every spendable coin to the node
	max := walletcore.MaxSendable(us, fee.FeeRate, maturity)
	sm, err := sess.BuildAndSign(walletcore.SendRequest{UTXOs: us, FeeRate: fee.FeeRate, SendMax: true,
		Outputs: []walletcore.Output{{Address: nodeAddr, Value: max}}, ChangeAddress: change[1].Address, ChangeIndex: 1})
	if err != nil {
		t.Fatal(err)
	}
	if sm.Amount != max || sm.Change != 0 {
		t.Fatalf("send max amount %d (max %d) change %d", sm.Amount, max, sm.Change)
	}
	if code, body := A.do("POST", "/tx/broadcast", map[string]string{"hex": sm.Hex}, nil); code != 200 {
		t.Fatalf("broadcast max %d %s", code, body)
	}
	call("generatetoaddress", &hs, 1, nodeAddr)
	tip++
	waitSynced(tip)
	us, _ = syncWallet()
	// every spent coin is gone; what is spendable now can only be coinbases that matured with the last two blocks
	spent := map[string]bool{}
	for _, s := range sm.Spent {
		spent[s] = true
	}
	for _, u := range us {
		if spent[fmt.Sprintf("%s:%d", u.TxID, u.Vout)] {
			t.Fatalf("spent coin still listed: %s:%d", u.TxID, u.Vout)
		}
		if walletcore.Spendable(u, maturity) && (!u.Coinbase || u.Confirmations > int64(maturity)+2) {
			t.Fatalf("send max left a spendable coin: %+v", u)
		}
	}
	t.Logf("send max: %d inputs, %s VNM, fee %d sat: OK", sm.Inputs, walletcore.FormatAmount(sm.Amount), sm.Fee)

	hold := os.Getenv("VNM_WEBWALLET_HOLD")
	if hold == "" {
		return
	}
	if err := os.WriteFile(hold, []byte(base), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("holding the stack at %s", base)
	deadline := time.Now().Add(15 * time.Minute)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(hold + ".stop"); err == nil {
			break
		}
		if b, err := os.ReadFile(hold + ".fund"); err == nil {
			a := strings.TrimSpace(string(b))
			var id string
			if err := rpc.Call(ctx, "sendtoaddress", []any{a, 25}, &id); err != nil {
				t.Logf("fund %s: %v", a, err)
			} else {
				t.Logf("funded %s: %s", a, id)
			}
			os.Remove(hold + ".fund")
		}
		var hs []string
		_ = rpc.Call(ctx, "generatetoaddress", []any{1, nodeAddr}, &hs)
		time.Sleep(4 * time.Second)
	}
}
