package walletui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type harness struct {
	t       *testing.T
	f       *fakeNode
	s       *Server
	base    string
	session string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	f := newFakeNode(t)
	s, err := New(Config{Network: "testnet", RPC: NewRPCClient(f.srv.URL, "u", "p", ""), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve()
	t.Cleanup(func() { s.Close() })
	h := &harness{t: t, f: f, s: s, base: s.Origin()}
	h.session = h.exchange(launchToken(t, s.LaunchURL("")))
	if h.session == "" {
		t.Fatal("no session")
	}
	return h
}

func launchToken(t *testing.T, u string) string {
	pu, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	return pu.Query().Get("k")
}

func (h *harness) exchange(k string) string {
	code, m := h.raw("POST", "/api/session", map[string]any{"launch": k}, map[string]string{"Origin": h.base})
	if code != 200 {
		return ""
	}
	return m["session"].(string)
}

// raw sends a request with exactly the given extra headers.
func (h *harness) raw(method, path string, body any, hdr map[string]string) (int, map[string]any) {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, h.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var m map[string]any
	json.Unmarshal(data, &m)
	if m == nil {
		m = map[string]any{"_body": string(data)}
	}
	m["_hdr"] = resp.Header
	return resp.StatusCode, m
}

// do sends an authenticated same-origin request (like the page does).
func (h *harness) do(method, path string, body any) (int, map[string]any) {
	h.t.Helper()
	hdr := map[string]string{sessionHeader: h.session}
	if method == "POST" {
		hdr["Origin"] = h.base
		if body == nil {
			body = map[string]any{}
		}
	}
	return h.raw(method, path, body, hdr)
}

func errCodeOf(m map[string]any) string {
	e, _ := m["error"].(map[string]any)
	if e == nil {
		return ""
	}
	return e["code"].(string)
}

func TestStaticAndSecurityHeaders(t *testing.T) {
	h := newHarness(t)
	code, m := h.raw("GET", "/", nil, nil)
	if code != 200 || !strings.Contains(m["_body"].(string), "Veinium Wallet") {
		t.Fatalf("index: %d", code)
	}
	hdr := m["_hdr"].(http.Header)
	for k, want := range map[string]string{"Content-Security-Policy": "default-src 'none'", "X-Frame-Options": "DENY",
		"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"} {
		if !strings.Contains(hdr.Get(k), want) {
			t.Errorf("%s = %q", k, hdr.Get(k))
		}
	}
	if strings.Contains(hdr.Get("Content-Security-Policy"), "unsafe") {
		t.Error("CSP must not allow unsafe-*")
	}
	for _, p := range []string{"/static/app.js", "/static/app.css", "/static/i18n.js", "/static/logo-96.png", "/static/favicon-32.png", "/static/guilloche.svg"} {
		if code, _ := h.raw("GET", p, nil, nil); code != 200 {
			t.Errorf("%s: %d", p, code)
		}
	}
	if code, _ := h.raw("POST", "/", map[string]any{}, map[string]string{"Origin": h.base}); code != http.StatusMethodNotAllowed {
		t.Errorf("POST / = %d", code)
	}
	if hdr.Get("Access-Control-Allow-Origin") != "" {
		t.Error("no CORS header may be sent")
	}
}

func TestSessionTokenRequired(t *testing.T) {
	h := newHarness(t)
	if code, m := h.raw("GET", "/api/state", nil, nil); code != 401 || errCodeOf(m) != "auth" {
		t.Fatalf("no token: %d %v", code, m)
	}
	if code, _ := h.raw("GET", "/api/state", nil, map[string]string{sessionHeader: strings.Repeat("0", 64)}); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	if code, _ := h.raw("GET", "/api/state", nil, map[string]string{sessionHeader: h.session[:10]}); code != 401 {
		t.Fatalf("short token: %d", code)
	}
	if code, _ := h.raw("GET", "/api/qr?address="+h.f.addr(1), nil, nil); code != 401 {
		t.Fatalf("qr without token: %d", code)
	}
	if code, _ := h.do("GET", "/api/state", nil); code != 200 {
		t.Fatalf("with token: %d", code)
	}
	if code, m := h.do("GET", "/api/nope", nil); code != 404 || errCodeOf(m) != "not_found" {
		t.Fatalf("unknown endpoint: %d", code)
	}
}

func TestLaunchTokenSingleUseAndExpiry(t *testing.T) {
	h := newHarness(t)
	k := launchToken(t, h.s.LaunchURL("send"))
	if s := h.exchange(k); s != h.session {
		t.Fatalf("second launch URL should give the same session")
	}
	if s := h.exchange(k); s != "" {
		t.Fatal("launch token reused")
	}
	if s := h.exchange(strings.Repeat("a", 64)); s != "" {
		t.Fatal("unknown launch token accepted")
	}
	if s := h.exchange(launchToken(t, h.s.LaunchURL(""))[:20]); s != "" {
		t.Fatal("truncated launch token accepted")
	}
	h.s.cfg.LaunchTTL = time.Millisecond
	k = launchToken(t, h.s.LaunchURL(""))
	time.Sleep(5 * time.Millisecond)
	if s := h.exchange(k); s != "" {
		t.Fatal("expired launch token accepted")
	}
	// session exchange also needs a same-origin POST
	if code, _ := h.raw("POST", "/api/session", map[string]any{"launch": launchToken(t, h.s.LaunchURL(""))}, nil); code != 403 {
		t.Fatalf("session exchange without Origin: %d", code)
	}
}

func TestHostAndOriginChecks(t *testing.T) {
	h := newHarness(t)
	auth := func(extra map[string]string) map[string]string {
		m := map[string]string{sessionHeader: h.session}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	// DNS rebinding: a foreign Host is refused even with the token, even for static files.
	if code, m := h.raw("GET", "/api/state", nil, auth(map[string]string{"Host": fmt.Sprintf("evil.example:%d", h.s.Port())})); code != 403 || errCodeOf(m) != "bad_host" {
		t.Fatalf("foreign host: %d %v", code, m)
	}
	if code, _ := h.raw("GET", "/", nil, map[string]string{"Host": "evil.example"}); code != 403 {
		t.Fatalf("foreign host static: %d", code)
	}
	if code, _ := h.raw("GET", "/api/state", nil, auth(map[string]string{"Host": fmt.Sprintf("localhost:%d", h.s.Port())})); code != 200 {
		t.Fatalf("localhost host: %d", code)
	}
	body := map[string]any{"label": "x"}
	cases := []struct {
		name string
		hdr  map[string]string
		want int
	}{
		{"foreign origin", map[string]string{"Origin": "http://evil.example"}, 403},
		{"other local port", map[string]string{"Origin": "http://127.0.0.1:1"}, 403},
		{"null origin", map[string]string{"Origin": "null"}, 403},
		{"missing origin", map[string]string{}, 403},
		{"cross-site fetch", map[string]string{"Origin": h.base, "Sec-Fetch-Site": "cross-site"}, 403},
		{"same-site fetch", map[string]string{"Origin": h.base, "Sec-Fetch-Site": "same-site"}, 403},
		{"form post", map[string]string{"Origin": h.base, "Content-Type": "application/x-www-form-urlencoded"}, 415},
	}
	for _, c := range cases {
		code, _ := h.raw("POST", "/api/addresses", body, auth(c.hdr))
		if code != c.want {
			t.Errorf("%s: %d, want %d", c.name, code, c.want)
		}
	}
	if h.f.called("getnewaddress") {
		t.Fatal("a refused request reached the node")
	}
	if code, _ := h.raw("GET", "/api/state", nil, auth(map[string]string{"Origin": "http://evil.example"})); code != 403 {
		t.Errorf("GET with foreign origin: %d", code)
	}
	if code, _ := h.raw("PUT", "/api/state", map[string]any{}, auth(map[string]string{"Origin": h.base})); code != 405 {
		t.Errorf("PUT: %d", code)
	}
	if code, _ := h.do("POST", "/api/addresses", map[string]any{"label": "ok"}); code != 200 {
		t.Errorf("same-origin POST: %d", code)
	}
}

func TestListenLoopbackOnly(t *testing.T) {
	if _, err := New(Config{RPC: NewRPCClient("http://127.0.0.1:1/", "u", "p", ""), Listen: "0.0.0.0:0"}); err == nil {
		t.Fatal("non-loopback listen accepted")
	}
}

func TestStateOverviewAndNodeDown(t *testing.T) {
	h := newHarness(t)
	code, st := h.do("GET", "/api/state", nil)
	if code != 200 || st["node_up"] != true || st["network"] != "testnet" || st["can_mine"] != true {
		t.Fatalf("state: %d %v", code, st)
	}
	w := st["wallet"].(map[string]any)
	if w["balance"] != "12.50000000" || w["immature"] != "50.00000000" || w["total"] != "62.50000000" {
		t.Fatalf("wallet state %v", w)
	}
	h.f.txs = append(h.f.txs, map[string]any{"txid": strings.Repeat("c", 64), "category": "receive", "amount": json.Number("1.5"),
		"confirmations": 3, "time": 1797000000, "address": h.f.addr(9)})
	code, ov := h.do("GET", "/api/overview", nil)
	if code != 200 || len(ov["algos"].([]any)) != 3 || len(ov["recent"].([]any)) != 1 {
		t.Fatalf("overview %d %v", code, ov)
	}
	a0 := ov["algos"].([]any)[0].(map[string]any)
	if a0["name"] != "sha256d" || a0["reward"] != "10.00000000" {
		t.Fatalf("algo %v", a0)
	}
	h.f.mu.Lock()
	h.f.down = true
	h.f.mu.Unlock()
	code, st = h.do("GET", "/api/state", nil)
	if code != 200 || st["node_up"] != false || st["node_error"] != "node_down" {
		t.Fatalf("node down state: %d %v", code, st)
	}
	if code, m := h.do("GET", "/api/overview", nil); code != 503 || errCodeOf(m) != "node_down" {
		t.Fatalf("node down overview: %d %v", code, m)
	}
	if code, m := h.do("POST", "/api/node/start", nil); code != 400 || errCodeOf(m) != "not_available" {
		t.Fatalf("node start without manager: %d %v", code, m)
	}
}

func TestWrongRPCCredentials(t *testing.T) {
	h := newHarness(t)
	h.f.mu.Lock()
	h.f.pass = "changed"
	h.f.mu.Unlock()
	if code, st := h.do("GET", "/api/state", nil); code != 200 || st["node_error"] != "node_auth" {
		t.Fatalf("%d %v", code, st)
	}
	if code, m := h.do("GET", "/api/mining", nil); code != 502 || errCodeOf(m) != "node_auth" {
		t.Fatalf("%d %v", code, m)
	}
}

func TestCookieReloadAfterNodeRestart(t *testing.T) {
	f := newFakeNode(t)
	dir := t.TempDir()
	write := func(p string) {
		os.WriteFile(filepath.Join(dir, ".cookie"), []byte("__cookie__:"+p), 0o600)
		f.mu.Lock()
		f.user, f.pass = "__cookie__", p
		f.mu.Unlock()
	}
	write("first")
	c := NewRPCClient(f.srv.URL, "", "", CookieFile(dir))
	var n int64
	if err := c.Call(t.Context(), "getblockcount", nil, &n); err != nil || n != 120 {
		t.Fatal(err, n)
	}
	write("second") // node restarted: new cookie
	if err := c.Call(t.Context(), "getblockcount", nil, &n); err != nil {
		t.Fatalf("cookie not reloaded: %v", err)
	}
	os.Remove(filepath.Join(dir, ".cookie"))
	c2 := NewRPCClient(f.srv.URL, "", "", CookieFile(dir))
	if err := c2.Call(t.Context(), "getblockcount", nil, &n); err == nil || !strings.Contains(err.Error(), "node unreachable") {
		t.Fatalf("missing cookie: %v", err)
	}
}

func TestSendFlow(t *testing.T) {
	h := newHarness(t)
	h.f.utxos = []map[string]any{{"address": h.f.addr(1), "amount": json.Number("10.00000000"), "spendable": true},
		{"address": h.f.addr(1), "amount": json.Number("2.50000000"), "spendable": true}}
	dest := "tDestinationAddr" + strings.Repeat("x", 19)
	prep := func(addr, amt string) (int, map[string]any) {
		return h.do("POST", "/api/send/prepare", map[string]any{"address": addr, "amount": amt})
	}
	if code, m := prep("nonsense", "1"); code != 400 || errCodeOf(m) != "invalid_address" {
		t.Fatalf("invalid address: %d %v", code, m)
	}
	for _, amt := range []string{"", "abc", "1.123456789", "-1", "1e5", "99999999999"} {
		if code, m := prep(dest, amt); code != 400 || errCodeOf(m) != "invalid_amount" {
			t.Errorf("amount %q: %d %v", amt, code, m)
		}
	}
	if code, m := prep(dest, "0.000001"); code != 400 || errCodeOf(m) != "amount_too_small" {
		t.Errorf("dust: %d %v", code, m)
	}
	if code, m := prep(dest, "12.5"); code != 400 || errCodeOf(m) != "insufficient_funds" {
		t.Errorf("insufficient (fee not covered): %d %v", code, m)
	}
	code, p := prep(dest, "1,23456789")
	if code != 200 || p["amount"] != "1.23456789" || p["fee"] != "0.00001000" || p["total"] != "1.23457789" || p["needs_unlock"] != false {
		t.Fatalf("prepare: %d %v", code, p)
	}
	if h.f.called("sendtoaddress") {
		t.Fatal("prepare must not send")
	}
	code, r := h.do("POST", "/api/send/confirm", map[string]any{"id": p["id"]})
	if code != 200 || len(r["txid"].(string)) != 64 {
		t.Fatalf("confirm: %d %v", code, r)
	}
	raw := h.f.raw["sendtoaddress"]
	if pstr(raw, 0) != dest || string(raw[1]) != "1.23456789" {
		t.Fatalf("sendtoaddress params %s", raw)
	}
	if code, m := h.do("POST", "/api/send/confirm", map[string]any{"id": p["id"]}); code != 400 || errCodeOf(m) != "confirmation_expired" {
		t.Fatalf("double confirm: %d %v", code, m)
	}
	// max = all coins minus the 2-input fee
	if code, m := h.do("GET", "/api/send/max", nil); code != 200 || m["amount"] != "12.49999000" {
		t.Fatalf("max: %d %v", code, m)
	}
	if code, m := h.do("GET", "/api/fee?amount=11", nil); code != 200 || m["estimate"] != "0.00001000" || m["insufficient"] != false || m["2"] != "0.00001000" {
		t.Fatalf("fee: %d %v", code, m)
	}
}

func TestSendLockedWalletUnlocksForOnePayment(t *testing.T) {
	h := newHarness(t)
	h.f.encrypted = true
	h.f.utxos = []map[string]any{{"address": h.f.addr(1), "amount": json.Number("5"), "spendable": true}}
	dest := "tDestinationAddr" + strings.Repeat("x", 19)
	_, p := h.do("POST", "/api/send/prepare", map[string]any{"address": dest, "amount": "1"})
	if p["needs_unlock"] != true {
		t.Fatalf("needs_unlock: %v", p)
	}
	// no passphrase: the node refuses (-13)
	if code, m := h.do("POST", "/api/send/confirm", map[string]any{"id": p["id"]}); code != 400 || errCodeOf(m) != "wallet_locked" {
		t.Fatalf("locked: %d %v", code, m)
	}
	_, p = h.do("POST", "/api/send/prepare", map[string]any{"address": dest, "amount": "1"})
	h.f.mu.Lock()
	h.f.calls = nil
	h.f.mu.Unlock()
	if code, m := h.do("POST", "/api/send/confirm", map[string]any{"id": p["id"], "passphrase": "wrong one"}); code != 400 || errCodeOf(m) != "wrong_passphrase" {
		t.Fatalf("wrong pass: %d %v", code, m)
	}
	if h.f.called("sendtoaddress") {
		t.Fatal("sent after a wrong passphrase")
	}
	// same confirmation, right passphrase: still valid
	if code, m := h.do("POST", "/api/send/confirm", map[string]any{"id": p["id"], "passphrase": "correct horse"}); code != 200 {
		t.Fatalf("send with pass: %d %v", code, m)
	}
	h.f.mu.Lock()
	unlocked := h.f.unlocked
	h.f.mu.Unlock()
	if unlocked != 0 || !h.f.called("walletlock") {
		t.Fatal("the wallet must be locked again after a one-payment unlock")
	}
}

func TestSecurityEndpoints(t *testing.T) {
	h := newHarness(t)
	if code, m := h.do("POST", "/api/security/encrypt", map[string]any{"passphrase": "short"}); code != 400 || errCodeOf(m) != "weak_passphrase" {
		t.Fatalf("weak: %d %v", code, m)
	}
	if code, m := h.do("POST", "/api/security/unlock", map[string]any{"passphrase": "whatever!", "timeout": 60}); code != 400 || errCodeOf(m) != "wrong_enc_state" {
		t.Fatalf("unlock unencrypted: %d %v", code, m)
	}
	if code, _ := h.do("POST", "/api/security/encrypt", map[string]any{"passphrase": "a long passphrase"}); code != 200 {
		t.Fatalf("encrypt: %d", code)
	}
	if code, m := h.do("POST", "/api/security/encrypt", map[string]any{"passphrase": "a long passphrase"}); code != 400 || errCodeOf(m) != "wrong_enc_state" {
		t.Fatalf("encrypt twice: %d %v", code, m)
	}
	_, st := h.do("GET", "/api/state", nil)
	if w := st["wallet"].(map[string]any); w["encrypted"] != true || w["locked"] != true {
		t.Fatalf("after encrypt: %v", w)
	}
	if code, m := h.do("POST", "/api/security/unlock", map[string]any{"passphrase": "nope nope", "timeout": 60}); code != 400 || errCodeOf(m) != "wrong_passphrase" || m["error"].(map[string]any)["rpccode"].(float64) != -14 {
		t.Fatalf("wrong pass: %d %v", code, m)
	}
	if code, m := h.do("POST", "/api/security/unlock", map[string]any{"passphrase": "a long passphrase", "timeout": 5}); code != 400 || errCodeOf(m) != "invalid_timeout" {
		t.Fatalf("timeout: %d %v", code, m)
	}
	if code, _ := h.do("POST", "/api/security/unlock", map[string]any{"passphrase": "a long passphrase", "timeout": 300}); code != 200 {
		t.Fatalf("unlock: %d", code)
	}
	if string(h.f.raw["walletpassphrase"][1]) != "300" {
		t.Fatalf("timeout param %s", h.f.raw["walletpassphrase"][1])
	}
	if code, _ := h.do("POST", "/api/security/lock", nil); code != 200 || h.f.unlocked != 0 {
		t.Fatal("lock")
	}
	if code, m := h.do("POST", "/api/security/change", map[string]any{"old": "bad bad bad", "new": "another long one"}); code != 400 || errCodeOf(m) != "wrong_passphrase" {
		t.Fatalf("change wrong: %d %v", code, m)
	}
	if code, m := h.do("POST", "/api/security/change", map[string]any{"old": "a long passphrase", "new": "short"}); code != 400 || errCodeOf(m) != "weak_passphrase" {
		t.Fatalf("change weak: %d %v", code, m)
	}
	if code, _ := h.do("POST", "/api/security/change", map[string]any{"old": "a long passphrase", "new": "another long one"}); code != 200 || h.f.passwd != "another long one" {
		t.Fatal("change")
	}
	// unknown JSON fields are refused (no silent typos on security forms)
	if code, m := h.do("POST", "/api/security/lock", map[string]any{"oops": 1}); code != 400 || errCodeOf(m) != "bad_request" {
		t.Fatalf("unknown field: %d %v", code, m)
	}
}

func TestBackupPaths(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	if code, m := h.do("POST", "/api/security/backup", map[string]any{"path": "relative\\wallet.dat"}); code != 400 || errCodeOf(m) != "bad_path" {
		t.Fatalf("relative: %d %v", code, m)
	}
	if code, m := h.do("POST", "/api/security/backup", map[string]any{"path": filepath.Join(dir, "missing", "w.dat")}); code != 400 || errCodeOf(m) != "bad_path" {
		t.Fatalf("missing folder: %d %v", code, m)
	}
	p := filepath.Join(dir, "w.dat")
	if code, m := h.do("POST", "/api/security/backup", map[string]any{"path": p}); code != 200 || m["path"] != p {
		t.Fatalf("backup: %d %v", code, m)
	}
	os.WriteFile(p, []byte("x"), 0o600)
	if code, m := h.do("POST", "/api/security/backup", map[string]any{"path": p}); code != 400 || errCodeOf(m) != "file_exists" {
		t.Fatalf("exists: %d %v", code, m)
	}
	if code, _ := h.do("POST", "/api/security/backup", map[string]any{"path": p, "overwrite": true}); code != 200 {
		t.Fatalf("overwrite: %d", code)
	}
	if code, m := h.do("POST", "/api/security/backup", map[string]any{"path": dir}); code != 200 || m["path"] != filepath.Join(dir, "wallet.dat") {
		t.Fatalf("dir: %d %v", code, m)
	}
	if len(h.f.backups) != 3 {
		t.Fatalf("backups %v", h.f.backups)
	}
}

func TestAddressesLabelsAndQR(t *testing.T) {
	h := newHarness(t)
	code, a := h.do("POST", "/api/addresses", map[string]any{"label": "  Savings "})
	if code != 200 || a["label"] != "Savings" {
		t.Fatalf("new: %d %v", code, a)
	}
	_, b := h.do("POST", "/api/addresses", map[string]any{"label": ""}) // unlabelled: remembered by the UI
	chg := h.f.addr(777)
	h.f.change[chg] = true
	h.f.utxos = []map[string]any{{"address": chg, "amount": json.Number("3")}, {"address": a["address"], "amount": json.Number("1.25")}}
	if code, m := h.do("POST", "/api/addresses", map[string]any{"label": strings.Repeat("é", 65)}); code != 400 || errCodeOf(m) != "label_too_long" {
		t.Fatalf("long label: %d %v", code, m)
	}
	if code, m := h.do("POST", "/api/addresses", map[string]any{"label": "bad\x07"}); code != 400 || errCodeOf(m) != "bad_label" {
		t.Fatalf("control char: %d %v", code, m)
	}
	_, list := h.do("GET", "/api/addresses", nil)
	items := list["addresses"].([]any)
	got := map[string]map[string]any{}
	for _, it := range items {
		m := it.(map[string]any)
		got[m["address"].(string)] = m
	}
	if len(got) != 2 || got[chg] != nil {
		t.Fatalf("addresses (change must be hidden): %v", items)
	}
	if got[a["address"].(string)]["balance"] != "1.25000000" || got[b["address"].(string)] == nil {
		t.Fatalf("addresses: %v", got)
	}
	if code, _ := h.do("POST", "/api/label", map[string]any{"address": b["address"], "label": "Pool"}); code != 200 || h.f.labels[b["address"].(string)] != "Pool" {
		t.Fatal("setlabel")
	}
	if code, m := h.do("POST", "/api/label", map[string]any{"address": "0OIl", "label": "x"}); code != 400 || errCodeOf(m) != "invalid_address" {
		t.Fatalf("bad setlabel: %d %v", code, m)
	}
	q := url.Values{"address": {a["address"].(string)}, "amount": {"1,5"}, "label": {"Café & co"}}
	code, qr := h.do("GET", "/api/qr?"+q.Encode(), nil)
	if code != 200 || !strings.HasPrefix(qr["svg"].(string), "<svg") ||
		qr["uri"] != "veinium:"+a["address"].(string)+"?amount=1.5&label=Caf%C3%A9%20%26%20co" {
		t.Fatalf("qr: %d %v", code, qr["uri"])
	}
	if code, m := h.do("GET", "/api/qr?address=%3Cscript%3E", nil); code != 400 || errCodeOf(m) != "invalid_address" {
		t.Fatalf("qr bad: %d %v", code, m)
	}
}

func TestTransactionsPagingAndFilters(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 60; i++ {
		cat := "receive"
		amt := "1"
		if i%3 == 0 {
			cat = "generate"
		} else if i%3 == 1 {
			cat, amt = "send", "-0.5"
		}
		h.f.txs = append(h.f.txs, map[string]any{"txid": fmt.Sprintf("%064x", i), "category": cat, "amount": json.Number(amt),
			"confirmations": 60 - i, "time": 1797000000 + i, "address": h.f.addr(i % 5), "label": map[bool]string{true: "Pool"}[i%5 == 0]})
	}
	code, r := h.do("GET", "/api/transactions?count=25&skip=0", nil)
	items := r["items"].([]any)
	if code != 200 || len(items) != 25 || r["more"] != true || items[0].(map[string]any)["txid"] != fmt.Sprintf("%064x", 59) {
		t.Fatalf("page 1: %d %v", code, r["more"])
	}
	_, r = h.do("GET", "/api/transactions?count=25&skip=50", nil)
	if items = r["items"].([]any); len(items) != 10 || r["more"] != false || items[9].(map[string]any)["txid"] != fmt.Sprintf("%064x", 0) {
		t.Fatalf("last page: %v", r)
	}
	_, r = h.do("GET", "/api/transactions?count=10&category=mined", nil)
	if items = r["items"].([]any); len(items) != 10 || r["more"] != true {
		t.Fatalf("mined: %d", len(items))
	}
	for _, it := range items {
		if it.(map[string]any)["category"] != "generate" {
			t.Fatal("filter leak")
		}
	}
	_, r = h.do("GET", "/api/transactions?count=50&category=sent&q=pool", nil)
	for _, it := range r["items"].([]any) {
		m := it.(map[string]any)
		if m["category"] != "send" || m["label"] != "Pool" || m["amount"] != "-0.50000000" {
			t.Fatalf("search: %v", m)
		}
	}
	if code, m := h.do("GET", "/api/transactions/"+fmt.Sprintf("%064x", 7), nil); code != 200 || m["amount"] != "-0.50000000" {
		t.Fatalf("detail: %d %v", code, m)
	}
	if code, m := h.do("GET", "/api/transactions/zz", nil); code != 400 || errCodeOf(m) != "invalid_txid" {
		t.Fatalf("bad txid: %d %v", code, m)
	}
	if code, m := h.do("GET", "/api/transactions/"+strings.Repeat("f", 64), nil); code != 400 || errCodeOf(m) != "tx_not_found" {
		t.Fatalf("unknown txid: %d %v", code, m)
	}
}

func TestMining(t *testing.T) {
	h := newHarness(t)
	if code, m := h.do("POST", "/api/mining/generate", map[string]any{"algo": "md5"}); code != 400 || errCodeOf(m) != "invalid_algo" {
		t.Fatalf("algo: %d %v", code, m)
	}
	code, m := h.do("POST", "/api/mining/generate", map[string]any{"algo": "scrypt"})
	if code != 202 {
		t.Fatalf("generate: %d %v", code, m)
	}
	var job map[string]any
	for i := 0; i < 100; i++ {
		_, mi := h.do("GET", "/api/mining", nil)
		if j, ok := mi["job"].(map[string]any); ok && j["state"] != "running" {
			job = j
			if mi["address"] == "" || mi["address"] == nil {
				t.Fatal("mining address not reported")
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if job == nil || job["state"] != "done" || job["height"].(float64) != 121 {
		t.Fatalf("job %v", job)
	}
	if p := h.f.raw["generatetoaddress"]; string(p[0]) != "1" || pstr(p, 2) != "scrypt" || h.f.labels[pstr(p, 1)] != miningLabel {
		t.Fatalf("generate params %s", p)
	}
	// mainnet: refused by the wallet itself, whatever its own flags say
	h.f.chain = "mainnet"
	if code, m := h.do("POST", "/api/mining/generate", map[string]any{"algo": "auto"}); code != 400 || errCodeOf(m) != "mainnet" {
		t.Fatalf("mainnet: %d %v", code, m)
	}
}

func TestQuit(t *testing.T) {
	h := newHarness(t)
	if code, _ := h.do("POST", "/api/quit", nil); code != 200 {
		t.Fatal(code)
	}
	select {
	case <-h.s.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("quit not signalled")
	}
}

func TestAmounts(t *testing.T) {
	ok := map[string]int64{"1": 1e8, "0.00000001": 1, "12,5": 1_250_000_000, " 1 000.25 ": 100_025_000_000, ".5": 5e7,
		"21024000": MaxSupplySat, "0": 0, "007.10": 710_000_000}
	for in, want := range ok {
		if got, err := ParseAmount(in); err != nil || got != want {
			t.Errorf("ParseAmount(%q) = %d, %v want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", ".", "1.2.3", "-1", "1e3", "0x10", "1.000000001", "21024000.00000001", "abc", "１"} {
		if _, err := ParseAmount(in); err == nil {
			t.Errorf("ParseAmount(%q) accepted", in)
		}
	}
	if FormatSat(-226) != "-0.00000226" || FormatSat(1_250_000_000) != "12.50000000" {
		t.Error("FormatSat")
	}
	for in, want := range map[any]int64{json.Number("12.5"): 1_250_000_000, json.Number("-0.0000226"): -2260,
		json.Number("1e-8"): 1, json.Number("0.1"): 1e7, 0.3: 3e7} {
		if got := numToSat(in); got != want {
			t.Errorf("numToSat(%v) = %d want %d", in, got, want)
		}
	}
	if PaymentURI("tAddr", 150_000_000, "") != "veinium:tAddr?amount=1.5" || PaymentURI("tAddr", 0, "") != "veinium:tAddr" {
		t.Error("PaymentURI")
	}
}

func TestWalletFeeMatchesNodeRule(t *testing.T) {
	// node/wallet: max(1000, rate*(10+149*nIn+34*nOut)/1000)
	if walletFee(2000, 1, 2) != 1000 || walletFee(2000, 3, 2) != 1050 || walletFee(10000, 1, 2) != 2270 {
		t.Fatal(walletFee(2000, 1, 2), walletFee(2000, 3, 2), walletFee(10000, 1, 2))
	}
	c := &coins{values: []int64{100_000, 2000}, feeRate: 2000}
	c.total = 102_000
	if fee, ok := c.estimate(99_000); !ok || fee != 1000 { // change 0 < dust: stays 0
		t.Fatal(fee, ok)
	}
	if fee, ok := c.estimate(98_800); !ok || fee != 1200 { // change 200 < dust goes to the fee
		t.Fatal(fee, ok)
	}
	if _, ok := c.estimate(101_500); ok { // 2 inputs: fee 1000 -> 102500 > 102000
		t.Fatal("should be insufficient")
	}
}
