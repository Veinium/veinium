package webwallet

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Veinium/veinium/consensus"
)

type seen struct {
	method, path, origin, body, xff string
}

func fakeExplorer(t *testing.T, got *[]seen) *url.URL {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*got = append(*got, seen{r.Method, r.URL.Path, r.Header.Get("Origin"), string(b), r.Header.Get("X-Forwarded-For")})
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	return u
}

var testFS = fstest.MapFS{
	"index.html":           {Data: []byte("<!doctype html><title>w</title>")},
	"js/app.js":            {Data: []byte(strings.Repeat("console.log(1);", 200))},
	"js/wasm_exec.js":      {Data: []byte("// glue")},
	"sw.js":                {Data: []byte("// sw")},
	"wallet.wasm":          {Data: append([]byte("\x00asm\x01\x00\x00\x00"), make([]byte, 4096)...)},
	"img/icon-192.png":     {Data: []byte("\x89PNG")},
	"manifest.webmanifest": {Data: []byte(`{}`)},
}

func newTest(t *testing.T, now time.Time, got *[]seen) *httptest.Server {
	t.Helper()
	exp := fakeExplorer(t, got)
	h, err := NewHandler(Config{Static: testFS, Default: "testnet", Now: func() time.Time { return now },
		Networks: map[string]Network{"testnet": {Explorer: exp, ExplorerPublic: "https://testnet-explorer.veinium.org/"},
			"mainnet": {Explorer: exp, ExplorerPublic: "https://explorer.veinium.org"}}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts
}

func do(t *testing.T, method, u string, body string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, u, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	tr := &http.Transport{DisableCompression: true}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

var before = time.Unix(consensus.MainNetLaunchTime-60, 0)

func TestStaticAndHeaders(t *testing.T) {
	var got []seen
	ts := newTest(t, before, &got)
	resp, body := do(t, "GET", ts.URL+"/", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(body, "<title>w</title>") {
		t.Fatalf("index %d", resp.StatusCode)
	}
	h := resp.Header
	csp := h.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self' 'wasm-unsafe-eval'", "connect-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP lacks %q: %s", want, csp)
		}
	}
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "http") {
		t.Errorf("CSP too loose: %s", csp)
	}
	for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
		"Cross-Origin-Opener-Policy": "same-origin"} {
		if h.Get(k) != v {
			t.Errorf("%s = %q", k, h.Get(k))
		}
	}
	if h.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS without -hsts")
	}
	// wasm: right type (instantiateStreaming), gzip when accepted, ETag revalidation
	resp, _ = do(t, "GET", ts.URL+"/wallet.wasm", "", map[string]string{"Accept-Encoding": "gzip"})
	if resp.Header.Get("Content-Type") != "application/wasm" || resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("wasm headers %v", resp.Header)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/wallet.wasm", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	r2, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(r2.Body)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	r2.Body.Close()
	if !strings.HasPrefix(string(raw), "\x00asm") {
		t.Fatal("gzip body")
	}
	resp, _ = do(t, "GET", ts.URL+"/wallet.wasm", "", map[string]string{"If-None-Match": resp.Header.Get("ETag")})
	if resp.StatusCode != 304 {
		t.Fatalf("etag: %d", resp.StatusCode)
	}
	// client-side routes get the shell, missing files 404, no writes
	if resp, _ := do(t, "GET", ts.URL+"/send", "", nil); resp.StatusCode != 200 {
		t.Errorf("route %d", resp.StatusCode)
	}
	if resp, _ := do(t, "GET", ts.URL+"/nope.js", "", nil); resp.StatusCode != 404 {
		t.Errorf("missing %d", resp.StatusCode)
	}
	if resp, _ := do(t, "POST", ts.URL+"/index.html", "x", nil); resp.StatusCode != 405 {
		t.Errorf("POST static %d", resp.StatusCode)
	}
	if resp, _ := do(t, "GET", ts.URL+"/manifest.webmanifest", "", nil); resp.Header.Get("Content-Type") != "application/manifest+json" {
		t.Errorf("manifest type %q", resp.Header.Get("Content-Type"))
	}
}

func TestConfigAndMainnetGate(t *testing.T) {
	var got []seen
	ts := newTest(t, before, &got)
	_, body := do(t, "GET", ts.URL+"/config.json", "", nil)
	var c ClientConfig
	if err := json.Unmarshal([]byte(body), &c); err != nil {
		t.Fatal(err)
	}
	if c.Default != "testnet" || c.LaunchTime != consensus.MainNetLaunchTime || !c.Networks["testnet"].Open || c.Networks["mainnet"].Open ||
		c.Networks["testnet"].API != "/api/testnet" || c.Networks["testnet"].Explorer != "https://testnet-explorer.veinium.org" {
		t.Fatalf("config %+v", c)
	}
	if resp, _ := do(t, "GET", ts.URL+"/api/mainnet/fee", "", nil); resp.StatusCode != 403 || len(got) != 0 {
		t.Fatalf("mainnet before launch: %d", resp.StatusCode)
	}
	ts2 := newTest(t, time.Unix(consensus.MainNetLaunchTime, 0), &got)
	_, body = do(t, "GET", ts2.URL+"/config.json", "", nil)
	json.Unmarshal([]byte(body), &c)
	if !c.Networks["mainnet"].Open {
		t.Fatal("mainnet closed after launch")
	}
	if resp, _ := do(t, "GET", ts2.URL+"/api/mainnet/fee", "", nil); resp.StatusCode != 200 {
		t.Fatalf("mainnet after launch: %d", resp.StatusCode)
	}
}

func TestProxyAllowlistAndOrigin(t *testing.T) {
	var got []seen
	ts := newTest(t, before, &got)
	addr := "tCEDTHevFvG9CF6SCw3c4E7yxi9Tmnvr2x"
	ok := []struct{ method, path, body string }{
		{"GET", "/api/testnet/address/" + addr + "/utxo", ""},
		{"GET", "/api/testnet/fee", ""},
		{"GET", "/api/testnet/status", ""},
		{"GET", "/api/testnet/tx/" + strings.Repeat("ab", 32), ""},
		{"POST", "/api/testnet/wallet/sync", `{"addresses":["` + addr + `"]}`},
		{"POST", "/api/testnet/tx/broadcast", `{"hex":"00"}`},
	}
	for _, c := range ok {
		resp, body := do(t, c.method, ts.URL+c.path+"?x=1", c.body, map[string]string{"Origin": ts.URL, "Content-Type": "application/json"})
		if resp.StatusCode != 200 || body != `{"ok":true}` {
			t.Fatalf("%s %s: %d %s", c.method, c.path, resp.StatusCode, body)
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "" || resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers %v", c.path, resp.Header)
		}
		last := got[len(got)-1]
		if last.path != strings.TrimPrefix(c.path, "/api/testnet") && last.path != "/api"+strings.TrimPrefix(c.path, "/api/testnet") {
			t.Fatalf("forwarded to %s", last.path)
		}
		if last.origin != "" || last.body != c.body {
			t.Fatalf("forwarded origin %q body %q", last.origin, last.body)
		}
	}
	n := len(got)
	refused := []struct{ method, path string }{
		{"GET", "/api/testnet/blocks"},
		{"GET", "/api/testnet/network"},
		{"GET", "/api/testnet/address/" + addr},
		{"GET", "/api/testnet/tx/xyz"},
		{"POST", "/api/testnet/fee"},
		{"GET", "/api/testnet/wallet/sync"},
		{"GET", "/api/regtest/fee"},
		{"GET", "/api/testnet/../../etc/passwd"},
		{"DELETE", "/api/testnet/tx/broadcast"},
	}
	for _, c := range refused {
		if resp, _ := do(t, c.method, ts.URL+c.path, "", nil); resp.StatusCode == 200 {
			t.Errorf("%s %s allowed", c.method, c.path)
		}
	}
	// cross-site POST refused (CSRF); fetch metadata without Origin too
	if resp, _ := do(t, "POST", ts.URL+"/api/testnet/tx/broadcast", "00", map[string]string{"Origin": "https://evil.example"}); resp.StatusCode != 403 {
		t.Errorf("foreign origin: %d", resp.StatusCode)
	}
	if resp, _ := do(t, "POST", ts.URL+"/api/testnet/tx/broadcast", "00", map[string]string{"Sec-Fetch-Site": "cross-site"}); resp.StatusCode != 403 {
		t.Errorf("cross-site: %d", resp.StatusCode)
	}
	if resp, _ := do(t, "POST", ts.URL+"/api/testnet/tx/broadcast", strings.Repeat("0", 300<<10), nil); resp.StatusCode == 200 {
		t.Errorf("oversized body forwarded")
	}
	if len(got) != n {
		t.Fatalf("%d refused requests reached the explorer (first: %s %s)", len(got)-n, got[n].method, got[n].path)
	}
}

func TestExplorerDown(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	h, err := NewHandler(Config{Static: testFS, Default: "testnet", Networks: map[string]Network{"testnet": {Explorer: u}}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()
	resp, body := do(t, "GET", ts.URL+"/api/testnet/fee", "", nil)
	if resp.StatusCode != 502 || !strings.Contains(body, "unreachable") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

func TestNewHandlerChecks(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	nets := map[string]Network{"testnet": {Explorer: u}}
	noWasm := fstest.MapFS{"index.html": testFS["index.html"], "js/app.js": testFS["js/app.js"], "sw.js": testFS["sw.js"]}
	if _, err := NewHandler(Config{Static: noWasm, Default: "testnet", Networks: nets}); err == nil || !strings.Contains(err.Error(), "webwallet/build") {
		t.Fatalf("missing wasm: %v", err)
	}
	if _, err := NewHandler(Config{Static: testFS, Default: "mainnet", Networks: nets}); err == nil {
		t.Fatal("default without explorer")
	}
	if _, err := NewHandler(Config{Static: testFS, Default: "x", Networks: map[string]Network{"x": {Explorer: u}}}); err == nil {
		t.Fatal("unknown network")
	}
	// the embedded PWA has its shell files
	for _, f := range []string{"index.html", "js/app.js", "js/core.js", "js/vault.js", "sw.js", "css/app.css", "manifest.webmanifest", "img/icon-192.png", "img/icon-512.png"} {
		if _, err := StaticFS().Open(f); err != nil {
			t.Errorf("embedded %s: %v", f, err)
		}
	}
}

func TestForwardedFor(t *testing.T) {
	for _, trust := range []bool{false, true} {
		var got []seen
		exp := fakeExplorer(t, &got)
		h, err := NewHandler(Config{Static: testFS, Default: "testnet", TrustProxy: trust,
			Networks: map[string]Network{"testnet": {Explorer: exp}}})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(h)
		do(t, "GET", ts.URL+"/api/testnet/fee", "", map[string]string{"X-Forwarded-For": "6.6.6.6, 203.0.113.7"})
		ts.Close()
		want := "127.0.0.1" // direct peer: a client cannot choose its rate-limit bucket
		if trust {
			want = "203.0.113.7" // the address the trusted proxy appended, not the forged first entry
		}
		if len(got) != 1 || got[0].xff != want {
			t.Fatalf("trust=%v: X-Forwarded-For %q, want %q", trust, got[0].xff, want)
		}
	}
}
