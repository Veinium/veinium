package explorer

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testSite struct {
	n   *fakeNode
	ix  *Index
	srv *Server
	ts  *httptest.Server
	// fixtures
	A, B, C string
	spend   *RPCTx
	auxBlk  *fakeBlock
	memTx   *RPCTx
}

func newSite(t *testing.T, cfg Config) *testSite {
	t.Helper()
	n, ix, s, _ := newTestEnv(t)
	st := &testSite{n: n, ix: ix, A: testAddr(1), B: testAddr(2), C: testAddr(3)}
	b1 := n.mine("sha256d", "", st.A, nil)
	for i := 0; i < 14; i++ {
		algo := Algos[i%3]
		tag := ""
		if algo == "kawpow" {
			tag = "RVN"
		} else if algo == "scrypt" && i%2 == 0 {
			tag = "LTC"
		}
		b := n.mine(algo, tag, st.B, nil)
		if algo == "kawpow" {
			st.auxBlk = b
		}
	}
	st.spend = n.spend([][2]any{{b1.txs[0].TxID, 0}}, out(st.C, 4*CoinUnit, 0), out(st.A, 599_000_000, 1))
	n.mine("scrypt", "<b>LTC", st.B, []*RPCTx{st.spend}) // hostile tag: must be escaped
	// a mempool tx spending the C output
	st.memTx = n.spend([][2]any{{st.spend.TxID, 0}}, out(st.A, 399_990_000, 0))
	n.mempool[st.memTx.TxID] = st.memTx
	n.alerts = []ParentAlert{{Tag: "RVN", ParentHeight: 1003, Depth: 4, Deep: true,
		Old: RegistryEntry{Tag: "RVN", ParentHash: fakeHash("old"), VeinHeight: st.auxBlk.height, VeinHash: st.auxBlk.hash},
		New: RegistryEntry{Tag: "RVN", ParentHash: fakeHash("new"), VeinHeight: st.auxBlk.height + 3, VeinHash: n.chain[st.auxBlk.height+3].hash}}}
	syncAll(t, s)
	cfg.RPC, cfg.Index, cfg.Syncer = n, ix, s
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	st.srv = srv
	st.ts = httptest.NewServer(srv)
	t.Cleanup(st.ts.Close)
	return st
}

func (st *testSite) get(t *testing.T, path string) (int, string, http.Header) {
	t.Helper()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(st.ts.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func mustContain(t *testing.T, where, body string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !strings.Contains(body, s) {
			t.Errorf("%s: missing %q", where, s)
		}
	}
}

func TestPages(t *testing.T) {
	st := newSite(t, Config{})
	tip := st.n.chain[len(st.n.chain)-1]

	code, body, hdr := st.get(t, "/")
	if code != 200 {
		t.Fatalf("home %d: %s", code, body)
	}
	if !strings.Contains(hdr.Get("Content-Security-Policy"), "default-src 'none'") || hdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("security headers missing")
	}
	mustContain(t, "home", body, "Veinium", "sha256d", "scrypt", "kawpow", "algo-kawpow", "badge algo-scrypt",
		"Multi-hardware finality", "#4", // last final = tip-12 = 4
		"8.50 VNM", "14.20 VNM", "×1.42", // per-algo reward from auto-balancing (kawpow 14.2 / base 10)
		"Circulating supply", "160.00", // 16 blocks * 10 VNM
		`class="tag tag-alert">RVN`, "deep alert", "&lt;b&gt;LTC", "Algorithm rotation", "/static/app.css")
	if strings.Contains(body, "<b>LTC") {
		t.Fatal("unescaped parent tag in home page")
	}
	if strings.Contains(body, "style=") || strings.Contains(body, "<script>") {
		t.Fatal("inline style/script breaks the CSP")
	}

	code, body, _ = st.get(t, "/block/16")
	if code != 200 {
		t.Fatalf("block %d", code)
	}
	mustContain(t, "block", body, tip.hash, "&lt;b&gt;LTC", "merged-mined (AuxPoW)", st.spend.TxID, st.C, "10.01",
		"/address/"+st.A)
	code, body, _ = st.get(t, "/block/"+st.auxBlk.hash)
	mustContain(t, "aux block", body, "kawpow", "RVN", "parent-chain reorganization", "GPU")
	if code != 200 {
		t.Fatalf("block by hash %d", code)
	}
	_, body, _ = st.get(t, "/block/1")
	mustContain(t, "direct block", body, "direct", "final", "← #0", "#2 →")

	code, body, _ = st.get(t, "/tx/"+st.spend.TxID)
	if code != 200 {
		t.Fatalf("tx %d", code)
	}
	mustContain(t, "tx", body, "Transfer", st.A, st.C, "4.00", "5.99", "0.01", "/block/16")
	_, body, _ = st.get(t, "/tx/"+st.memTx.TxID)
	mustContain(t, "mempool tx", body, "unconfirmed", "in mempool", st.C, "3.9999")

	code, body, _ = st.get(t, "/address/"+st.C)
	if code != 200 {
		t.Fatalf("address %d", code)
	}
	mustContain(t, "address", body, `id="balance">4.00 VNM`, "/qr/"+st.C, st.spend.TxID[:10], "testnet/regtest")
	code, body, hdr = st.get(t, "/qr/"+st.C)
	if code != 200 || hdr.Get("Content-Type") != "image/svg+xml" || !strings.HasPrefix(body, "<svg") {
		t.Fatalf("qr %d %s", code, hdr.Get("Content-Type"))
	}

	code, body, _ = st.get(t, "/parents")
	if code != 200 {
		t.Fatalf("parents %d", code)
	}
	mustContain(t, "parents", body, "RVN", "LTC", "&lt;b&gt;LTC", "deep", "Veinium #", "Reorg alerts")
	code, body, _ = st.get(t, "/network")
	if code != 200 {
		t.Fatalf("network %d", code)
	}
	mustContain(t, "network", body, `id="peers">2`, "127.0.0.1:27740", st.memTx.TxID[:10], "Top addresses", st.B)
	code, body, _ = st.get(t, "/api-docs")
	mustContain(t, "api docs", body, "/api/supply", "/api/address/")

	// search
	for q, want := range map[string]string{"7": "/block/7", tip.hash: "/block/" + tip.hash, st.spend.TxID: "/tx/" + st.spend.TxID,
		st.A: "/address/" + st.A, strings.ToUpper(st.spend.TxID): "/tx/" + st.spend.TxID, " 3 ": "/block/3"} {
		code, _, hdr := st.get(t, "/search?q="+urlq(q))
		if code != http.StatusSeeOther || hdr.Get("Location") != want {
			t.Errorf("search %q: %d %q want %q", q, code, hdr.Get("Location"), want)
		}
	}
	code, body, _ = st.get(t, "/search?q="+urlq("<script>alert(1)</script>"))
	if code != 404 || strings.Contains(body, "<script>alert") {
		t.Fatalf("hostile search: %d", code)
	}
}

func urlq(s string) string {
	return strings.NewReplacer(" ", "+", "<", "%3C", ">", "%3E", "/", "%2F", "(", "%28", ")", "%29").Replace(s)
}

func TestBadInputs(t *testing.T) {
	st := newSite(t, Config{})
	for path, want := range map[string]int{
		"/block/xyz":                         400,
		"/block/99999":                       404,
		"/block/" + fakeHash("x"):            404,
		"/tx/zz":                             400,
		"/tx/" + fakeHash("nope"):            404,
		"/address/notanaddress":              400,
		"/address/%3Cscript%3E":              400,
		"/qr/bad":                            400,
		"/nope":                              404,
		"/search?q=":                         400,
		"/search?q=" + fakeHash("unknown"):   404,
		"/api/block/-1":                      400,
		"/api/tx/" + fakeHash("nope"):        404,
		"/api/address/xx":                    400,
		"/api/blocks?from=abc":               400,
		"/block/" + strings.Repeat("9", 300): 414,
	} {
		code, body, _ := st.get(t, path)
		if code != want {
			t.Errorf("%s: %d want %d (%.80s)", path, code, want, body)
		}
		if strings.HasPrefix(path, "/api/") && !strings.Contains(body, `"error"`) {
			t.Errorf("%s: API error not JSON", path)
		}
	}
	// node down: pages degrade, no panic
	st.n.fail = true
	st.srv.live.TTL = time.Nanosecond
	st.srv.live.mu.Lock()
	st.srv.live.cur = nil
	st.srv.live.mu.Unlock()
	if code, _, _ := st.get(t, "/"); code != 200 {
		t.Fatalf("home with node down: %d", code)
	}
	if code, body, _ := st.get(t, "/block/"+fakeHash("x")); code != 502 || !strings.Contains(body, "node unavailable") {
		t.Fatalf("block with node down: %d", code)
	}
}

func TestAPI(t *testing.T) {
	st := newSite(t, Config{})
	getJSON := func(path string, v any) {
		t.Helper()
		code, body, hdr := st.get(t, path)
		if code != 200 {
			t.Fatalf("%s: %d %s", path, code, body)
		}
		if !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") || hdr.Get("Access-Control-Allow-Origin") != "*" {
			t.Fatalf("%s: headers %v", path, hdr)
		}
		if err := json.Unmarshal([]byte(body), v); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	var sup map[string]any
	getJSON("/api/supply", &sup)
	if sup["circulating"] != "160.00000000" || sup["max"] != "21024000.00000000" || sup["maxsat"].(float64) != 2102400000000000 {
		t.Fatalf("supply %v", sup)
	}
	if _, body, _ := st.get(t, "/api/supply/circulating"); body != "160.00000000" {
		t.Fatalf("circulating text %q", body)
	}
	if _, body, _ := st.get(t, "/api/supply/max"); body != "21024000.00000000" {
		t.Fatalf("max text %q", body)
	}
	var status struct {
		Height int64 `json:"height"`
		Algos  map[string]struct {
			Reward     string  `json:"reward"`
			Multiplier float64 `json:"multiplier"`
			Blocks     int     `json:"blocks_window"`
			Hashrate   float64 `json:"hashrate_est"`
		} `json:"algos"`
		Finality struct {
			LastFinal *FinalRef `json:"lastfinal"`
		} `json:"finality"`
		Alerts struct{ Deep int } `json:"alerts"`
		Sync   SyncStatus         `json:"sync"`
	}
	getJSON("/api/status", &status)
	if status.Height != 16 || status.Algos["kawpow"].Reward != "14.20000000" || status.Algos["sha256d"].Blocks != 7 ||
		status.Finality.LastFinal.Height != 4 || status.Alerts.Deep != 1 || !status.Sync.Synced || status.Algos["sha256d"].Hashrate <= 0 {
		t.Fatalf("status %+v", status)
	}
	var blk BlockView
	getJSON("/api/block/16", &blk)
	if blk.Height != 16 || blk.Algo != "scrypt" || blk.Parent == nil || blk.Parent.ParentChainTag != "<b>LTC" ||
		len(blk.Txs) != 2 || blk.Fees != 1_000_000 || blk.Reward != 10*CoinUnit+1_000_000 || blk.Txs[1].Ins[0].Address != st.A {
		t.Fatalf("block %+v", blk)
	}
	var tx TxView
	getJSON("/api/tx/"+st.spend.TxID, &tx)
	if tx.BlockHeight != 16 || tx.FeeVNM != "0.01000000" || len(tx.Outs) != 2 || tx.Outs[0].Address != st.C || tx.Confirmations != 1 {
		t.Fatalf("tx %+v", tx)
	}
	var ad AddressView
	getJSON("/api/address/"+st.A, &ad)
	if ad.Balance != 599_000_000 || ad.TxCount != 2 || ad.History[0].Delta != -401_000_000 || ad.Sent != 10*CoinUnit {
		t.Fatalf("address %+v", ad)
	}
	var blocks []map[string]any
	getJSON("/api/blocks?limit=5", &blocks)
	if len(blocks) != 5 || blocks[0]["height"].(float64) != 16 {
		t.Fatalf("blocks %v", blocks)
	}
	getJSON("/api/blocks?limit=3&from=2", &blocks)
	if len(blocks) != 3 || blocks[2]["height"].(float64) != 0 {
		t.Fatalf("blocks from %v", blocks)
	}
	var par struct {
		Chains []struct {
			Tag     string `json:"tag"`
			Entries int    `json:"entries"`
			Deep    bool   `json:"deep"`
		} `json:"chains"`
		Deep int `json:"deepalerts"`
	}
	getJSON("/api/parents", &par)
	if len(par.Chains) != 3 || par.Deep != 1 {
		t.Fatalf("parents %+v", par)
	}
	var netw map[string]any
	getJSON("/api/network", &netw)
	if netw["connections"].(float64) != 2 {
		t.Fatalf("network %v", netw)
	}
	var sr SearchResult
	getJSON("/api/search?q="+st.spend.TxID, &sr)
	if sr.Type != "tx" {
		t.Fatalf("search %+v", sr)
	}
	var algos []AlgoRow
	getJSON("/api/algos", &algos)
	if len(algos) != 3 || algos[2].Name != "kawpow" || algos[2].Family != "GPU" || algos[2].Direct {
		t.Fatalf("algos %+v", algos)
	}
}

func TestRateLimit(t *testing.T) {
	st := newSite(t, Config{APIRate: 1, APIBurst: 5})
	got429 := false
	for i := 0; i < 12; i++ {
		code, body, hdr := st.get(t, "/api/supply")
		if code == 429 {
			got429 = true
			if hdr.Get("Retry-After") == "" || !strings.Contains(body, "rate limit") {
				t.Fatal("429 without Retry-After/JSON")
			}
			break
		}
	}
	if !got429 {
		t.Fatal("API never rate-limited")
	}
	// pages have their own budget
	if code, _, _ := st.get(t, "/"); code != 200 {
		t.Fatalf("page blocked by API limiter: %d", code)
	}
}

func TestLimiterRefill(t *testing.T) {
	l := newLimiter(1000, 2)
	if !l.allow("a") || !l.allow("a") {
		t.Fatal("burst")
	}
	if l.allow("a") && l.allow("a") && l.allow("a") {
		t.Fatal("not limited")
	}
	time.Sleep(10 * time.Millisecond)
	if !l.allow("a") || !l.allow("b") {
		t.Fatal("no refill / keys not independent")
	}
}

// ---- Client against an HTTP JSON-RPC server (auth, cookie, errors, timeout)

func TestClient(t *testing.T) {
	user, pass := "__cookie__", "s3cret"
	var slow bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != user || p != pass {
			w.WriteHeader(401)
			return
		}
		if slow {
			time.Sleep(300 * time.Millisecond)
		}
		var req struct {
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "getblockcount":
			w.Write([]byte(`{"result":42,"error":null,"id":1}`))
		default:
			w.WriteHeader(500)
			w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"Block not found"},"id":1}`))
		}
	}))
	defer ts.Close()
	dir := t.TempDir()
	cookie := filepath.Join(dir, ".cookie")
	os.WriteFile(cookie, []byte("__cookie__:wrong\n"), 0o600)
	c := NewClient(ts.URL, "", "", cookie, time.Second)
	var h int64
	if err := c.Call(context.Background(), "getblockcount", nil, &h); err == nil {
		t.Fatal("wrong cookie accepted")
	}
	// node restarted: new cookie is picked up on 401
	os.WriteFile(cookie, []byte(user+":"+pass), 0o600)
	if err := c.Call(context.Background(), "getblockcount", nil, &h); err != nil || h != 42 {
		t.Fatalf("cookie auth: %v %d", err, h)
	}
	err := c.Call(context.Background(), "getblock", []any{"00"}, nil)
	if !IsNotFound(err) {
		t.Fatalf("rpc error not decoded: %v", err)
	}
	c2 := NewClient(ts.URL, user, pass, "", 100*time.Millisecond)
	slow = true
	if err := c2.Call(context.Background(), "getblockcount", nil, &h); err == nil {
		t.Fatal("timeout not enforced")
	}
}
