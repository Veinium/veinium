package explorer

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"testing"
)

func (st *testSite) post(t *testing.T, path, ctype, body string, hdr map[string]string) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, st.ts.URL+path, strings.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func getUTXO(t *testing.T, st *testSite, addr string) AddrUTXOView {
	t.Helper()
	code, body, h := st.get(t, "/api/address/"+addr+"/utxo")
	if code != 200 {
		t.Fatalf("utxo %s: %d %s", addr, code, body)
	}
	if h.Get("Cache-Control") != "no-store" || h.Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("utxo headers: %v", h)
	}
	var v AddrUTXOView
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestWalletUTXOEndpoint(t *testing.T) {
	st := newSite(t, Config{})
	tip := st.ix.Height()

	// C: its only output is spent by the mempool transaction
	c := getUTXO(t, st, st.C)
	if len(c.UTXOs) != 0 || c.Confirmed != 0 || c.PendingOut != 4*CoinUnit || len(c.PendingSpends) != 1 ||
		c.PendingSpends[0].TxID != st.memTx.TxID || c.PendingSpends[0].PrevTxID != st.spend.TxID {
		t.Fatalf("C: %+v", c)
	}
	// A: confirmed change 5.99 VNM + an incoming mempool output
	a := getUTXO(t, st, st.A)
	if a.Confirmed != 599_000_000 || a.PendingIn != 399_990_000 || len(a.UTXOs) != 2 || a.Tip != tip {
		t.Fatalf("A: %+v", a)
	}
	u0, u1 := a.UTXOs[0], a.UTXOs[1]
	if u0.TxID != st.spend.TxID || u0.Vout != 1 || u0.Coinbase || !u0.Mature || u0.Height != tip || u0.Confirmations != 1 {
		t.Errorf("A confirmed utxo: %+v", u0)
	}
	if u1.TxID != st.memTx.TxID || u1.Height != -1 || u1.Confirmations != 0 || u1.Value != 399_990_000 {
		t.Errorf("A mempool utxo: %+v", u1)
	}
	// B: only young coinbases
	b := getUTXO(t, st, st.B)
	if b.Confirmed != 0 || b.Immature == 0 || len(b.UTXOs) != 15 {
		t.Fatalf("B: confirmed %d immature %d n %d", b.Confirmed, b.Immature, len(b.UTXOs))
	}
	for _, u := range b.UTXOs {
		if !u.Coinbase || u.Mature || u.Confirmations != tip-u.Height+1 {
			t.Fatalf("B utxo %+v", u)
		}
	}
	// 90 more blocks: the oldest coinbases of B reach maturity, the youngest do not
	for i := 0; i < 90; i++ {
		st.n.mine("sha256d", "", st.C, nil)
	}
	syncAll(t, st.srv.cfg.Syncer)
	st.srv.mem.invalidate()
	b = getUTXO(t, st, st.B)
	mature := 0
	for _, u := range b.UTXOs {
		if u.Mature != (u.Confirmations >= CoinbaseMaturity) {
			t.Fatalf("maturity flag %+v", u)
		}
		if u.Mature {
			mature++
		}
	}
	if mature == 0 || mature == len(b.UTXOs) || b.Confirmed == 0 || b.Immature == 0 {
		t.Fatalf("expected a mix of mature and immature coinbases: %d/%d", mature, len(b.UTXOs))
	}
	if code, _, _ := st.get(t, "/api/address/notanaddress/utxo"); code != 400 {
		t.Errorf("bad address: %d", code)
	}
	// existing endpoints are unchanged
	if code, body, _ := st.get(t, "/api/address/"+st.A); code != 200 || !strings.Contains(body, `"balance": "5.99000000"`) {
		t.Errorf("address endpoint: %d %s", code, body)
	}
}

// utxoTruth recomputes every address's unspent outputs from the fake node's main chain.
func utxoTruth(n *fakeNode) map[string][]UTXOEntry {
	type val struct {
		addr string
		e    UTXOEntry
	}
	set := map[string]val{}
	for _, b := range n.chain[1:] {
		for _, t := range b.txs {
			for _, in := range t.Vin {
				if in.TxID != "" {
					delete(set, fmt.Sprintf("%s:%d", in.TxID, in.Vout))
				}
			}
			cb := len(t.Vin) == 1 && t.Vin[0].Coinbase != ""
			for _, o := range t.Vout {
				if o.ScriptPubKey.Address != "" {
					set[fmt.Sprintf("%s:%d", t.TxID, o.N)] = val{o.ScriptPubKey.Address, UTXOEntry{TxID: t.TxID, N: o.N, Value: Sat(o.Value), Height: b.height, Coinbase: cb}}
				}
			}
		}
	}
	out := map[string][]UTXOEntry{}
	for _, v := range set {
		out[v.addr] = append(out[v.addr], v.e)
	}
	for _, es := range out {
		sort.Slice(es, func(i, j int) bool {
			if es[i].Height != es[j].Height {
				return es[i].Height < es[j].Height
			}
			if es[i].TxID != es[j].TxID {
				return es[i].TxID < es[j].TxID
			}
			return es[i].N < es[j].N
		})
	}
	return out
}

func checkUTXOIndex(t *testing.T, n *fakeNode, ix *Index, addrs ...string) {
	t.Helper()
	truth := utxoTruth(n)
	for _, a := range addrs {
		got, total := ix.UTXOs(a, 10000)
		want := truth[a]
		if total != len(want) || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("utxos of %s:\n got %v\nwant %v", a, got, want)
		}
	}
}

func TestWalletUTXOIndexReorgAndRestart(t *testing.T) {
	n, ix, s, dir := newTestEnv(t)
	A, B, C := testAddr(1), testAddr(2), testAddr(3)
	b1 := n.mine("sha256d", "", A, nil)
	n.mine("scrypt", "", B, nil)
	t1 := n.spend([][2]any{{b1.txs[0].TxID, 0}}, out(C, 3*CoinUnit, 0), out(A, 699_000_000, 1))
	t2 := n.spend([][2]any{{t1.TxID, 1}}, out(B, 698_000_000, 0)) // spends an output of the same block
	n.mine("sha256d", "", B, []*RPCTx{t1, t2})
	n.mine("kawpow", "RVN", C, nil)
	syncAll(t, s)
	checkUTXOIndex(t, n, ix, A, B, C)
	// reorg back to height 2: t1/t2 disappear, A's coinbase is unspent again and keeps its coinbase flag
	n.mineOn(2, "x11", "", C, nil, "fork")
	n.mine("x11", "", C, nil)
	n.mine("x11", "", C, nil)
	syncAll(t, s)
	checkUTXOIndex(t, n, ix, A, B, C)
	if us, _ := ix.UTXOs(A, 10); len(us) != 1 || !us[0].Coinbase || us[0].Height != 1 {
		t.Fatalf("A after reorg: %+v", us)
	}
	// restart: the per-address UTXO set is rebuilt from the file
	ix.Close()
	ix2, err := OpenIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ix2.Close()
	checkUTXOIndex(t, n, ix2, A, B, C)
}

func TestWalletSync(t *testing.T) {
	st := newSite(t, Config{})
	D := testAddr(9) // never used
	body := fmt.Sprintf(`{"addresses":[%q,%q,%q,%q]}`, st.A, st.B, st.C, D)
	code, resp, h := st.post(t, "/api/wallet/sync", "application/json", body, nil)
	if code != 200 || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("sync %d %s", code, resp)
	}
	var v struct {
		Tip       int64      `json:"tip"`
		Maturity  int        `json:"maturity"`
		Addresses []SyncAddr `json:"addresses"`
	}
	if err := json.Unmarshal([]byte(resp), &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Addresses) != 4 || v.Maturity != 100 || v.Tip != st.ix.Height() {
		t.Fatalf("%+v", v)
	}
	a, b, c, d := v.Addresses[0], v.Addresses[1], v.Addresses[2], v.Addresses[3]
	if !a.Used || !b.Used || !c.Used || d.Used || d.TxCount != 0 || len(d.History) != 0 || d.Address != D {
		t.Fatalf("used flags: %v %v %v %v", a.Used, b.Used, c.Used, d.Used)
	}
	// mempool first: A receives 3.9999, C spends 4
	if len(a.History) < 2 || a.History[0].Height != -1 || a.History[0].TxID != st.memTx.TxID || a.History[0].Delta != 399_990_000 {
		t.Fatalf("A history %+v", a.History)
	}
	if c.History[0].Height != -1 || c.History[0].Delta != -4*CoinUnit || c.PendingOut != 4*CoinUnit {
		t.Fatalf("C history %+v", c.History)
	}
	if a.History[1].TxID != st.spend.TxID || a.History[1].Time == 0 || a.Confirmed != 599_000_000 || a.TxCount != 2 {
		t.Fatalf("A confirmed history %+v", a)
	}
	if b.TxCount != 15 || len(b.History) != 15 {
		t.Fatalf("B %d %d", b.TxCount, len(b.History))
	}

	// errors
	many := make([]string, 201)
	for i := range many {
		many[i] = fmt.Sprintf("%q", testAddr(byte(i%250)))
	}
	for name, tc := range map[string]struct {
		body string
		code int
	}{
		"empty":     {`{"addresses":[]}`, 400},
		"too many":  {`{"addresses":[` + strings.Join(many, ",") + `]}`, 400},
		"invalid":   {`{"addresses":["xyz"]}`, 400},
		"duplicate": {fmt.Sprintf(`{"addresses":[%q,%q]}`, st.A, st.A), 400},
		"bad json":  {`{"addresses":`, 400},
		"unknown":   {`{"addrs":[]}`, 400},
		"huge":      {`{"addresses":["` + strings.Repeat("a", 70<<10) + `"]}`, 413},
	} {
		if code, resp, _ := st.post(t, "/api/wallet/sync", "application/json", tc.body, nil); code != tc.code {
			t.Errorf("%s: %d %s", name, code, resp)
		}
	}
	if code, _, _ := st.post(t, "/api/wallet/sync", "application/x-www-form-urlencoded", body, nil); code != 415 {
		t.Errorf("form body: %d", code)
	}
	if code, _, _ := st.get(t, "/api/wallet/sync"); code == 200 {
		t.Errorf("GET sync: %d", code)
	}
}

func TestWalletFee(t *testing.T) {
	st := newSite(t, Config{})
	fee := func() FeeView {
		t.Helper()
		st.srv.fee = nil
		code, body, _ := st.get(t, "/api/fee")
		if code != 200 {
			t.Fatalf("fee %d %s", code, body)
		}
		var v FeeView
		json.Unmarshal([]byte(body), &v)
		return v
	}
	if v := fee(); v.FeeRate != 1000 || v.MinRelay != 1000 || v.Source != "relayfee" || v.Unit != "sat/kB" || v.FeeVNMkB != "0.00001000" {
		t.Fatalf("relay fallback %+v", v)
	}
	st.n.feeRate = 0.00002345
	if v := fee(); v.FeeRate != 2345 || v.Source != "estimatesmartfee" {
		t.Fatalf("estimate %+v", v)
	}
	st.n.feeRate = 0.000005 // below the relay minimum: never recommend less
	if v := fee(); v.FeeRate != 1000 {
		t.Fatalf("floor %+v", v)
	}
	// cached for 15 s
	st.n.feeRate = 0.0001
	before := st.n.calls["estimatesmartfee"]
	st.srv.fee = nil
	st.get(t, "/api/fee")
	st.get(t, "/api/fee")
	if st.n.calls["estimatesmartfee"] != before+1 {
		t.Errorf("fee not cached: %d calls", st.n.calls["estimatesmartfee"]-before)
	}
	st.n.fail = true
	if code, _, _ := func() (int, string, http.Header) { st.srv.fee = nil; return st.get(t, "/api/fee") }(); code != 502 {
		t.Errorf("node down: %d", code)
	}
}

func TestWalletBroadcast(t *testing.T) {
	st := newSite(t, Config{AllowedOrigins: []string{"https://wallet.veinium.org"}, BroadcastRate: 0.001, BroadcastBurst: 3})
	raw := strings.Repeat("ab", 200)
	code, body, h := st.post(t, "/api/tx/broadcast", "text/plain", raw, nil)
	if code != 200 || !strings.Contains(body, fakeHash("raw", raw)) || h.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("broadcast %d %s %v", code, body, h)
	}
	if len(st.n.broadcast) != 1 || st.n.broadcast[0] != raw {
		t.Fatalf("node got %v", st.n.broadcast)
	}
	// JSON body, from the allowed origin (cross-origin: the CORS header names it, never *)
	code, body, h = st.post(t, "/api/tx/broadcast", "application/json", `{"hex":"`+strings.ToUpper(raw)+`"}`,
		map[string]string{"Origin": "https://wallet.veinium.org"})
	if code != 200 || h.Get("Access-Control-Allow-Origin") != "https://wallet.veinium.org" || st.n.broadcast[1] != raw {
		t.Fatalf("json broadcast %d %s %v", code, body, h)
	}
	// node rejection -> 422 with the reason and a hint
	st.n.rejectNext = &RPCError{-25, "bad-txns-inputs-missingorspent"}
	code, body, _ = st.post(t, "/api/tx/broadcast", "text/plain", raw, nil)
	if code != 422 || !strings.Contains(body, "missingorspent") || !strings.Contains(body, "refresh the wallet") {
		t.Fatalf("reject %d %s", code, body)
	}
	// burst of 3 used: rate limited
	code, _, h = st.post(t, "/api/tx/broadcast", "text/plain", raw, nil)
	if code != 429 || h.Get("Retry-After") == "" {
		t.Fatalf("rate limit: %d", code)
	}
}

func TestWalletBroadcastValidationAndOrigins(t *testing.T) {
	st := newSite(t, Config{AllowedOrigins: []string{"https://wallet.veinium.org"}, BroadcastBurst: 50})
	for name, tc := range map[string]struct {
		ctype, body string
		code        int
	}{
		"empty":     {"text/plain", "", 400},
		"odd":       {"text/plain", strings.Repeat("a", 121), 400},
		"short":     {"text/plain", "0100", 400},
		"not hex":   {"text/plain", strings.Repeat("zz", 100), 400},
		"too large": {"text/plain", strings.Repeat("00", MaxTxBytes+1), 413},
		"bad json":  {"application/json", `{"hex":1}`, 400},
		"json huge": {"application/json", `{"hex":"` + strings.Repeat("00", MaxTxBytes+200) + `"}`, 413},
	} {
		if code, body, _ := st.post(t, "/api/tx/broadcast", tc.ctype, tc.body, nil); code != tc.code {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if len(st.n.broadcast) != 0 {
		t.Fatal("invalid input reached the node")
	}
	raw := strings.Repeat("cd", 100)
	// foreign origin: refused before anything else
	if code, _, h := st.post(t, "/api/tx/broadcast", "text/plain", raw, map[string]string{"Origin": "https://evil.example"}); code != 403 || h.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("foreign origin: %d", code)
	}
	if code, _, _ := st.post(t, "/api/wallet/sync", "application/json", `{"addresses":["`+st.A+`"]}`, map[string]string{"Origin": "null"}); code != 403 {
		t.Fatalf("null origin: %d", code)
	}
	// same origin (Origin host == Host): allowed, no CORS header
	if code, _, h := st.post(t, "/api/tx/broadcast", "text/plain", raw, map[string]string{"Origin": st.ts.URL}); code != 200 || h.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("same origin: %d %v", code, h)
	}
	// preflight
	pre := func(origin string) (int, http.Header) {
		req, _ := http.NewRequest(http.MethodOptions, st.ts.URL+"/api/tx/broadcast", nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", "POST")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Header
	}
	if code, h := pre("https://wallet.veinium.org"); code != 204 || h.Get("Access-Control-Allow-Origin") != "https://wallet.veinium.org" ||
		h.Get("Access-Control-Allow-Methods") != "POST" || h.Get("Access-Control-Allow-Headers") != "Content-Type" {
		t.Fatalf("preflight allowed: %d %v", code, h)
	}
	if code, h := pre("https://evil.example"); code != 403 || h.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("preflight foreign: %d", code)
	}
	// broadcast refreshes the mempool overlay on the next read
	st.get(t, "/api/address/"+st.A+"/utxo")
	before := st.n.calls["getrawmempool"]
	st.post(t, "/api/tx/broadcast", "text/plain", raw, nil)
	st.get(t, "/api/address/"+st.A+"/utxo")
	if st.n.calls["getrawmempool"] != before+1 {
		t.Errorf("overlay not refreshed after broadcast")
	}
}
