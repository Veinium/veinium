package walletui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeNode is a minimal veiniumd JSON-RPC stand-in (Bitcoin Core semantics for the wallet calls the UI uses).
type fakeNode struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	user      string
	pass      string
	chain     string
	blocks    int64
	balance   string
	encrypted bool
	unlocked  int64 // unlocked_until
	passwd    string
	labels    map[string]string
	mine      map[string]bool // our addresses (value: change?)
	change    map[string]bool
	utxos     []map[string]any
	txs       []map[string]any // oldest first
	nextAddr  int
	calls     []string
	raw       map[string][]json.RawMessage // last params per method
	errs      map[string]*RPCError         // injected errors
	backups   []string
	down      bool
}

func newFakeNode(t *testing.T) *fakeNode {
	f := &fakeNode{t: t, user: "u", pass: "p", chain: "testnet", blocks: 120, balance: "12.50000000", passwd: "correct horse",
		labels: map[string]string{}, mine: map[string]bool{}, change: map[string]bool{}, raw: map[string][]json.RawMessage{},
		errs: map[string]*RPCError{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// addr returns a 35-character base58 string starting with 't' (no '0' in base58).
func (f *fakeNode) addr(i int) string {
	return "tFakeAddr" + strings.ReplaceAll(fmt.Sprintf("%026d", i), "0", "z")
}

func (f *fakeNode) newAddr() string {
	f.nextAddr++
	a := f.addr(f.nextAddr)
	f.mine[a] = true
	return a
}

func (f *fakeNode) called(m string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == m {
			return true
		}
	}
	return false
}

func (f *fakeNode) serve(w http.ResponseWriter, r *http.Request) {
	u, p, ok := r.BasicAuth()
	f.mu.Lock()
	wantU, wantP, down := f.user, f.pass, f.down
	f.mu.Unlock()
	if down {
		hj, _ := w.(http.Hijacker)
		c, _, _ := hj.Hijack()
		c.Close()
		return
	}
	if !ok || u != wantU || p != wantP {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var req struct {
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(400)
		return
	}
	f.mu.Lock()
	f.calls = append(f.calls, req.Method)
	f.raw[req.Method] = req.Params
	res, rerr := f.handle(req.Method, req.Params)
	f.mu.Unlock()
	if rerr != nil {
		w.WriteHeader(500)
		json.NewEncoder(w).Encode(map[string]any{"result": nil, "error": rerr, "id": 1})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"result": res, "error": nil, "id": 1})
}

func pstr(ps []json.RawMessage, i int) string {
	if i >= len(ps) {
		return ""
	}
	var s string
	json.Unmarshal(ps[i], &s)
	return s
}

func pint(ps []json.RawMessage, i int, def int) int {
	if i >= len(ps) {
		return def
	}
	var n int
	if json.Unmarshal(ps[i], &n) != nil {
		return def
	}
	return n
}

// handle runs with f.mu held.
func (f *fakeNode) handle(method string, ps []json.RawMessage) (any, *RPCError) {
	if e := f.errs[method]; e != nil {
		return nil, e
	}
	switch method {
	case "getblockchaininfo":
		return map[string]any{"chain": f.chain, "blocks": f.blocks, "headers": f.blocks, "initialblockdownload": false,
			"time": 1797000000, "bestblockhash": "00ab", "lastfinal": map[string]any{"hash": "00", "height": f.blocks - 10}}, nil
	case "getblockcount":
		return f.blocks, nil
	case "getpeerinfo":
		return []any{map[string]any{"inbound": false, "synced_headers": f.blocks, "startingheight": f.blocks}}, nil
	case "getnetworkinfo":
		return map[string]any{"subversion": "/Veinium:0.1.0/", "connections": 1}, nil
	case "getmempoolinfo":
		return map[string]any{"size": 2}, nil
	case "getwalletinfo":
		m := map[string]any{"balance": json.Number(f.balance), "unconfirmed_balance": 0, "immature_balance": json.Number("50.00000000"),
			"txcount": len(f.txs), "keypoolsize": 100, "paytxfee": json.Number("0.00002000"), "encrypted": f.encrypted}
		if f.encrypted {
			m["unlocked_until"] = f.unlocked
		}
		return m, nil
	case "getmininginfo":
		algo := func(fam string) map[string]any {
			return map[string]any{"difficulty": 0.5, "reward": json.Number("10.00000000"), "family": fam, "direct": fam == "asic", "networkhashps": 1234.5}
		}
		return map[string]any{"blocks": f.blocks, "chain": f.chain, "chainid": 22094, "pooledtx": 0,
			"algos": map[string]any{"sha256d": algo("asic"), "scrypt": algo("asic"), "kawpow": algo("gpu")}}, nil
	case "estimatesmartfee":
		return map[string]any{"feerate": json.Number("0.00001000"), "blocks": pint(ps, 0, 2)}, nil
	case "getnewaddress":
		a := f.newAddr()
		if l := pstr(ps, 0); l != "" {
			f.labels[a] = l
		}
		return a, nil
	case "setlabel":
		f.labels[pstr(ps, 0)] = pstr(ps, 1)
		return nil, nil
	case "listlabels":
		set := map[string]bool{}
		out := []string{}
		for _, l := range f.labels {
			if !set[l] {
				set[l] = true
				out = append(out, l)
			}
		}
		return out, nil
	case "getaddressesbylabel":
		out := map[string]any{}
		for a, l := range f.labels {
			if l == pstr(ps, 0) {
				out[a] = map[string]any{"purpose": "receive"}
			}
		}
		if len(out) == 0 {
			return nil, &RPCError{Code: -11, Message: "No addresses with label " + pstr(ps, 0)}
		}
		return out, nil
	case "validateaddress":
		a := pstr(ps, 0)
		if len(a) < 26 || a[0] != 't' {
			return map[string]any{"isvalid": false, "address": a}, nil
		}
		return map[string]any{"isvalid": true, "address": a, "ismine": f.mine[a] || f.change[a], "ischange": f.change[a], "label": f.labels[a]}, nil
	case "listunspent":
		return f.utxos, nil
	case "listtransactions":
		count, skip := pint(ps, 1, 10), pint(ps, 2, 0)
		end := len(f.txs) - skip
		if end <= 0 {
			return []any{}, nil
		}
		return f.txs[max(end-count, 0):end], nil
	case "gettransaction":
		id := pstr(ps, 0)
		for _, t := range f.txs {
			if t["txid"] == id {
				return map[string]any{"txid": id, "amount": t["amount"], "confirmations": t["confirmations"], "time": t["time"],
					"details": []any{map[string]any{"address": t["address"], "category": t["category"], "amount": t["amount"], "vout": 0}},
					"hex":     "0100"}, nil
			}
		}
		return nil, &RPCError{Code: -5, Message: "Invalid or non-wallet transaction id"}
	case "sendtoaddress":
		if f.encrypted && f.unlocked == 0 {
			return nil, &RPCError{Code: -13, Message: "Error: Please enter the wallet passphrase with walletpassphrase first."}
		}
		return "ab" + fmt.Sprintf("%062d", len(f.calls)), nil
	case "encryptwallet":
		if f.encrypted {
			return nil, &RPCError{Code: -15, Message: "Error: running with an encrypted wallet, but encryptwallet was called."}
		}
		f.encrypted, f.passwd = true, pstr(ps, 0)
		return "wallet encrypted", nil
	case "walletpassphrase":
		if !f.encrypted {
			return nil, &RPCError{Code: -15, Message: "Error: running with an unencrypted wallet"}
		}
		if pstr(ps, 0) != f.passwd {
			return nil, &RPCError{Code: -14, Message: "Error: The wallet passphrase entered was incorrect."}
		}
		f.unlocked = 4102444800
		return nil, nil
	case "walletlock":
		f.unlocked = 0
		return nil, nil
	case "walletpassphrasechange":
		if pstr(ps, 0) != f.passwd {
			return nil, &RPCError{Code: -14, Message: "Error: The wallet passphrase entered was incorrect."}
		}
		f.passwd = pstr(ps, 1)
		return nil, nil
	case "backupwallet":
		f.backups = append(f.backups, pstr(ps, 0))
		return nil, nil
	case "generatetoaddress":
		if f.chain == "mainnet" {
			return nil, &RPCError{Code: -32601, Message: "generatetoaddress is only available on regtest/testnet"}
		}
		f.blocks++
		return []string{fmt.Sprintf("%064x", f.blocks)}, nil
	case "getblockheader":
		return map[string]any{"height": f.blocks}, nil
	case "stop":
		return "stopping", nil
	}
	return nil, &RPCError{Code: -32601, Message: "Method not found"}
}
