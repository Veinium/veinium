package rpc_test

import (
	"strings"
	"testing"
)

func TestSendMany(t *testing.T) {
	tn := startNode(t, "u", "p")
	var addr string
	tn.call(t, &addr, "getnewaddress")
	var hashes []string
	tn.call(t, &hashes, "generatetoaddress", 105, addr)

	var a1, a2, a3 string
	tn.call(t, &a1, "getnewaddress")
	tn.call(t, &a2, "getnewaddress")
	tn.call(t, &a3, "getnewaddress")
	var txid string
	tn.call(t, &txid, "sendmany", "", map[string]any{a1: 1.25, a2: "0.5", a3: 0.00100000})
	var txj map[string]any
	tn.call(t, &txj, "getrawtransaction", txid, true)
	got := map[string]float64{}
	for _, o := range txj["vout"].([]any) {
		m := o.(map[string]any)
		spk := m["scriptPubKey"].(map[string]any)
		if a, ok := spk["address"].(string); ok {
			got[a] += m["value"].(float64)
		}
	}
	if got[a1] != 1.25 || got[a2] != 0.5 || got[a3] != 0.001 {
		t.Fatalf("outputs %v", got)
	}

	// Errors: empty object, bad address, dust, non-object, insufficient funds.
	if err := tn.try(t, nil, "sendmany", "", map[string]any{}); err == nil || !strings.Contains(err.Error(), "-8") {
		t.Fatalf("empty: %v", err)
	}
	if err := tn.try(t, nil, "sendmany", "", map[string]any{"bogus": 1}); err == nil || !strings.Contains(err.Error(), "-5") {
		t.Fatalf("bad address: %v", err)
	}
	if err := tn.try(t, nil, "sendmany", "", map[string]any{a1: 0.00000001}); err == nil {
		t.Fatal("dust accepted")
	}
	if err := tn.try(t, nil, "sendmany", "", []any{a1, 1}); err == nil {
		t.Fatal("array accepted")
	}
	if err := tn.try(t, nil, "sendmany", "", map[string]any{a1: 1000000}); err == nil || !strings.Contains(err.Error(), "-6") {
		t.Fatalf("insufficient funds: %v", err)
	}
}
