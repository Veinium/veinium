package rpc_test

import (
	"strings"
	"testing"
)

// A node with no peers, an old tip and bans must say so: getblockchaininfo used to report warnings "" and
// verificationprogress 1 in that state (GitHub issue 16).
func TestWarningsShowAStalledNode(t *testing.T) {
	tn := startNode(t, "u", "p")
	var addr string
	tn.call(t, &addr, "getnewaddress")
	var hashes []string
	tn.call(t, &hashes, "generatetoaddress", 5, addr)

	var info map[string]any
	tn.call(t, &info, "getblockchaininfo")
	if w := info["warnings"].(string); w != "no peers connected" {
		t.Fatalf("fresh tip, no peers: warnings %q", w)
	}
	if info["verificationprogress"].(float64) != 1 {
		t.Fatalf("fresh tip: verificationprogress %v", info["verificationprogress"])
	}

	if err := tn.n.P2P.Ban("10.1.2.3", 3600e9); err != nil {
		t.Fatal(err)
	}
	tn.clk.Advance(3 * 24 * 3600) // the tip is now three days old
	tn.call(t, &info, "getblockchaininfo")
	w := info["warnings"].(string)
	for _, want := range []string{"no peers connected", "1 peer address(es) banned", "hours old"} {
		if !strings.Contains(w, want) {
			t.Fatalf("warnings %q lacks %q", w, want)
		}
	}
	if vp := info["verificationprogress"].(float64); vp <= 0 || vp >= 1 {
		t.Fatalf("stale tip: verificationprogress %v, want between 0 and 1", vp)
	}
	var net, mining map[string]any
	tn.call(t, &net, "getnetworkinfo")
	tn.call(t, &mining, "getmininginfo")
	if net["warnings"] != w || mining["warnings"] != w {
		t.Fatalf("warnings differ: network %q, mining %q, chain %q", net["warnings"], mining["warnings"], w)
	}
}
