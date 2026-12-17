package rpc_test

import (
	"strings"
	"testing"
)

// An algo that mined the last MaxConsecutive (6) blocks gets no work until another algo extends the tip: the node
// must not hand out templates that can never become valid blocks (testnet3 demo, 16/12).
func TestAlgoRestingAfterMaxConsecutive(t *testing.T) {
	tn := startNode(t, "u", "p")
	var addr string
	tn.call(t, &addr, "getnewaddress")
	var hashes []string
	tn.call(t, &hashes, "generatetoaddress", 1, addr, "scrypt") // break any sha256d run from genesis
	for i := 0; i < 6; i++ {
		tn.call(t, &hashes, "generatetoaddress", 1, addr, "sha256d")
	}
	err := tn.try(t, nil, "generatetoaddress", 1, addr, "sha256d")
	if err == nil || !strings.Contains(err.Error(), "resting") {
		t.Fatalf("7th consecutive sha256d: want resting error, got %v", err)
	}
	if err := tn.try(t, nil, "createauxblock", addr, "sha256d"); err == nil || !strings.Contains(err.Error(), "resting") {
		t.Fatalf("createauxblock sha256d at the limit: want resting error, got %v", err)
	}
	var gbt map[string]any
	if err := tn.try(t, &gbt, "getblocktemplate", map[string]any{"rules": []string{}, "algo": "sha256d"}); err == nil || !strings.Contains(err.Error(), "resting") {
		t.Fatalf("getblocktemplate sha256d at the limit: want resting error, got %v", err)
	}
	// Another algo is still served, and once it extends the tip sha256d is back.
	tn.call(t, &hashes, "generatetoaddress", 1, addr, "scrypt")
	tn.call(t, &hashes, "generatetoaddress", 1, addr, "sha256d")
}
