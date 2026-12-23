package p2p

import (
	"io"
	"log"
	"testing"
)

// Failed randomx parent PoW from inbound peers is counted per IPv4 /24 or IPv6 /48: past RandomXBadPowPerGroup
// failures, randomx blocks from inbound peers of that network are dropped unverified. Outbound peers (the node's own
// choice, its sync path) are never counted nor muted, even inside a muted range; other networks and loopback are not
// affected. An honest inbound peer in a muted range only loses relay of its randomx blocks for RandomXBadPowMute.
func TestRandomXBadPowPerWideGroup(t *testing.T) {
	if g := wideGroup("203.0.113.77"); g != "203.0.113.0/24" {
		t.Fatalf("v4 group %q", g)
	}
	if g := wideGroup("2001:db8:aa:1::5"); g != "2001:db8:aa::/48" {
		t.Fatalf("v6 group %q", g)
	}
	s := &Server{log: log.New(io.Discard, "", 0)}
	peer := func(addr string) *Peer { return &Peer{s: s, addr: addr, inbound: true} }
	// Each failure from a different /64 of one /48 (each such /64 is a separate ban key).
	for i := range RandomXBadPowPerGroup {
		p := peer("[2001:db8:aa:" + string(rune('1'+i)) + "::1]:17740")
		if p.randomXGroupMuted() {
			t.Fatalf("muted after %d failures", i)
		}
		p.noteRandomXBadPow()
	}
	if peer("[2001:db8:aa:9::1]:17740").randomXGroupMuted() {
		t.Fatal("muted at the limit")
	}
	peer("[2001:db8:aa:a::1]:17740").noteRandomXBadPow()
	if !peer("[2001:db8:aa:ff::2]:17740").randomXGroupMuted() {
		t.Fatal("not muted past the limit")
	}
	out := &Peer{s: s, addr: "[2001:db8:aa:ff::3]:17740"} // outbound, same muted /48
	if out.randomXGroupMuted() {
		t.Fatal("outbound peer in a muted range muted")
	}
	// Failures relayed by outbound peers are not counted.
	outV4 := &Peer{s: s, addr: "198.51.100.7:17740"}
	for range 2 * RandomXBadPowPerGroup {
		outV4.noteRandomXBadPow()
	}
	if peer("198.51.100.8:17740").randomXGroupMuted() {
		t.Fatal("outbound failures muted a range")
	}
	if peer("[2001:db8:bb::1]:17740").randomXGroupMuted() || peer("203.0.113.5:17740").randomXGroupMuted() {
		t.Fatal("another network muted")
	}
	lo := peer("127.0.0.1:17740")
	for range 2 * RandomXBadPowPerGroup {
		lo.noteRandomXBadPow()
	}
	if lo.randomXGroupMuted() {
		t.Fatal("loopback muted")
	}
}
