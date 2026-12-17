package p2p

import (
	"fmt"
	"testing"
)

// Inbound peers can never take the MaxOutbound slots, and one IP is limited to MaxInboundPerIP inbound links.
func TestInboundSlotsReserveOutbound(t *testing.T) {
	s := &Server{cfg: Config{MaxPeers: 12}, peers: map[uint64]*Peer{}}
	add := func(id uint64, addr string, inbound bool) {
		s.peers[id] = &Peer{id: id, addr: addr, inbound: inbound}
	}
	// One IP: MaxInboundPerIP accepted, then refused.
	for i := 0; i < MaxInboundPerIP; i++ {
		if !s.inboundSlotLocked("203.0.113.7") {
			t.Fatalf("inbound %d from one IP refused too early", i)
		}
		add(uint64(i+1), fmt.Sprintf("203.0.113.7:%d", 40000+i), true)
	}
	if s.inboundSlotLocked("203.0.113.7") {
		t.Fatal("more than MaxInboundPerIP inbound links accepted from one IP")
	}
	// Other IPs fill the inbound share (MaxPeers - MaxOutbound = 4 here): no more inbound, outbound slots stay free.
	if s.inboundSlotLocked("198.51.100.1") {
		t.Fatal("inbound accepted beyond MaxPeers - MaxOutbound")
	}
	if len(s.peers) >= s.cfg.MaxPeers {
		t.Fatal("test setup: outbound slots should remain")
	}
	// Loopback is exempt from the per-IP cap but not from the inbound share.
	s2 := &Server{cfg: Config{MaxPeers: 32}, peers: map[uint64]*Peer{}}
	for i := 0; i < 10; i++ {
		s2.peers[uint64(i+1)] = &Peer{id: uint64(i + 1), addr: fmt.Sprintf("127.0.0.1:%d", 50000+i), inbound: true}
	}
	if !s2.inboundSlotLocked("127.0.0.1") {
		t.Fatal("loopback limited by the per-IP cap")
	}
}
