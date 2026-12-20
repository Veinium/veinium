package p2p

import (
	"fmt"
	"net"
	"testing"
)

// The version nonce of a node is public (it is sent to every peer), so a duplicate-connection rule based on the
// nonce alone lets anyone impersonate a node: an attacker that connects inbound with the nonce of an honest node B
// must never make this node close its own outbound connection to B (and forget B's address).

func fakePeer(s *Server, id uint64, addr, dialAddr string, inbound bool, nonce uint64) *Peer {
	a, _ := net.Pipe()
	p := &Peer{s: s, id: id, conn: a, addr: addr, dialAddr: dialAddr, inbound: inbound, quit: make(chan struct{})}
	p.remoteNonce.Store(nonce)
	p.ready.Store(true)
	s.mu.Lock()
	s.peers[id] = p
	if dialAddr != "" {
		s.outbound[dialAddr] = p
	}
	s.mu.Unlock()
	return p
}

func TestSpoofedNonceCannotDropHonestPeer(t *testing.T) {
	s := newLimitServer(t, Config{})
	const nB = 5 // B's nonce, lower than ours: the old rule kept "the link initiated by the lower nonce"
	s.nonce = 1 << 40
	honest := fakePeer(s, 1, "45.33.1.1:17740", "45.33.1.1:17740", false, nB)
	attacker := fakePeer(s, 2, "46.7.7.7:50123", "", true, 0)
	if drop := s.duplicateToDrop(attacker, nB); drop == honest {
		t.Fatal("an inbound peer from another IP claiming B's nonce made the node drop its outbound link to B")
	}
	// the attacker squats B's nonce first, then the node dials the real B: B must not be dropped either
	s2 := newLimitServer(t, Config{})
	s2.nonce = 1 << 40
	fakePeer(s2, 1, "46.7.7.7:50123", "", true, nB)
	realB := fakePeer(s2, 2, "45.33.1.1:17740", "45.33.1.1:17740", false, 0)
	if drop := s2.duplicateToDrop(realB, nB); drop == realB {
		t.Fatal("an inbound peer squatting B's nonce made the node drop (and forget) the real B it dialed")
	}
}

func TestDuplicateLinksOfOneHostAreStillMerged(t *testing.T) {
	// two links with the same nonce AND the same remote IP really are the same node: one of them is closed,
	// and both ends choose the same one (the link initiated by the lower nonce stays)
	s := newLimitServer(t, Config{})
	s.nonce = 100
	out := fakePeer(s, 1, "45.33.1.1:17740", "45.33.1.1:17740", false, 5)
	in := fakePeer(s, 2, "45.33.1.1:40000", "", true, 0)
	if drop := s.duplicateToDrop(in, 5); drop != out {
		t.Fatalf("remote nonce 5 < ours 100: the link it initiated (inbound) stays, ours is closed; got %v", drop)
	}
	s.nonce = 1
	if drop := s.duplicateToDrop(in, 5); drop != in {
		t.Fatal("our nonce is lower: our outbound link stays, the inbound one is closed")
	}
}

// One IPv6 /64 is one source for the inbound limit, exactly like one IPv4 address.
func TestInboundLimitCountsIPv6Slash64(t *testing.T) {
	s := newLimitServer(t, Config{})
	for i := 0; i < MaxInboundPerIP; i++ {
		fakePeer(s, uint64(10+i), fmt.Sprintf("[2a01:e0a:1:2::%x]:5000", i+1), "", true, uint64(100+i))
	}
	s.mu.Lock()
	sameNet := s.inboundSlotLocked("2a01:e0a:1:2:ffff::9")
	otherNet := s.inboundSlotLocked("2a01:e0a:1:3::1")
	v4 := s.inboundSlotLocked("45.33.1.1")
	s.mu.Unlock()
	if sameNet {
		t.Fatalf("a fifth address of the same /64 got an inbound slot (limit %d)", MaxInboundPerIP)
	}
	if !otherNet || !v4 {
		t.Fatal("another /64 or an IPv4 address was refused")
	}
}
