package p2p

import (
	"io"
	"log"
	"testing"
	"time"
)

// A ban covers the whole /64 of an IPv6 address (one subscriber), and exactly one IPv4 address.
func TestBanCoversIPv6Slash64(t *testing.T) {
	s := &Server{bans: map[string]time.Time{}, peers: map[uint64]*Peer{}, log: log.New(io.Discard, "", 0)}
	if err := s.Ban("2001:db8:1:2:aaaa::1", time.Hour); err != nil {
		t.Fatal(err)
	}
	if !s.IsBanned("2001:db8:1:2:ffff:ffff:ffff:fffe") || !s.IsBanned("2001:db8:1:2::") {
		t.Fatal("another address of the same /64 is not banned")
	}
	if s.IsBanned("2001:db8:1:3::1") {
		t.Fatal("the next /64 is banned")
	}
	if len(s.bans) != 1 {
		t.Fatalf("%d entries", len(s.bans))
	}
	if err := s.Ban("2001:db8:1:2:bbbb::2", time.Hour); err != nil || len(s.bans) != 1 {
		t.Fatalf("second address of the /64: %v, %d entries", err, len(s.bans))
	}
	if !s.Unban("2001:db8:1:2:cccc::3") || s.IsBanned("2001:db8:1:2:aaaa::1") {
		t.Fatal("unban by any address of the /64")
	}
	if err := s.Ban("203.0.113.7", time.Hour); err != nil {
		t.Fatal(err)
	}
	if !s.IsBanned("203.0.113.7") || !s.IsBanned("::ffff:203.0.113.7") || s.IsBanned("203.0.113.8") {
		t.Fatal("IPv4 ban")
	}
}
