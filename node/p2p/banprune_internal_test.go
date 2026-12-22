package p2p

import (
	"fmt"
	"testing"
	"time"
)

// The ban list is capped and expired entries are swept at each ban (report of 2026-12-22: it grew without bound
// and was rewritten whole to disk at every ban).
func TestBanListIsPrunedAndCapped(t *testing.T) {
	s := newLimitServer(t, Config{})
	s.mu.Lock()
	for i := 0; i < 500; i++ {
		s.bans[fmt.Sprintf("198.51.%d.%d", i/250, i%250+1)] = time.Now().Add(-time.Minute) // expired
	}
	for i := 0; i < MaxBans+50; i++ {
		s.bans[fmt.Sprintf("2001:db8:%x:%x::", i>>16, i&0xffff)] = time.Now().Add(time.Hour + time.Duration(i)*time.Second)
	}
	s.mu.Unlock()
	if err := s.Ban("203.0.113.7", 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	n := len(s.bans)
	_, newest := s.bans["203.0.113.7"]
	_, expired := s.bans["198.51.0.1"]
	_, soonest := s.bans["2001:db8::"]
	s.mu.Unlock()
	if n != MaxBans || !newest || expired || soonest {
		t.Fatalf("bans %d (want %d), new ban kept %v, expired kept %v, soonest-ending kept %v", n, MaxBans, newest, expired, soonest)
	}
}
