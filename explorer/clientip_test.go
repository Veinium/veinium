package explorer

import (
	"net/http/httptest"
	"testing"
)

// The per-client limits must key on the address the trusted proxy appended, never on what the client sent.
func TestClientIPCannotBeForged(t *testing.T) {
	s := &Server{cfg: Config{TrustProxy: true}}
	req := func(remote string, xff ...string) string {
		r := httptest.NewRequest("GET", "/api/fee", nil)
		r.RemoteAddr = remote
		for _, v := range xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		return s.clientIP(r)
	}
	// nginx appends the real client to whatever the client sent
	if got := req("100.64.0.1:5000", "198.51.100.7, 203.0.113.9"); got != "203.0.113.9" {
		t.Fatalf("forged first entry was used: %q", got)
	}
	if got := req("100.64.0.1:5000", "198.51.100.7", "1.2.3.4 , 203.0.113.9"); got != "203.0.113.9" {
		t.Fatalf("several header lines: %q", got)
	}
	if got := req("100.64.0.1:5000", "garbage, 203.0.113.9, also-garbage"); got != "203.0.113.9" {
		t.Fatalf("invalid entries are skipped from the right: %q", got)
	}
	if got := req("192.0.2.4:5000"); got != "192.0.2.4" {
		t.Fatalf("no header: %q", got)
	}
	// one IPv6 subscriber (/64) is one client
	a, b := req("[::1]:1", "2001:db8:1:2:aaaa::1"), req("[::1]:1", "2001:db8:1:2:bbbb::9")
	if a != b || a != "2001:db8:1:2::/64" {
		t.Fatalf("ipv6 /64 grouping: %q %q", a, b)
	}
	if c := req("[::1]:1", "2001:db8:1:3::1"); c == a {
		t.Fatal("different /64 share a key")
	}
	// without a trusted proxy the header is ignored entirely
	s2 := &Server{cfg: Config{}}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.4:5000"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := s2.clientIP(r); got != "192.0.2.4" {
		t.Fatalf("untrusted header used: %q", got)
	}
}
