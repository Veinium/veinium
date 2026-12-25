package p2p

import (
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/mempool"
)

func TestDNSSeeding(t *testing.T) {
	clk := testutil.NewClock()
	c := testutil.OpenChain(t, t.TempDir(), clk)
	defer c.Close()
	p := consensus.RegTestParams()
	old := DNSSeeds[p.Name]
	DNSSeeds[p.Name] = []string{"seed.invalid"}
	defer func() { DNSSeeds[p.Name] = old }()
	s := New(Config{Params: p, Log: testutil.Logger(t)}, c, mempool.New(c))
	asked := ""
	s.lookupHost = func(h string) ([]string, error) {
		asked = h
		return []string{"45.33.1.7", "bogus", "45.33.1.8", "10.0.0.9", "127.0.0.1"}, nil
	}
	s.seed()
	if asked != "seed.invalid" || s.AddrCount() != 2 {
		t.Fatalf("dns seeding: asked %q, %d addresses", asked, s.AddrCount())
	}
	// Not repeated while the book is non-empty.
	asked = ""
	s.lastSeed = s.lastSeed.Add(-2 * seedRetry)
	s.seed()
	if asked != "" {
		t.Fatal("seeded again with a non-empty book")
	}
	// NoDNSSeed.
	s2 := New(Config{Params: p, Log: testutil.Logger(t), NoDNSSeed: true}, c, nil)
	s2.lookupHost = func(string) ([]string, error) { t.Fatal("lookup with NoDNSSeed"); return nil, nil }
	s2.seed()
}

func TestAddrBookBounds(t *testing.T) {
	clk := testutil.NewClock()
	c := testutil.OpenChain(t, t.TempDir(), clk)
	defer c.Close()
	// AllowLocalAddrs: the bounds of the book itself are tested here with test-cluster addresses (the routable-only
	// rules of public networks are in outbound_limit_internal_test.go)
	s := New(Config{Params: consensus.RegTestParams(), Log: testutil.Logger(t), AllowLocalAddrs: true}, c, nil)
	var as []NetAddr
	for i := 0; i < maxAddrBook+50; i++ {
		as = append(as, NetAddr{Time: uint32(1_700_000_000 + i), IP: []byte{10, byte(i >> 16), byte(i >> 8), byte(i)}, Port: 1})
	}
	s.addAddrs(as)
	if s.AddrCount() != maxAddrBook {
		t.Fatalf("book size %d", s.AddrCount())
	}
	if _, ok := s.addrs["10.0.0.0:1"]; ok {
		t.Fatal("oldest address not evicted")
	}
	if fresh := s.addAddrs([]NetAddr{{IP: []byte{0, 0, 0, 0}, Port: 5}, {IP: []byte{10, 0, 0, 200}, Port: 0}}); len(fresh) != 0 {
		t.Fatal("unroutable addresses accepted")
	}
}

// A fresh install must find the network on its own: mainnet and testnet ship a DNS seed, regtest none.
func TestPublicNetworksHaveDNSSeeds(t *testing.T) {
	for _, n := range []string{"mainnet", "testnet"} {
		if len(DNSSeeds[n]) == 0 {
			t.Fatalf("%s has no DNS seed: a new node never finds peers", n)
		}
	}
	if len(DNSSeeds["regtest"]) != 0 {
		t.Fatal("regtest must not seed")
	}
}
