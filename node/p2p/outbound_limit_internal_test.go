package p2p

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/mempool"
)

// Outbound limits of the connection manager (security report of 2026-12-20): a peer must not be able to make the
// node dial more than its outbound deficit, dial into loopback / private networks, fill the address book alone, or
// stall the manager with dead addresses.

func newLimitServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	c := testutil.OpenChain(t, t.TempDir(), testutil.NewClock())
	t.Cleanup(func() { c.Close() })
	cfg.Params = consensus.RegTestParams()
	cfg.Log = log.New(io.Discard, "", 0)
	if cfg.DialInterval == 0 {
		cfg.DialInterval = time.Hour // lastDial entries never expire during a test
	}
	return New(cfg, c, mempool.New(c))
}

// publicAddr returns distinct routable addresses spread over many /16 groups.
func publicAddr(i int) NetAddr {
	return NetAddr{Services: 1, IP: net.IPv4(byte(11+i/250%200), byte(i%250), 7, byte(1+i%200)), Port: 17740}
}

func fillBook(s *Server, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 0; len(s.addrs) < n; i++ {
		s.addAddrLocked(publicAddr(i))
	}
}

func TestDialPassBoundedByOutboundDeficit(t *testing.T) {
	s := newLimitServer(t, Config{})
	fillBook(s, maxAddrBook)
	if n := s.AddrCount(); n != maxAddrBook {
		t.Fatalf("book holds %d addresses, want %d", n, maxAddrBook)
	}
	var dials atomic.Int64
	s.dial = func(string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("connection refused")
	}
	s.dialPass()
	if n := dials.Load(); n != MaxOutbound {
		t.Fatalf("one pass dialed %d addresses, want exactly the outbound deficit %d", n, MaxOutbound)
	}
	// every further pass stays bounded as well, whatever the size of the book
	s.cfg.DialInterval = time.Nanosecond
	for i := 0; i < 20; i++ {
		before := dials.Load()
		s.dialPass()
		if d := dials.Load() - before; d > MaxOutbound {
			t.Fatalf("pass %d dialed %d addresses, limit %d", i, d, MaxOutbound)
		}
	}
	time.Sleep(20 * time.Millisecond) // well past 3 x DialInterval, whatever the clock resolution
	s.dialPass()
	s.mu.Lock()
	nLast := len(s.lastDial)
	s.mu.Unlock()
	if nLast > MaxOutbound {
		t.Fatalf("lastDial keeps %d entries, want at most %d (old dial times are pruned)", nLast, MaxOutbound)
	}
}

func TestOutboundNeverExceedsLimits(t *testing.T) {
	s := newLimitServer(t, Config{})
	fillBook(s, 600)
	var mu sync.Mutex
	var remotes []net.Conn
	var dials atomic.Int64
	s.dial = func(string) (net.Conn, error) { // every address answers
		dials.Add(1)
		a, b := net.Pipe()
		mu.Lock()
		remotes = append(remotes, b)
		mu.Unlock()
		go io.Copy(io.Discard, b)
		return a, nil
	}
	defer func() {
		s.mu.Lock()
		peers := make([]*Peer, 0, len(s.peers))
		for _, p := range s.peers {
			peers = append(peers, p)
		}
		s.mu.Unlock()
		for _, p := range peers {
			p.disconnect("test done")
		}
		mu.Lock()
		for _, c := range remotes {
			c.Close()
		}
		mu.Unlock()
		s.wg.Wait()
	}()
	s.cfg.DialInterval = time.Nanosecond
	for i := 0; i < 30; i++ {
		s.dialPass()
		s.mu.Lock()
		nOut, nPeers := len(s.outbound), len(s.peers)
		s.mu.Unlock()
		if nOut > MaxOutbound || nPeers > MaxOutbound {
			t.Fatalf("pass %d: %d outbound / %d peers, limit %d", i, nOut, nPeers, MaxOutbound)
		}
	}
	if n := dials.Load(); n != MaxOutbound {
		t.Fatalf("%d dials for %d outbound slots: full nodes must not dial at all", n, MaxOutbound)
	}
	// the inbound share of the peer table is untouched: MaxPeers - MaxOutbound slots remain for inbound peers
	s.mu.Lock()
	ok := s.inboundSlotLocked("8.8.8.8")
	s.mu.Unlock()
	if !ok {
		t.Fatal("no inbound slot left although only the outbound slots are used")
	}
}

func TestConnectRefusedWhenPeerTableFull(t *testing.T) {
	s := newLimitServer(t, Config{MaxPeers: 4})
	s.mu.Lock()
	for i := 0; i < 4; i++ {
		s.peers[uint64(1000+i)] = &Peer{id: uint64(1000 + i), addr: fmt.Sprintf("9.9.9.%d:17740", i), inbound: true}
	}
	s.mu.Unlock()
	var dials atomic.Int64
	s.dial = func(string) (net.Conn, error) { dials.Add(1); return nil, errors.New("unreachable") }
	if err := s.Connect("20.1.2.3:17740"); !errors.Is(err, ErrPeerSlotsFull) {
		t.Fatalf("Connect on a full node: %v, want ErrPeerSlotsFull", err)
	}
	fillBook(s, 50)
	s.dialPass()
	if n := dials.Load(); n != 0 {
		t.Fatalf("a full node opened %d TCP connections", n)
	}
	s.mu.Lock()
	s.peers = map[uint64]*Peer{}
	s.mu.Unlock()
}

func TestGossipRejectsNonRoutableAddresses(t *testing.T) {
	s := newLimitServer(t, Config{})
	bad := []string{"127.0.0.1", "127.8.9.1", "10.1.2.3", "172.16.0.9", "172.31.255.1", "192.168.1.1", "169.254.10.10",
		"100.64.0.1", "100.104.181.118", "0.1.2.3", "224.0.0.1", "240.0.0.1", "255.255.255.255", "192.0.2.5",
		"198.51.100.7", "203.0.113.9", "198.18.0.1", "192.0.0.8", "::1", "fe80::1", "fc00::1", "fd12:3456::1",
		"ff02::1", "2001:db8::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:192.168.0.1", "64:ff9b::1", "::"}
	for _, ip := range bad {
		if s.addAddrs([]NetAddr{{Services: 1, IP: net.ParseIP(ip), Port: 17740}}) != nil {
			t.Errorf("gossiped %s was stored", ip)
		}
	}
	for _, port := range []uint16{0, 22, 25, 80, 443, 1023} {
		if s.addAddrs([]NetAddr{{Services: 1, IP: net.ParseIP("45.33.1.1"), Port: port}}) != nil {
			t.Errorf("gossiped system port %d was stored", port)
		}
	}
	good := []string{"45.33.1.1", "100.63.255.255", "100.128.0.1", "172.15.0.1", "172.32.0.1", "192.167.1.1",
		"2a01:4f8::1", "2607:f8b0::1"}
	for _, ip := range good {
		if len(s.addAddrs([]NetAddr{{Services: 1, IP: net.ParseIP(ip), Port: 17740}})) != 1 {
			t.Errorf("routable %s was rejected", ip)
		}
	}
	if n := s.AddrCount(); n != len(good) {
		t.Fatalf("book holds %d addresses, want %d", n, len(good))
	}
	// regtest / test clusters keep the old behaviour
	local := newLimitServer(t, Config{AllowLocalAddrs: true})
	if len(local.addAddrs([]NetAddr{{Services: 1, IP: net.ParseIP("127.0.0.1"), Port: 80}})) != 1 {
		t.Fatal("AllowLocalAddrs must accept loopback addresses")
	}
}

func TestAddressBookSharePerHostAndGroup(t *testing.T) {
	s := newLimitServer(t, Config{})
	var as []NetAddr
	for port := 20000; port < 21000; port++ { // one peer gossips 1000 ports of one IP
		as = append(as, NetAddr{Services: 1, IP: net.ParseIP("45.33.1.1"), Port: uint16(port)})
	}
	if n := len(s.addAddrs(as)); n != maxAddrPerHost {
		t.Fatalf("%d entries stored for one host, want %d", n, maxAddrPerHost)
	}
	as = as[:0]
	for i := 0; i < 1000; i++ { // ...then 1000 hosts of one /16
		as = append(as, NetAddr{Services: 1, IP: net.IPv4(46, 7, byte(i/250), byte(1+i%250)), Port: 17740})
	}
	if n := len(s.addAddrs(as)); n != maxAddrPerGroup {
		t.Fatalf("%d entries stored for one /16, want %d", n, maxAddrPerGroup)
	}
}

func TestBookDialsAreDiverse(t *testing.T) {
	s := newLimitServer(t, Config{})
	s.mu.Lock()
	for i := 0; i < maxAddrPerGroup; i++ { // attacker: one /16
		s.addAddrLocked(NetAddr{Services: 1, IP: net.IPv4(46, 7, 1, byte(1+i)), Port: 17740})
	}
	for i := 0; i < 3; i++ { // three honest nodes elsewhere
		s.addAddrLocked(NetAddr{Services: 1, IP: net.IPv4(byte(60+i), 1, 1, 1), Port: 17740})
	}
	s.mu.Unlock()
	var mu sync.Mutex
	perGroup := map[string]int{}
	s.dial = func(a string) (net.Conn, error) {
		mu.Lock()
		perGroup[netGroup(net.ParseIP(hostOf(a)))]++
		mu.Unlock()
		return nil, errors.New("refused")
	}
	s.dialPass()
	if perGroup["46.7"] > maxOutboundPerGroup {
		t.Fatalf("%d dials into one /16, limit %d", perGroup["46.7"], maxOutboundPerGroup)
	}
	if got := perGroup["60.1"] + perGroup["61.1"] + perGroup["62.1"]; got != 3 {
		t.Fatalf("only %d of the 3 other networks were dialed: %v", got, perGroup)
	}
}

func TestDeadAddressesDoNotStallTheManager(t *testing.T) {
	s := newLimitServer(t, Config{})
	fillBook(s, maxAddrBook)
	s.dial = func(string) (net.Conn, error) { // every address is a black hole
		time.Sleep(300 * time.Millisecond)
		return nil, errors.New("i/o timeout")
	}
	start := time.Now()
	s.dialPass()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("a pass over a book of dead addresses took %v: dials must run in parallel and be bounded", d)
	}
}

func TestPoisonedPeersFileIsCleanedOnLoad(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Unix()
	fd := addrFileData{Version: 1, Addrs: []*addrInfo{
		{Addr: "127.0.0.1:22", LastSeen: now}, {Addr: "192.168.1.10:8080", LastSeen: now},
		{Addr: "10.0.0.5:17740", LastSeen: now}, {Addr: "45.33.1.1:443", LastSeen: now},
		{Addr: "45.33.1.1:17740", LastSeen: now, LastSuccess: now}, {Addr: "[2a01:4f8::1]:17740", LastSeen: now},
	}}
	raw, _ := json.Marshal(fd)
	if err := os.WriteFile(filepath.Join(dir, addrFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s := newLimitServer(t, Config{DataDir: dir})
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.addrs) != 2 || s.addrs["45.33.1.1:17740"] == nil || s.addrs["[2a01:4f8::1]:17740"] == nil {
		t.Fatalf("loaded %d addresses, want only the 2 routable ones: %v", len(s.addrs), s.addrs)
	}
	var dials []string
	s.mu.Unlock()
	s.dial = func(a string) (net.Conn, error) { dials = append(dials, a); return nil, errors.New("refused") }
	// even an entry injected straight into the map is never dialed
	s.mu.Lock()
	s.addrs["127.0.0.1:6379"] = &addrInfo{Addr: "127.0.0.1:6379", LastSeen: now}
	s.mu.Unlock()
	var mu sync.Mutex
	inner := s.dial
	s.dial = func(a string) (net.Conn, error) { mu.Lock(); defer mu.Unlock(); return inner(a) }
	s.dialPass()
	s.mu.Lock()
	for _, a := range dials {
		if hostOf(a) == "127.0.0.1" {
			t.Fatalf("the manager dialed %s", a)
		}
	}
	if len(dials) != 2 {
		t.Fatalf("dialed %v, want the 2 routable addresses", dials)
	}
}
