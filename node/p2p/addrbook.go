package p2p

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/Veinium/veinium/internal/version"
)

// DNSSeeds lists the DNS seeds per network, asked when the address book is empty (a fresh install). One host serves
// every network: each node dials the port of its own network (7740 mainnet, 17740 testnet). Regtest never seeds.
// The two names point to machines in different datacenters; a name that does not resolve is skipped.
var DNSSeeds = map[string][]string{
	"mainnet": {"seed.veinium.org", "seed2.veinium.org"},
	"testnet": {"seed.veinium.org", "seed2.veinium.org"},
	"regtest": {},
}

const (
	addrFile        = "peers.dat"
	banFile         = "banlist.json"
	maxAddrFailures = 3                // forget a never-connected address after this many failed dials
	maxAddrPerHost  = 4                // address book entries per IP (several nodes behind one address)
	maxAddrPerGroup = 64               // address book entries per network group (IPv4 /16, IPv6 /32)
	minGossipPort   = 1024             // gossiped addresses on system ports (ssh, smtp, http...) are never stored
	addrHorizon     = 30 * 24 * 3600   // forget addresses not seen for 30 days
	seedRetry       = 60 * time.Second // retry seeding while the address book is empty
	oneShotTimeout  = 30 * time.Second
)

// addrInfo is one address book entry.
type addrInfo struct {
	Addr        string `json:"addr"`
	Services    uint64 `json:"services"`
	LastSeen    int64  `json:"seen"`
	LastSuccess int64  `json:"ok,omitempty"`
	Attempts    int    `json:"tries,omitempty"`

	host, group string // cached by bookRoomLocked
}

func (a *addrInfo) netAddr() (NetAddr, bool) {
	h, ps, err := net.SplitHostPort(a.Addr)
	if err != nil {
		return NetAddr{}, false
	}
	ip := net.ParseIP(h)
	port, err := strconv.Atoi(ps)
	if ip == nil || err != nil || port <= 0 || port > 65535 {
		return NetAddr{}, false
	}
	return NetAddr{Time: uint32(a.LastSeen), Services: a.Services, IP: ip, Port: uint16(port)}, true
}

type addrFileData struct {
	Version int         `json:"version"`
	Addrs   []*addrInfo `json:"addrs"`
}

// writeFileAtomic writes data to path via a synced temp file + rename.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// loadAddrs reads peers.dat (a corrupt file is ignored: the book is only a cache).
func (s *Server) loadAddrs() {
	if s.cfg.DataDir == "" {
		return
	}
	raw, err := os.ReadFile(filepath.Join(s.cfg.DataDir, addrFile))
	if err != nil {
		return
	}
	var fd addrFileData
	if json.Unmarshal(raw, &fd) != nil {
		s.log.Printf("p2p: %s is corrupt, starting with an empty address book", addrFile)
		return
	}
	now := time.Now().Unix()
	for _, a := range fd.Addrs {
		na, ok := a.netAddr()
		if !ok || now-a.LastSeen > addrHorizon || !s.gossipable(na) || !s.bookRoomLocked(na.IP) {
			s.addrDirty = true // an entry is dropped: rewrite the file without it
			continue
		}
		if len(s.addrs) >= maxAddrBook {
			break
		}
		s.addrs[a.Addr] = a
	}
}

// saveAddrsLocked writes peers.dat if the book changed (s.mu held).
func (s *Server) saveAddrsLocked() {
	if s.cfg.DataDir == "" || !s.addrDirty {
		return
	}
	fd := addrFileData{Version: 1}
	for _, a := range s.addrs {
		cp := *a
		fd.Addrs = append(fd.Addrs, &cp)
	}
	sort.Slice(fd.Addrs, func(i, j int) bool { return fd.Addrs[i].Addr < fd.Addrs[j].Addr })
	raw, _ := json.MarshalIndent(fd, "", " ")
	if err := writeFileAtomic(filepath.Join(s.cfg.DataDir, addrFile), raw); err != nil {
		s.log.Printf("p2p: save %s: %v", addrFile, err)
		return
	}
	s.addrDirty = false
}

// addAddrLocked inserts or refreshes an address; returns true if it is new. When the book is full the entry seen
// least recently (never a successful one if possible) is evicted.
func (s *Server) addAddrLocked(na NetAddr) bool {
	if !s.gossipable(na) {
		return false
	}
	key := na.String()
	seen := int64(na.Time)
	now := time.Now().Unix()
	if seen <= 0 || seen > now+600 {
		seen = now
	}
	if a, ok := s.addrs[key]; ok {
		if seen > a.LastSeen {
			a.LastSeen = seen
			s.addrDirty = true
		}
		return false
	}
	if !s.bookRoomLocked(na.IP) {
		return false
	}
	if len(s.addrs) >= maxAddrBook {
		// Evict never-connected entries first, then the one seen least recently.
		worse := func(a, b *addrInfo) bool {
			if (a.LastSuccess == 0) != (b.LastSuccess == 0) {
				return a.LastSuccess == 0
			}
			return a.LastSeen < b.LastSeen
		}
		var victim *addrInfo
		for _, a := range s.addrs {
			if victim == nil || worse(a, victim) {
				victim = a
			}
		}
		if victim.LastSeen >= seen {
			return false
		}
		delete(s.addrs, victim.Addr)
	}
	s.addrs[key] = &addrInfo{Addr: key, Services: na.Services, LastSeen: seen}
	s.addrDirty = true
	return true
}

// gossipable reports whether an address may be stored in the address book and dialed by the connection manager.
// On a public network: a routable unicast IP and a port outside the system range. Anything else (loopback, private,
// link-local, carrier NAT, documentation and reserved ranges, port 0-1023) would let a peer aim this node's
// outbound connections at its own machine, its LAN or well-known services.
func (s *Server) gossipable(na NetAddr) bool {
	if na.Port == 0 || na.IP == nil || na.IP.IsUnspecified() || na.IP.IsMulticast() {
		return false
	}
	if s.cfg.AllowLocalAddrs {
		return true
	}
	return na.Port >= minGossipPort && routable(na.IP)
}

// routable reports whether ip is a public unicast address.
func routable(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		a, b, c := v4[0], v4[1], v4[2]
		if a == 0 || a >= 240 { // "this network", reserved, broadcast
			return false
		}
		if a == 100 && b&0xc0 == 64 { // 100.64.0.0/10 carrier-grade NAT (also Tailscale)
			return false
		}
		if a == 192 && b == 0 && (c == 0 || c == 2) { // IETF protocol assignments, TEST-NET-1
			return false
		}
		if a == 198 && (b == 18 || b == 19) { // benchmarking
			return false
		}
		if (a == 198 && b == 51 && c == 100) || (a == 203 && b == 0 && c == 113) { // TEST-NET-2, TEST-NET-3
			return false
		}
		return true
	}
	if len(ip) != net.IPv6len || ip[0]&0xe0 != 0x20 { // global unicast is 2000::/3
		return false
	}
	if ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8 { // 2001:db8::/32 documentation
		return false
	}
	return true
}

// netGroup is the network group of an address: the /16 of an IPv4 address, the /32 of an IPv6 address.
func netGroup(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return strconv.Itoa(int(v4[0])) + "." + strconv.Itoa(int(v4[1]))
	}
	if len(ip) == net.IPv6len {
		return "v6:" + ip[:4].String()
	}
	return ""
}

// bookRoomLocked reports whether the address book may take one more entry for ip (s.mu held): one host and one
// network group can only hold a small share of the book, so a single peer cannot fill it with its own addresses.
func (s *Server) bookRoomLocked(ip net.IP) bool {
	if s.cfg.AllowLocalAddrs {
		return true
	}
	host, group := ip.String(), netGroup(ip)
	nHost, nGroup := 0, 0
	for _, a := range s.addrs {
		if a.host == "" {
			a.host = hostOf(a.Addr)
			a.group = netGroup(net.ParseIP(a.host))
		}
		if a.host == host {
			nHost++
		}
		if a.group == group {
			nGroup++
		}
	}
	return nHost < maxAddrPerHost && nGroup < maxAddrPerGroup
}

// AddrCount returns the size of the address book.
func (s *Server) AddrCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.addrs)
}

// ---- bans

type banFileData struct {
	Version int `json:"version"`
	// Release is the node release that wrote the file. Bans written by another release are dropped on load: a
	// node that was behind a rule change bans honest peers for blocks it could not validate, and those bans
	// must not outlive the upgrade that fixes it.
	Release string           `json:"release,omitempty"`
	Bans    map[string]int64 `json:"bans"` // ip -> banned until (unix)
}

func (s *Server) loadBans() {
	if s.cfg.DataDir == "" {
		return
	}
	raw, err := os.ReadFile(filepath.Join(s.cfg.DataDir, banFile))
	if err != nil {
		return
	}
	var fd banFileData
	if json.Unmarshal(raw, &fd) != nil {
		s.log.Printf("p2p: %s is corrupt, ignored", banFile)
		return
	}
	if fd.Release != version.Version {
		if len(fd.Bans) > 0 {
			s.log.Printf("p2p: %s was written by release %q, this is %q: %d ban(s) dropped", banFile, fd.Release, version.Version, len(fd.Bans))
		}
		return
	}
	now := time.Now()
	for ip, until := range fd.Bans {
		if t := time.Unix(until, 0); t.After(now) && net.ParseIP(ip) != nil {
			if k := banKey(ip); t.After(s.bans[k]) {
				s.bans[k] = t
			}
		}
	}
}

// MaxBans caps the ban list. Above it the bans closest to their end are dropped first: a full list must never stop
// a new ban, and the list (rewritten to disk at each ban) must not grow with the number of addresses an attacker owns.
const MaxBans = 10000

// pruneBansLocked removes expired bans, then the soonest-ending ones above MaxBans (s.mu held).
func (s *Server) pruneBansLocked() {
	now := time.Now()
	for ip, t := range s.bans {
		if !t.After(now) {
			delete(s.bans, ip)
		}
	}
	if len(s.bans) <= MaxBans {
		return
	}
	type e struct {
		ip string
		t  time.Time
	}
	all := make([]e, 0, len(s.bans))
	for ip, t := range s.bans {
		all = append(all, e{ip, t})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for _, x := range all[:len(all)-MaxBans] {
		delete(s.bans, x.ip)
	}
}

func (s *Server) saveBansLocked() {
	if s.cfg.DataDir == "" {
		return
	}
	fd := banFileData{Version: 1, Release: version.Version, Bans: map[string]int64{}}
	for ip, t := range s.bans {
		fd.Bans[ip] = t.Unix()
	}
	raw, _ := json.MarshalIndent(fd, "", " ")
	if err := writeFileAtomic(filepath.Join(s.cfg.DataDir, banFile), raw); err != nil {
		s.log.Printf("p2p: save %s: %v", banFile, err)
	}
}

// ErrBanLoopback is returned when banning a loopback address while BanLoopback is off.
var ErrBanLoopback = errors.New("loopback addresses are never banned (BanLoopback is off)")

func isLoopback(ip string) bool {
	p := net.ParseIP(ip)
	return p != nil && p.IsLoopback()
}

// BanEntry is a listbanned item.
type BanEntry struct {
	Address     string `json:"address"`
	BannedUntil int64  `json:"banned_until"`
}

// Bans lists the active bans.
func (s *Server) Bans() []BanEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	var out []BanEntry
	for ip, t := range s.bans {
		if t.After(now) {
			out = append(out, BanEntry{Address: ip, BannedUntil: t.Unix()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

// Unban removes a ban; false if ip was not banned.
func (s *Server) Unban(ip string) bool {
	ip = banKey(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.bans[ip]; !ok {
		return false
	}
	delete(s.bans, ip)
	s.saveBansLocked()
	return true
}

// ---- seeding

// seed fills an empty address book: one-shot connections to -seednode peers (getaddr, then disconnect) and DNS
// seed lookups. Called by the connection manager.
func (s *Server) seed() {
	s.mu.Lock()
	if len(s.cfg.Connect) > 0 || len(s.addrs) > 0 || time.Since(s.lastSeed) < seedRetry {
		s.mu.Unlock()
		return
	}
	s.lastSeed = time.Now()
	s.mu.Unlock()
	for _, a := range s.cfg.SeedNodes {
		if err := s.connect(a, true, false); err != nil {
			s.log.Printf("p2p: seed node %s: %v", a, err)
		}
	}
	if s.cfg.NoDNSSeed {
		return
	}
	port := s.p.P2PPort
	for _, host := range DNSSeeds[s.p.Name] {
		ips, err := s.lookupHost(host)
		if err != nil {
			s.log.Printf("p2p: DNS seed %s: %v", host, err)
			continue
		}
		s.mu.Lock()
		n := 0
		for _, ip := range ips {
			if p := net.ParseIP(ip); p != nil && s.addAddrLocked(NetAddr{Services: 1, IP: p, Port: uint16(port)}) {
				n++
			}
		}
		s.mu.Unlock()
		s.log.Printf("p2p: DNS seed %s: %d addresses", host, n)
	}
}
