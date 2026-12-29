package p2p

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	mrand "math/rand"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/internal/version"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/mempool"
)

// DefaultUserAgent is the BIP14-style user agent of veiniumd ("/veiniumd:<version>/", set at link time).
var DefaultUserAgent = version.UserAgent("veiniumd")

// Tunables.
const (
	DefaultMaxPeers    = 32
	MaxOutbound        = 8
	BanThreshold       = 100
	BanDuration        = 24 * time.Hour
	MaxInFlightPerPeer = 16
	BlockTimeout       = 60 * time.Second
	PingInterval       = 60 * time.Second
	IdleTimeout        = 5 * time.Minute
	HandshakeTimeout   = 15 * time.Second
	sendQueueSize      = 2048
	maxKnownInv        = 20000
	maxAddrBook        = 2000
	// maxDialsPerPass bounds the dials of one connection-manager pass to the fixed peers (-connect / -addnode);
	// address-book dials are bounded by the outbound deficit, which is never above MaxOutbound.
	maxDialsPerPass = 16
	// maxOutboundPerGroup: at most this many address-book outbound peers per network group (IPv4 /16, IPv6 /32),
	// and one per host, so one network cannot take all the outbound slots (eclipse resistance).
	maxOutboundPerGroup = 2
	// maxPeerHeaderHeights: heights of the last headers each peer sent that are not in the chain yet (a ring per
	// peer). Only the most recent ones matter: the next headers message continues from them.
	maxPeerHeaderHeights = 2 * MaxHeadersMsg
	// maxQueuedSendBytes: getdata is answered only while less than this is waiting to be written to the peer.
	maxQueuedSendBytes = 8 << 20
	// maxQueuedBlocks bounds the per-peer download queue fed by headers (headers at the floor difficulty are
	// cheap to make); further headers are not requested until the queue drains.
	maxQueuedBlocks = 50_000
)

// Config of the P2P server.
type Config struct {
	Params    *consensus.Params
	Listen    string   // listen address ("" = do not listen), e.g. "0.0.0.0:17740"
	Connect   []string // connect ONLY to these peers (disables addr-based outbound dialing)
	AddNode   []string // always try to keep these peers connected
	MaxPeers  int
	UserAgent string
	Log       *log.Logger
	// DataDir holds peers.dat (address book) and banlist.json ("" = nothing persisted).
	DataDir string
	// SeedNodes are contacted once (getaddr, then disconnect) while the address book is empty (-seednode).
	SeedNodes []string
	// NoDNSSeed disables DNS seed lookups (DNSSeeds) when the address book is empty.
	NoDNSSeed bool
	// BanLoopback allows banning 127.0.0.1 / ::1. Off by default: misbehaving loopback peers (local tools, test
	// clusters) are disconnected but never banned.
	BanLoopback bool
	// DialInterval between connection manager passes (default 5s; tests use less).
	DialInterval time.Duration
	// AllowLocalAddrs accepts gossiped loopback / private / link-local addresses, any port, and turns off the
	// per-host and per-group limits of the address book and of outbound dialing. Regtest and test clusters only
	// (every node is on 127.0.0.1): on a public network such addresses would let a peer make this node dial into
	// its own machine and LAN.
	AllowLocalAddrs bool
}

// Server is the P2P node.
type Server struct {
	cfg    Config
	p      *consensus.Params
	chain  *chain.Chain
	mp     *mempool.Mempool
	log    *log.Logger
	nonce  uint64
	nextID atomic.Uint64

	mu        sync.Mutex
	peers     map[uint64]*Peer
	outbound  map[string]*Peer // dial address -> peer
	bans      map[string]time.Time
	rxMu      sync.Mutex
	rxSrc     map[string]*rxSource   // unknown randomx seed keys per source network (admitRandomXKey)
	rxBad     map[string]*rxBadGroup // failed randomx parent PoW per wide network (randomXGroupMuted)
	addrs     map[string]*addrInfo
	addrDirty bool
	lastSeed  time.Time
	requested map[types.Hash]uint64 // block hash -> peer id it was requested from
	offsets   map[uint64]int64      // peer time offsets (seconds)
	lastDial  map[string]time.Time
	noDial    map[string]time.Time // self / duplicate addresses not to dial again (until expiry)

	lookupHost func(string) ([]string, error) // DNS (overridable in tests)
	dial       func(addr string) (net.Conn, error)

	listener net.Listener
	quit     chan struct{}
	wg       sync.WaitGroup
	started  bool
}

// New creates a server; call Start to run it.
func New(cfg Config, c *chain.Chain, mp *mempool.Mempool) *Server {
	if cfg.MaxPeers <= 0 {
		cfg.MaxPeers = DefaultMaxPeers
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = DefaultUserAgent
	}
	if cfg.Log == nil {
		cfg.Log = log.Default()
	}
	if cfg.DialInterval <= 0 {
		cfg.DialInterval = 5 * time.Second
	}
	var nb [8]byte
	rand.Read(nb[:])
	s := &Server{cfg: cfg, p: cfg.Params, chain: c, mp: mp, log: cfg.Log, nonce: binary.LittleEndian.Uint64(nb[:]),
		peers: map[uint64]*Peer{}, outbound: map[string]*Peer{}, bans: map[string]time.Time{}, addrs: map[string]*addrInfo{},
		requested: map[types.Hash]uint64{}, offsets: map[uint64]int64{},
		lastDial: map[string]time.Time{}, noDial: map[string]time.Time{}, quit: make(chan struct{}), lookupHost: net.LookupHost,
		dial: func(addr string) (net.Conn, error) { return net.DialTimeout("tcp", addr, dialTimeout) }}
	s.loadAddrs()
	s.loadBans()
	c.Subscribe(s)
	return s
}

// Start begins listening and dialing.
func (s *Server) Start() error {
	if s.cfg.Listen != "" {
		ln, err := net.Listen("tcp", s.cfg.Listen)
		if err != nil {
			return err
		}
		s.listener = ln
		s.log.Printf("p2p: listening on %s", ln.Addr())
		s.wg.Add(1)
		go s.acceptLoop()
	}
	s.started = true
	s.wg.Add(1)
	go s.manager()
	return nil
}

// ListenAddr returns the actual listen address (nil if not listening).
func (s *Server) ListenAddr() net.Addr {
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// Stop disconnects all peers and stops the server.
func (s *Server) Stop() {
	select {
	case <-s.quit:
		return
	default:
	}
	close(s.quit)
	if s.listener != nil {
		s.listener.Close()
	}
	s.mu.Lock()
	var ps []*Peer
	for _, p := range s.peers {
		ps = append(ps, p)
	}
	s.mu.Unlock()
	for _, p := range ps {
		p.disconnect("shutdown")
	}
	s.wg.Wait()
	s.mu.Lock()
	s.saveAddrsLocked()
	s.mu.Unlock()
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.quit:
				return
			default:
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		ip := hostOf(conn.RemoteAddr().String())
		if s.IsBanned(ip) {
			conn.Close()
			continue
		}
		s.mu.Lock()
		full := !s.inboundSlotLocked(ip)
		s.mu.Unlock()
		if full {
			conn.Close()
			continue
		}
		s.addPeer(conn, true, "")
	}
}

// MaxInboundPerIP bounds the inbound connections from one IPv4 address or one IPv6 /64 (loopback excepted: local tools and test
// clusters connect many times from 127.0.0.1).
const MaxInboundPerIP = 4

// inboundSlotLocked reports whether an inbound connection from ip may be accepted (s.mu held). Inbound peers may use
// at most MaxPeers - MaxOutbound slots, so a flood of inbound connections can never take the slots the node needs
// for its own outbound connections (eclipse resistance), and one IP gets at most MaxInboundPerIP of them.
func (s *Server) inboundSlotLocked(ip string) bool {
	if len(s.peers) >= s.cfg.MaxPeers {
		return false
	}
	nIn, nIP := 0, 0
	src := inboundSource(ip)
	for _, x := range s.peers {
		if !x.inbound {
			continue
		}
		nIn++
		if inboundSource(hostOf(x.addr)) == src {
			nIP++
		}
	}
	if nIn >= max(s.cfg.MaxPeers-MaxOutbound, 1) {
		return false
	}
	return isLoopback(ip) || nIP < MaxInboundPerIP
}

// inboundSource is what MaxInboundPerIP counts: an IPv4 address, or the /64 of an IPv6 address (one subscriber
// holds a whole /64, so counting single IPv6 addresses let one host take every inbound slot).
func inboundSource(host string) string {
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func hostOf(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

const dialTimeout = 5 * time.Second

// ErrPeerSlotsFull: an outbound connection was not kept because the peer limits are reached.
var ErrPeerSlotsFull = errors.New("peer slots full")

// Connect dials addr once (used by RPC addnode-like flows and tests).
func (s *Server) Connect(addr string) error { return s.connect(addr, false, false) }

// connect dials addr; a oneShot peer (seed node) is asked for addresses and disconnected once they arrive. A
// fromBook dial (address chosen by the connection manager from gossip) is also bound by MaxOutbound.
func (s *Server) connect(addr string, oneShot, fromBook bool) error {
	if s.IsBanned(hostOf(addr)) {
		return errors.New("address is banned")
	}
	if !s.outboundSlot(fromBook) {
		return ErrPeerSlotsFull // checked before dialing: no TCP connection is opened when the node is full
	}
	conn, err := s.dial(addr)
	if err != nil {
		return err
	}
	if s.addPeerChecked(conn, false, addr, oneShot, fromBook) == nil {
		return ErrPeerSlotsFull
	}
	return nil
}

// outboundSlot reports whether one more outbound connection may be opened.
func (s *Server) outboundSlot(fromBook bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.outboundSlotLocked(fromBook)
}

func (s *Server) outboundSlotLocked(fromBook bool) bool {
	if len(s.peers) >= s.cfg.MaxPeers {
		return false
	}
	return !fromBook || len(s.outbound) < MaxOutbound
}

func (s *Server) addPeer(conn net.Conn, inbound bool, dialAddr string, oneShot ...bool) *Peer {
	return s.addPeerChecked(conn, inbound, dialAddr, len(oneShot) > 0 && oneShot[0], false)
}

// addPeerChecked registers a connection. Outbound connections are refused (conn closed, nil returned) when the peer
// limits are reached: the limits are checked again here, under the lock, because several dials run in parallel.
func (s *Server) addPeerChecked(conn net.Conn, inbound bool, dialAddr string, oneShot, fromBook bool) *Peer {
	p := newPeer(s, conn, inbound, dialAddr)
	p.oneShot = oneShot
	s.mu.Lock()
	if !inbound {
		_, dup := s.outbound[dialAddr]
		if dup || !s.outboundSlotLocked(fromBook) {
			s.mu.Unlock()
			conn.Close()
			return nil
		}
	}
	// Stop closes quit, then snapshots the peers under s.mu: a peer added after that (a dial or accept racing with
	// shutdown) would never be disconnected and Stop would wait for it forever.
	select {
	case <-s.quit:
		s.mu.Unlock()
		conn.Close()
		return nil
	default:
	}
	s.peers[p.id] = p
	if dialAddr != "" {
		s.outbound[dialAddr] = p
	}
	s.wg.Add(2) // under s.mu: ordered before Stop's snapshot and wg.Wait
	s.mu.Unlock()
	go p.readLoop()
	go p.writeLoop()
	p.sendVersion()
	return p
}

func (s *Server) removePeer(p *Peer) {
	s.mu.Lock()
	delete(s.peers, p.id)
	delete(s.offsets, p.id)
	if p.dialAddr != "" && s.outbound[p.dialAddr] == p {
		delete(s.outbound, p.dialAddr)
	}
	freed := false
	for h, id := range s.requested {
		if id == p.id {
			delete(s.requested, h)
			freed = true
		}
	}
	others := s.readyPeersLocked()
	s.mu.Unlock()
	if s.mp != nil {
		s.mp.RemoveOrphansFrom(p.id)
	}
	if freed {
		// Blocks this peer owed us are re-discovered through a fresh header sync with the others.
		for _, o := range others {
			o.sendGetHeaders()
		}
	}
}

func (s *Server) readyPeersLocked() []*Peer {
	var ps []*Peer
	for _, p := range s.peers {
		if p.ready.Load() {
			ps = append(ps, p)
		}
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].id < ps[j].id })
	return ps
}

// Peers returns connected, handshaked peers.
func (s *Server) Peers() []*Peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readyPeersLocked()
}

// PeerCount returns the number of connected peers (including not yet handshaked).
func (s *Server) PeerCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.peers)
}

// ---- bans

// Misbehave adds to a peer's score and bans it at the threshold.
func (s *Server) Misbehave(p *Peer, score int, reason string) {
	if score <= 0 {
		return
	}
	n := p.score.Add(int32(score))
	s.log.Printf("p2p: peer %d (%s) misbehaving +%d (%d): %s", p.id, p.addr, score, n, reason)
	if n >= BanThreshold {
		if err := s.Ban(hostOf(p.addr), BanDuration); err != nil {
			p.disconnect("misbehaving (not banned: loopback): " + reason)
			return
		}
		p.disconnect("banned: " + reason)
	}
}

// banKey is what a ban covers: an IPv4 address, or the /64 of an IPv6 address (written as its first address). One
// IPv6 subscriber owns a whole /64, so a ban on a single address would cost an attacker nothing.
func banKey(host string) string {
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// Ban bans an IPv4 address or the /64 of an IPv6 address for d (persisted in banlist.json) and disconnects its peers. Loopback addresses are refused
// unless Config.BanLoopback is set.
func (s *Server) Ban(ip string, d time.Duration) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("invalid IP address %q", ip)
	}
	if isLoopback(ip) && !s.cfg.BanLoopback {
		return ErrBanLoopback
	}
	key := banKey(ip)
	s.mu.Lock()
	s.bans[key] = time.Now().Add(d)
	s.pruneBansLocked()
	s.saveBansLocked()
	var victims []*Peer
	for _, p := range s.peers {
		if banKey(hostOf(p.addr)) == key {
			victims = append(victims, p)
		}
	}
	s.mu.Unlock()
	for _, p := range victims {
		p.disconnect("banned")
	}
	return nil
}

// IsBanned reports whether ip is banned.
func (s *Server) IsBanned(ip string) bool {
	ip = banKey(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.bans[ip]
	if ok && time.Now().After(until) {
		delete(s.bans, ip)
		return false
	}
	return ok
}

// ClearBans removes all bans.
func (s *Server) ClearBans() {
	s.mu.Lock()
	s.bans = map[string]time.Time{}
	s.saveBansLocked()
	s.mu.Unlock()
}

// ---- time

// TimeOffset is the median peer clock offset in seconds (bounded to +-70 min, 0 with < 5 samples).
func (s *Server) TimeOffset() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.offsets) < 5 {
		return 0
	}
	var v []int64
	for _, o := range s.offsets {
		v = append(v, o)
	}
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	m := v[len(v)/2]
	if m > 70*60 || m < -70*60 {
		return 0
	}
	return m
}

// ---- connection manager

func (s *Server) manager() {
	defer s.wg.Done()
	tick := time.NewTicker(s.cfg.DialInterval)
	defer tick.Stop()
	s.seed()
	s.dialPass()
	for {
		select {
		case <-s.quit:
			return
		case <-tick.C:
			s.seed()
			s.dialPass()
			s.maintain()
		}
	}
}

// dialTarget is one address the connection manager dials in a pass.
type dialTarget struct {
	addr     string
	fromBook bool // chosen from the address book (gossip), not a -connect / -addnode peer
}

// dialPass opens the outbound connections the node is missing. The number of dials of one pass is bounded: the
// fixed peers (-connect / -addnode, at most maxDialsPerPass), then at most as many address-book addresses as there
// are free outbound slots (never above MaxOutbound). They are dialed in parallel, so a pass lasts one dial timeout
// at most and a book full of dead addresses cannot stall the manager (pings, timeouts, resync run after it).
func (s *Server) dialPass() {
	s.mu.Lock()
	now := time.Now()
	for a, t := range s.lastDial { // forget old dial times: the map stays as small as the recent dials
		if now.Sub(t) >= 3*s.cfg.DialInterval {
			delete(s.lastDial, a)
		}
	}
	for a, until := range s.noDial {
		if !now.Before(until) {
			delete(s.noDial, a)
		}
	}
	eligible := func(a string) bool {
		if _, ok := s.outbound[a]; ok {
			return false
		}
		if _, ok := s.lastDial[a]; ok {
			return false
		}
		_, blocked := s.noDial[a]
		return !blocked
	}
	free := s.cfg.MaxPeers - len(s.peers)
	var todo []dialTarget
	fixed := append(append([]string(nil), s.cfg.Connect...), s.cfg.AddNode...)
	for _, a := range fixed {
		if free <= 0 || len(todo) >= maxDialsPerPass {
			break
		}
		if !eligible(a) {
			continue
		}
		s.lastDial[a] = now
		todo = append(todo, dialTarget{addr: a})
		free--
	}
	if len(s.cfg.Connect) == 0 {
		deficit := MaxOutbound - len(s.outbound) - len(todo)
		if deficit > free {
			deficit = free
		}
		for _, a := range s.pickBookLocked(deficit, eligible) {
			s.lastDial[a] = now
			todo = append(todo, dialTarget{addr: a, fromBook: true})
		}
	}
	s.mu.Unlock()

	var wg sync.WaitGroup
	for _, t := range todo {
		wg.Add(1)
		go func(t dialTarget) {
			defer wg.Done()
			select {
			case <-s.quit:
				return
			default:
			}
			s.dialOne(t)
		}(t)
	}
	wg.Wait()
}

// dialOne dials one target of a pass and records a failure in the address book.
func (s *Server) dialOne(t dialTarget) {
	err := s.connect(t.addr, false, t.fromBook)
	if err == nil || errors.Is(err, ErrPeerSlotsFull) {
		return // slots filled meanwhile: not a fault of the address
	}
	s.log.Printf("p2p: dial %s: %v", t.addr, err)
	s.mu.Lock()
	if ai := s.addrs[t.addr]; ai != nil {
		ai.Attempts++
		s.addrDirty = true
		if ai.LastSuccess == 0 && ai.Attempts >= maxAddrFailures {
			delete(s.addrs, t.addr) // forget unreachable gossiped addresses
		}
	}
	s.mu.Unlock()
}

// pickBookLocked chooses at most n address-book addresses to dial (s.mu held): at random, alternating between
// addresses that already worked and new ones, never an address that fails the gossip rules (a book written by an
// older version may hold some), one per host and at most maxOutboundPerGroup per network group, counting the
// outbound peers the node already has.
func (s *Server) pickBookLocked(n int, eligible func(string) bool) []string {
	if n <= 0 {
		return nil
	}
	hosts, groups := map[string]bool{}, map[string]int{}
	if !s.cfg.AllowLocalAddrs {
		for a := range s.outbound {
			h := hostOf(a)
			hosts[h] = true
			groups[netGroup(net.ParseIP(h))]++
		}
	}
	var tried, fresh []string
	for a, ai := range s.addrs {
		if !eligible(a) {
			continue
		}
		if na, ok := ai.netAddr(); !ok || !s.gossipable(na) {
			continue
		}
		if ai.LastSuccess > 0 {
			tried = append(tried, a)
		} else {
			fresh = append(fresh, a)
		}
	}
	sort.Strings(tried) // map order is not uniform: sort, then shuffle
	sort.Strings(fresh)
	mrand.Shuffle(len(tried), func(i, j int) { tried[i], tried[j] = tried[j], tried[i] })
	mrand.Shuffle(len(fresh), func(i, j int) { fresh[i], fresh[j] = fresh[j], fresh[i] })
	var out []string
	take := func(list *[]string) bool {
		for len(*list) > 0 {
			a := (*list)[0]
			*list = (*list)[1:]
			if !s.cfg.AllowLocalAddrs {
				h := hostOf(a)
				g := netGroup(net.ParseIP(h))
				if hosts[h] || groups[g] >= maxOutboundPerGroup {
					continue
				}
				hosts[h] = true
				groups[g]++
			}
			out = append(out, a)
			return true
		}
		return false
	}
	for i := 0; len(out) < n; i++ {
		first, second := &tried, &fresh
		if i%2 == 1 {
			first, second = &fresh, &tried
		}
		if !take(first) && !take(second) {
			break
		}
	}
	return out
}

func indexOf(xs []string, x string) (int, bool) {
	for i, y := range xs {
		if y == x {
			return i, true
		}
	}
	return -1, false
}

// maintain: pings, idle disconnects, block request timeouts, resync with peers that are ahead.
func (s *Server) maintain() {
	ourHeight := s.chain.Height()
	for _, p := range s.Peers() {
		if p.oneShot && time.Since(p.connTime) > oneShotTimeout {
			p.disconnect("seed node done")
			continue
		}
		p.maintain(ourHeight)
	}
	s.chain.RetryDeferredRandomX()
	s.mu.Lock()
	s.saveAddrsLocked()
	s.mu.Unlock()
}

// markGood records a successful outbound connection to addr.
func (s *Server) markGood(addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.addrs[addr]; a != nil {
		a.LastSuccess, a.LastSeen, a.Attempts = time.Now().Unix(), time.Now().Unix(), 0
		s.addrDirty = true
	}
}

// ---- chain listener: announce new main-chain blocks

func (s *Server) BlockConnected(b *types.Block, idx *consensus.BlockIndex) {
	if idx.Hash != s.chain.Tip().Hash {
		return // intermediate block of a batch: announcing the tip is enough
	}
	inv := []InvVect{{Type: InvBlock, Hash: idx.Hash}}
	for _, p := range s.Peers() {
		if !p.knows(idx.Hash) {
			p.markKnown(idx.Hash)
			p.send("inv", EncodeInv(inv))
		}
	}
}

func (s *Server) BlockDisconnected(*types.Block, *consensus.BlockIndex) {}

// RelayTx announces a transaction to peers that do not know it.
func (s *Server) RelayTx(tx *types.Tx) {
	id := tx.TxID()
	inv := EncodeInv([]InvVect{{Type: InvTx, Hash: id}})
	for _, p := range s.Peers() {
		if !p.knows(id) {
			p.markKnown(id)
			p.send("inv", inv)
		}
	}
}

// AnnounceBlock announces a locally mined block (same as a connected tip).
func (s *Server) AnnounceBlock(h types.Hash) {
	inv := EncodeInv([]InvVect{{Type: InvBlock, Hash: h}})
	for _, p := range s.Peers() {
		if !p.knows(h) {
			p.markKnown(h)
			p.send("inv", inv)
		}
	}
}

// ---- header bookkeeping

// headerHeight returns the height of a block or of a header a peer announced: the chain first, then the headers p
// itself sent, then those of the other peers (a block announced by one peer is often continued by another).
//
// The header heights are kept per peer, never in one shared table: headers of merged-mined blocks carry no proof
// of work at this stage, so a peer can announce any number of them for free. With one shared table, a peer could
// fill and reset it at will; honest peers still syncing then failed the lookup of their own previous header, were
// charged for "unconnected headers" again and again, and ended up banned. Now a peer can only overwrite its own.
func (s *Server) headerHeight(p *Peer, h types.Hash) (int64, bool) {
	if idx := s.chain.Get(h); idx != nil {
		return idx.Height, true
	}
	if v, ok := p.headerHeight(h); ok {
		return v, true
	}
	for _, o := range s.Peers() {
		if o != p {
			if v, ok := o.headerHeight(h); ok {
				return v, true
			}
		}
	}
	return 0, false
}

func (p *Peer) headerHeight(h types.Hash) (int64, bool) {
	p.hdrMu.Lock()
	defer p.hdrMu.Unlock()
	v, ok := p.hdrHeight[h]
	return v, ok
}

// setHeaderHeight records the height of a header p sent; the oldest entry leaves when the ring is full.
func (p *Peer) setHeaderHeight(h types.Hash, height int64) {
	p.hdrMu.Lock()
	defer p.hdrMu.Unlock()
	if p.hdrHeight == nil {
		p.hdrHeight = map[types.Hash]int64{}
		p.hdrRing = make([]types.Hash, maxPeerHeaderHeights)
	}
	if _, ok := p.hdrHeight[h]; !ok {
		if len(p.hdrHeight) >= maxPeerHeaderHeights {
			delete(p.hdrHeight, p.hdrRing[p.hdrNext])
		}
		p.hdrRing[p.hdrNext] = h
		p.hdrNext = (p.hdrNext + 1) % maxPeerHeaderHeights
	}
	p.hdrHeight[h] = height
}

// claim marks a block as requested from peer id; false if another peer already has it in flight.
func (s *Server) claim(h types.Hash, id uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if other, ok := s.requested[h]; ok && other != id {
		if _, alive := s.peers[other]; alive {
			return false
		}
	}
	s.requested[h] = id
	return true
}

func (s *Server) unclaim(h types.Hash) {
	s.mu.Lock()
	delete(s.requested, h)
	s.mu.Unlock()
}

// addAddrs stores gossiped addresses and returns those that were new.
func (s *Server) addAddrs(as []NetAddr) []NetAddr {
	s.mu.Lock()
	defer s.mu.Unlock()
	var fresh []NetAddr
	for _, a := range as {
		if s.addAddrLocked(a) {
			fresh = append(fresh, a)
		}
	}
	return fresh
}

// Lock order is Peer.mu then Server.mu (requestBlocks holds p.mu while calling claim): never lock a peer while
// holding s.mu.
func (s *Server) knownAddrs(max int) []NetAddr {
	s.mu.Lock()
	var out []NetAddr
	for _, a := range s.addrs {
		if len(out) >= max {
			break
		}
		if na, ok := a.netAddr(); ok {
			out = append(out, na)
		}
	}
	peers := make([]*Peer, 0, len(s.peers))
	for _, p := range s.peers {
		peers = append(peers, p)
	}
	s.mu.Unlock()
	for _, p := range peers {
		if len(out) >= max {
			break
		}
		p.mu.Lock()
		la := p.listenAddr
		p.mu.Unlock()
		if p.ready.Load() && la != nil && s.gossipable(*la) { // never advertise what we would not accept
			out = append(out, *la)
		}
	}
	return out
}

func (s *Server) listenPort() uint16 {
	if s.listener == nil {
		return 0
	}
	_, ps, _ := net.SplitHostPort(s.listener.Addr().String())
	v, err := strconv.ParseUint(ps, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(v)
}

// ---- Peer

// Peer is one connection.
type Peer struct {
	s           *Server
	id          uint64
	conn        net.Conn
	addr        string
	dialAddr    string
	inbound     bool
	sendCh      chan *Message
	quit        chan struct{}
	closeOnce   sync.Once
	ready       atomic.Bool
	gotVersion  atomic.Bool
	gotVerack   atomic.Bool
	score       atomic.Int32
	remoteNonce atomic.Uint64
	connTime    time.Time
	oneShot     bool         // seed node connection
	sentAddr    atomic.Bool  // answered a getaddr already
	sendBytes   atomic.Int64 // payload bytes queued in sendCh, not yet written

	hdrMu     sync.Mutex // guards the three fields below; a leaf lock (nothing else is locked while it is held)
	hdrHeight map[types.Hash]int64
	hdrRing   []types.Hash
	hdrNext   int

	mu          sync.Mutex
	lastMempool time.Time // last mempool request answered
	version     *VersionMsg
	listenAddr  *NetAddr
	queue       []types.Hash
	inflight    map[types.Hash]time.Time
	known       map[types.Hash]struct{}
	knownOrder  []types.Hash
	lastRecv    time.Time
	lastSend    time.Time
	pingNonce   uint64
	pingSent    time.Time
	pingRTT     time.Duration
	bestHeight  int64
	bytesSent   uint64
	bytesRecv   uint64
	lastLocator types.Hash
	lastGHTime  time.Time

	// RandomX DoS policy (chain/randomx_policy.go): unknown seed keys this peer offered in the last hour, and the
	// time until which its unknown-key randomx blocks are ignored.

	// addr rate limit (Bitcoin Core: 0.1 address per second, bucket of 1000): addresses beyond the budget are
	// dropped without penalty. Only the read loop touches these.
	addrTokens float64
	addrLast   time.Time

	// Blocks rejected without a ban score in the current window (see softReject). Only the read loop touches these.
	softStart time.Time
	softCount int
}

// Blocks rejected without a ban score (time too far in the future, fork below the final block) cost the sender no
// PoW: the future-time rule runs before any PoW check, so such blocks can be sent without end. Per peer and
// SoftRejectWindow, the first SoftRejectLogPerWindow are logged (then one line saying the rest is not), and past
// SoftRejectLimit the peer is disconnected. No ban and no misbehaviour: an honest peer meets this when one of the
// two clocks is wrong, and may reconnect.
const (
	SoftRejectWindow       = 10 * time.Minute
	SoftRejectLogPerWindow = 4
	SoftRejectLimit        = 64
)

// softReject accounts one block rejected with a zero ban score, logging it within the budget. It reports whether
// the peer went past SoftRejectLimit and must be disconnected.
func (p *Peer) softReject(err error, now time.Time) bool {
	if p.softStart.IsZero() || now.Sub(p.softStart) >= SoftRejectWindow {
		p.softStart, p.softCount = now, 0
	}
	p.softCount++
	switch {
	case p.softCount <= SoftRejectLogPerWindow:
		p.s.log.Printf("p2p: block from peer %d (%s) rejected: %v", p.id, p.addr, err)
	case p.softCount == SoftRejectLogPerWindow+1:
		p.s.log.Printf("p2p: peer %d (%s): more blocks rejected, not logged until %s", p.id, p.addr,
			p.softStart.Add(SoftRejectWindow).UTC().Format(time.RFC3339))
	}
	return p.softCount > SoftRejectLimit
}

// Address relay budget (see Peer.addrTokens).
const (
	addrRatePerSecond = 0.1
	addrBucket        = MaxAddrMsg
)

// takeAddrBudget returns how many of n received addresses the peer may have processed now.
func (p *Peer) takeAddrBudget(n int, now time.Time) int {
	if p.addrLast.IsZero() {
		p.addrTokens = addrBucket
	} else {
		p.addrTokens = min(addrBucket, p.addrTokens+now.Sub(p.addrLast).Seconds()*addrRatePerSecond)
	}
	p.addrLast = now
	n = min(n, int(p.addrTokens))
	p.addrTokens -= float64(n)
	return n
}

func newPeer(s *Server, conn net.Conn, inbound bool, dialAddr string) *Peer {
	p := &Peer{s: s, id: s.nextID.Add(1), conn: conn, addr: conn.RemoteAddr().String(), dialAddr: dialAddr, inbound: inbound,
		sendCh: make(chan *Message, sendQueueSize), quit: make(chan struct{}), connTime: time.Now(),
		inflight: map[types.Hash]time.Time{}, known: map[types.Hash]struct{}{}, lastRecv: time.Now(), bestHeight: -1}
	return p
}

// PeerInfo is the getpeerinfo view.
type PeerInfo struct {
	ID             uint64  `json:"id"`
	Addr           string  `json:"addr"`
	Inbound        bool    `json:"inbound"`
	Version        int32   `json:"version"`
	SubVer         string  `json:"subver"`
	StartingHeight int32   `json:"startingheight"`
	SyncedHeight   int64   `json:"synced_headers"`
	BanScore       int32   `json:"banscore"`
	ConnTime       int64   `json:"conntime"`
	LastSend       int64   `json:"lastsend"`
	LastRecv       int64   `json:"lastrecv"`
	PingTime       float64 `json:"pingtime"`
	BytesSent      uint64  `json:"bytessent"`
	BytesRecv      uint64  `json:"bytesrecv"`
	InFlight       int     `json:"inflight"`
	Queued         int     `json:"queued"`    // blocks waiting to be requested from this peer
	SendQueue      int64   `json:"sendqueue"` // bytes queued for writing to this peer
}

func (p *Peer) Info() PeerInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	pi := PeerInfo{ID: p.id, Addr: p.addr, Inbound: p.inbound, BanScore: p.score.Load(), ConnTime: p.connTime.Unix(),
		LastSend: p.lastSend.Unix(), LastRecv: p.lastRecv.Unix(), PingTime: p.pingRTT.Seconds(), BytesSent: p.bytesSent,
		BytesRecv: p.bytesRecv, InFlight: len(p.inflight), SyncedHeight: p.bestHeight, Queued: len(p.queue),
		SendQueue: p.sendBytes.Load()}
	if p.version != nil {
		pi.Version, pi.SubVer, pi.StartingHeight = p.version.Version, p.version.UserAgent, p.version.StartHeight
	}
	return pi
}

func (p *Peer) ID() uint64 { return p.id }

func (p *Peer) disconnect(reason string) {
	p.closeOnce.Do(func() {
		if reason != "shutdown" {
			p.s.log.Printf("p2p: disconnect peer %d (%s): %s", p.id, p.addr, reason)
		}
		close(p.quit)
		p.conn.Close()
		p.s.removePeer(p)
	})
}

// maxSendBufferBytes is the hard limit of the payload bytes queued for one peer, whatever the message type
// (replies and relayed announcements alike): above it the peer is not reading and is disconnected. It leaves room
// for the soft limit (maxQueuedSendBytes, where request handlers wait) plus two messages of the largest size.
const maxSendBufferBytes = maxQueuedSendBytes + 2*MaxPayload

// mempoolReplyInterval: a peer gets the mempool contents at most this often (the reply walks the whole pool).
const mempoolReplyInterval = 30 * time.Second

// sendRoomTimeout: how long a request handler waits for a peer to drain its send buffer (tests shorten it).
var sendRoomTimeout = BlockTimeout

func (p *Peer) send(cmd string, payload []byte) {
	if p.sendBytes.Add(int64(len(payload))) > maxSendBufferBytes {
		p.sendBytes.Add(-int64(len(payload)))
		go p.disconnect("send buffer overflow")
		return
	}
	select {
	case p.sendCh <- &Message{Command: cmd, Payload: payload}:
	case <-p.quit:
		p.sendBytes.Add(-int64(len(payload)))
	default:
		p.sendBytes.Add(-int64(len(payload)))
		go p.disconnect("send queue overflow")
	}
}

// waitSendRoom blocks the peer's read loop while more than maxQueuedSendBytes are waiting to be written to it.
// Every handler that answers a request with data calls it first (getdata, getheaders, getblocks, mempool,
// getaddr): a peer that asks again and again without reading cannot make the node buffer its replies, it is served
// as fast as it reads. False if the peer disconnected or did not drain within sendRoomTimeout.
func (p *Peer) waitSendRoom() bool {
	deadline := time.Now().Add(sendRoomTimeout)
	for p.sendBytes.Load() > maxQueuedSendBytes || len(p.sendCh) > sendQueueSize/2 {
		select {
		case <-p.quit:
			return false
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			p.disconnect("not reading the data it requested")
			return false
		}
	}
	return true
}

func (p *Peer) writeLoop() {
	defer p.s.wg.Done()
	for {
		select {
		case <-p.quit:
			return
		case m := <-p.sendCh:
			p.conn.SetWriteDeadline(time.Now().Add(2 * time.Minute))
			err := WriteMessage(p.conn, p.s.p.Magic, m.Command, m.Payload)
			p.sendBytes.Add(-int64(len(m.Payload)))
			if err != nil {
				p.disconnect("write: " + err.Error())
				return
			}
			p.mu.Lock()
			p.lastSend = time.Now()
			p.bytesSent += uint64(headerLen + len(m.Payload))
			p.mu.Unlock()
		}
	}
}

func (p *Peer) readLoop() {
	defer p.s.wg.Done()
	defer p.disconnect("read loop ended")
	for {
		if !p.ready.Load() {
			p.conn.SetReadDeadline(time.Now().Add(HandshakeTimeout))
		} else {
			p.conn.SetReadDeadline(time.Now().Add(IdleTimeout))
		}
		m, err := ReadMessage(p.conn, p.s.p.Magic)
		if err != nil {
			if errors.Is(err, errBadChecksum) {
				p.s.Misbehave(p, 10, "bad checksum")
			} else if errors.Is(err, errBadMagic) || errors.Is(err, errTooLarge) {
				p.s.Misbehave(p, 50, err.Error())
			}
			return
		}
		p.mu.Lock()
		p.lastRecv = time.Now()
		p.bytesRecv += uint64(headerLen + len(m.Payload))
		p.mu.Unlock()
		if err := p.handle(m); err != nil {
			p.s.Misbehave(p, 20, fmt.Sprintf("malformed %s: %v", m.Command, err))
		}
		select {
		case <-p.quit:
			return
		default:
		}
	}
}

func (p *Peer) sendVersion() {
	v := &VersionMsg{Version: ProtocolVersion, Services: 1, Timestamp: time.Now().Unix(), Nonce: p.s.nonce,
		UserAgent: p.s.cfg.UserAgent, StartHeight: int32(p.s.chain.Height()), ListenPort: p.s.listenPort()}
	p.send("version", v.Encode())
}

func (p *Peer) knows(h types.Hash) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.known[h]
	return ok
}

func (p *Peer) markKnown(h types.Hash) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.known[h]; ok {
		return
	}
	p.known[h] = struct{}{}
	p.knownOrder = append(p.knownOrder, h)
	if len(p.knownOrder) > maxKnownInv {
		drop := p.knownOrder[:len(p.knownOrder)/2]
		for _, x := range drop {
			delete(p.known, x)
		}
		p.knownOrder = append([]types.Hash(nil), p.knownOrder[len(p.knownOrder)/2:]...)
	}
}

func (p *Peer) sendGetHeaders() {
	loc := p.s.chain.Locator()
	p.mu.Lock()
	// Avoid flooding identical requests.
	if loc[0] == p.lastLocator && time.Since(p.lastGHTime) < 2*time.Second {
		p.mu.Unlock()
		return
	}
	p.lastLocator, p.lastGHTime = loc[0], time.Now()
	p.mu.Unlock()
	p.send("getheaders", (&LocatorMsg{Locator: loc}).Encode())
}

func (p *Peer) maintain(ourHeight int64) {
	p.mu.Lock()
	now := time.Now()
	idle := now.Sub(p.lastRecv)
	var timedOut []types.Hash
	for h, t := range p.inflight {
		if now.Sub(t) > BlockTimeout {
			timedOut = append(timedOut, h)
			delete(p.inflight, h)
		}
	}
	needPing := now.Sub(p.pingSent) > PingInterval
	var nonce uint64
	if needPing {
		var nb [8]byte
		rand.Read(nb[:])
		nonce = binary.LittleEndian.Uint64(nb[:])
		p.pingNonce, p.pingSent = nonce, now
	}
	ahead := p.bestHeight > ourHeight && len(p.queue) == 0 && len(p.inflight) == 0
	p.mu.Unlock()
	if idle > IdleTimeout {
		p.disconnect("idle")
		return
	}
	for _, h := range timedOut {
		p.s.unclaim(h)
	}
	if len(timedOut) > 0 {
		p.disconnect("block download stalled")
		return
	}
	if needPing {
		p.send("ping", encodeU64(nonce))
	}
	if ahead {
		p.sendGetHeaders()
	}
}

// ---- message handling

func (p *Peer) handle(m *Message) error {
	switch m.Command {
	case "version":
		return p.onVersion(m.Payload)
	case "verack":
		p.gotVerack.Store(true)
		p.checkReady()
		return nil
	}
	if !p.ready.Load() {
		p.s.Misbehave(p, 10, "message before handshake: "+m.Command)
		return nil
	}
	switch m.Command {
	case "ping":
		if _, err := decodeU64(m.Payload); err != nil {
			return err
		}
		p.send("pong", m.Payload)
	case "pong":
		n, err := decodeU64(m.Payload)
		if err != nil {
			return err
		}
		p.mu.Lock()
		if n == p.pingNonce {
			p.pingRTT = time.Since(p.pingSent)
		}
		p.mu.Unlock()
	case "getheaders":
		lm, err := DecodeLocator(m.Payload)
		if err != nil {
			return err
		}
		if !p.waitSendRoom() {
			return nil
		}
		from := p.s.chain.FindLocatorFork(lm.Locator)
		p.noteLocatorHeight(lm.Locator, from)
		hs := p.s.chain.MainHeaders(from, lm.Stop, MaxHeadersMsg)
		p.send("headers", EncodeHeaders(hs))
	case "getblocks":
		lm, err := DecodeLocator(m.Payload)
		if err != nil {
			return err
		}
		if !p.waitSendRoom() {
			return nil
		}
		from := p.s.chain.FindLocatorFork(lm.Locator)
		p.noteLocatorHeight(lm.Locator, from)
		var inv []InvVect
		for _, h := range p.s.chain.MainChainHashes(from+1, 500) {
			inv = append(inv, InvVect{Type: InvBlock, Hash: h})
			if h == lm.Stop {
				break
			}
		}
		if len(inv) > 0 {
			p.send("inv", EncodeInv(inv))
		}
	case "headers":
		hs, err := DecodeHeaders(m.Payload)
		if err != nil {
			return err
		}
		p.onHeaders(hs)
	case "inv":
		items, err := DecodeInv(m.Payload)
		if err != nil {
			return err
		}
		p.onInv(items)
	case "getdata":
		items, err := DecodeInv(m.Payload)
		if err != nil {
			return err
		}
		p.onGetData(items)
	case "block":
		b, err := types.DeserializeBlock(bytes.NewReader(m.Payload))
		if err != nil {
			return err
		}
		p.onBlock(b)
	case "tx":
		tx, err := types.DeserializeTx(bytes.NewReader(m.Payload))
		if err != nil {
			return err
		}
		p.onTx(tx)
	case "addr":
		as, err := DecodeAddr(m.Payload)
		if err != nil {
			return err
		}
		p.onAddr(as)
	case "getaddr":
		// Answered once per connection and only to inbound peers (limits address-book fingerprinting).
		if p.inbound && p.sentAddr.CompareAndSwap(false, true) && p.waitSendRoom() {
			if as := p.s.knownAddrs(MaxAddrMsg); len(as) > 0 {
				p.send("addr", EncodeAddr(as))
			}
		}
	case "mempool":
		p.onMempool()
	case "notfound":
		items, err := DecodeInv(m.Payload)
		if err != nil {
			return err
		}
		p.onNotFound(items)
	default:
		// Unknown commands are ignored (forward compatibility).
	}
	return nil
}

func (p *Peer) onVersion(b []byte) error {
	if p.gotVersion.Load() {
		p.s.Misbehave(p, 1, "duplicate version")
		return nil
	}
	v, err := DecodeVersion(b)
	if err != nil {
		return err
	}
	if v.Nonce == p.s.nonce {
		p.s.avoidDial(p.dialAddr, 365*24*time.Hour)
		p.disconnect("connected to self")
		return nil
	}
	p.remoteNonce.Store(v.Nonce)
	if drop := p.s.duplicateToDrop(p, v.Nonce); drop != nil {
		p.s.avoidDial(drop.dialAddr, 10*time.Minute)
		drop.disconnect("duplicate connection to the same node")
		if drop == p {
			return nil
		}
	}
	if v.Version < 1 || v.Version < p.s.p.MinPeerVersion {
		// Older mainnet software does not enforce the launch anchor and would follow a chain this node rejects.
		p.disconnect("obsolete protocol version")
		return nil
	}
	p.mu.Lock()
	p.version = v
	p.bestHeight = int64(v.StartHeight)
	if v.ListenPort != 0 {
		if ip := net.ParseIP(hostOf(p.addr)); ip != nil {
			p.listenAddr = &NetAddr{Time: uint32(time.Now().Unix()), Services: v.Services, IP: ip, Port: v.ListenPort}
		}
	}
	p.mu.Unlock()
	p.s.mu.Lock()
	p.s.offsets[p.id] = v.Timestamp - time.Now().Unix()
	p.s.mu.Unlock()
	p.gotVersion.Store(true)
	p.send("verack", nil)
	p.checkReady()
	return nil
}

func (p *Peer) checkReady() {
	if p.ready.Load() || !p.gotVersion.Load() || !p.gotVerack.Load() {
		return
	}
	p.ready.Store(true)
	p.s.log.Printf("p2p: peer %d connected (%s, inbound=%v, height %d)", p.id, p.addr, p.inbound, p.bestHeight)
	if !p.inbound {
		p.s.markGood(p.dialAddr)
		if len(p.s.cfg.Connect) == 0 && (p.oneShot || p.s.AddrCount() < maxAddrBook/2) {
			p.send("getaddr", nil)
		}
	}
	if p.oneShot {
		return // seed node: only addresses are wanted
	}
	if as := p.s.knownAddrs(MaxAddrMsg); len(as) > 0 && len(p.s.cfg.Connect) == 0 {
		p.send("addr", EncodeAddr(as))
	}
	p.sendGetHeaders()
}

// onAddr stores gossiped addresses and relays small announcements of new addresses to two other peers.
func (p *Peer) onAddr(as []NetAddr) {
	if len(p.s.cfg.Connect) > 0 {
		return
	}
	// Each new address may scan the whole book for an eviction under the server lock: rate limit what a peer can
	// make us process (a reply to our own getaddr included: the bucket starts full).
	relay := len(as) <= 10
	if n := p.takeAddrBudget(len(as), time.Now()); n < len(as) {
		as = as[:n]
	}
	fresh := p.s.addAddrs(as)
	if p.oneShot {
		p.disconnect("seed node: addresses received")
		return
	}
	if !relay || len(fresh) == 0 {
		return
	}
	n := 0
	for _, o := range p.s.Peers() {
		if o == p || o.oneShot {
			continue
		}
		o.send("addr", EncodeAddr(fresh))
		if n++; n == 2 {
			break
		}
	}
}

// onMempool answers a BIP35 "mempool" request with inv messages of every pooled transaction.
func (p *Peer) onMempool() {
	if p.s.mp == nil {
		return
	}
	if !p.mempoolReplyAllowed(time.Now()) || !p.waitSendRoom() {
		return
	}
	var inv []InvVect
	for _, d := range p.s.mp.Txs() {
		p.markKnown(d.ID)
		inv = append(inv, InvVect{Type: InvTx, Hash: d.ID})
		if len(inv) == MaxInvMsg {
			p.send("inv", EncodeInv(inv))
			inv = nil
			if !p.waitSendRoom() {
				return
			}
		}
	}
	if len(inv) > 0 {
		p.send("inv", EncodeInv(inv))
	}
}

// mempoolReplyAllowed rate-limits mempool requests: one reply per mempoolReplyInterval and per peer.
func (p *Peer) mempoolReplyAllowed(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.lastMempool.IsZero() && now.Sub(p.lastMempool) < mempoolReplyInterval {
		return false
	}
	p.lastMempool = now
	return true
}

// onNotFound releases blocks the peer cannot serve (pruned, reorged away) so they are fetched elsewhere.
func (p *Peer) onNotFound(items []InvVect) {
	freed := false
	for _, it := range items {
		if it.Type != InvBlock {
			continue
		}
		p.mu.Lock()
		_, ok := p.inflight[it.Hash]
		delete(p.inflight, it.Hash)
		p.mu.Unlock()
		if ok {
			p.s.unclaim(it.Hash)
			freed = true
		}
	}
	if !freed {
		return
	}
	for _, o := range p.s.Peers() {
		if o != p {
			o.mu.Lock()
			o.lastLocator = types.Hash{}
			o.mu.Unlock()
			o.sendGetHeaders()
		}
	}
	p.requestBlocks()
}

func (p *Peer) onHeaders(hs []types.Header) {
	if len(hs) == 0 {
		return
	}
	var prevHeight int64 = -1
	var prev types.Hash
	added := 0
	for i := range hs {
		h := &hs[i]
		hash := h.Hash()
		if i == 0 {
			ph, ok := p.s.headerHeight(p, h.PrevBlock)
			if !ok {
				// Not connecting to anything we know: ask again from our locator.
				p.s.Misbehave(p, 5, "unconnected headers")
				p.sendGetHeaders()
				return
			}
			prevHeight = ph
		} else if h.PrevBlock != prev {
			p.s.Misbehave(p, 20, "non-continuous headers")
			return
		}
		if !h.IsAuxPow() {
			// Direct blocks: the PoW is verifiable from the header alone.
			if err := consensus.CheckHeaderPow(h, nil, p.s.p); err != nil {
				p.s.Misbehave(p, 100, "header with invalid pow: "+err.Error())
				return
			}
		}
		height := prevHeight + 1
		p.setHeaderHeight(hash, height)
		p.markKnown(hash)
		if !p.s.chain.IsKnown(hash) {
			p.mu.Lock()
			full := len(p.queue) >= maxQueuedBlocks
			if !full {
				p.queue = append(p.queue, hash)
			} else if height > p.bestHeight {
				p.bestHeight = height // so maintain() resumes the header sync once the queue is empty
			}
			p.mu.Unlock()
			if full {
				// Download queue full: stop here; maintain() asks for headers again once it has drained.
				p.requestBlocks()
				return
			}
			added++
		}
		prev, prevHeight = hash, height
	}
	p.mu.Lock()
	if prevHeight > p.bestHeight {
		p.bestHeight = prevHeight
	}
	p.mu.Unlock()
	if len(hs) == MaxHeadersMsg {
		loc := append([]types.Hash{prev}, p.s.chain.Locator()...)
		if len(loc) > MaxLocator {
			loc = loc[:MaxLocator]
		}
		p.send("getheaders", (&LocatorMsg{Locator: loc}).Encode())
	}
	p.requestBlocks()
}

func (p *Peer) requestBlocks() {
	var want []InvVect
	p.mu.Lock()
	for len(p.inflight) < MaxInFlightPerPeer && len(p.queue) > 0 {
		h := p.queue[0]
		p.queue = p.queue[1:]
		if p.s.chain.IsKnown(h) {
			continue
		}
		if !p.s.claim(h, p.id) {
			continue
		}
		p.inflight[h] = time.Now()
		want = append(want, InvVect{Type: InvBlock, Hash: h})
	}
	p.mu.Unlock()
	if len(want) > 0 {
		p.send("getdata", EncodeInv(want))
	}
}

func (p *Peer) onInv(items []InvVect) {
	var txs []InvVect
	needHeaders := false
	for _, it := range items {
		p.markKnown(it.Hash)
		switch it.Type {
		case InvBlock:
			if !p.s.chain.IsKnown(it.Hash) {
				needHeaders = true
			} else if p.s.chain.IsOrphan(it.Hash) {
				needHeaders = true
			}
		case InvTx:
			if p.s.mp != nil && !p.s.mp.Has(it.Hash) && !p.s.mp.HaveOrphan(it.Hash) {
				txs = append(txs, it)
			}
		}
	}
	if needHeaders {
		p.mu.Lock()
		p.lastLocator = types.Hash{} // force
		p.mu.Unlock()
		p.sendGetHeaders()
	}
	if len(txs) > 0 {
		p.send("getdata", EncodeInv(txs))
	}
}

// noteHeight raises the peer's known height (getpeerinfo synced_headers, explorer /network, wallet sync target).
// A peer that downloads blocks from us never announces them back, so without this its height stayed at the
// value of its version message or of the last headers it sent us (testnet audit 18/12/2026).
// Only lower bounds taken from our own main chain are passed here, so it never makes us think a peer is ahead.
func (p *Peer) noteHeight(h int64) {
	p.mu.Lock()
	if h > p.bestHeight {
		p.bestHeight = h
	}
	p.mu.Unlock()
}

// noteLocatorHeight: a locator starts at the sender's tip. When that first entry is on our main chain, the peer
// is at least at that height (from is the height FindLocatorFork matched; it is 0 when nothing matched).
func (p *Peer) noteLocatorHeight(loc []types.Hash, from int64) {
	if len(loc) > 0 && from > 0 && p.s.chain.InMainChain(loc[0]) {
		p.noteHeight(from)
	}
}

func (p *Peer) onGetData(items []InvVect) {
	var missing []InvVect
	for _, it := range items {
		switch it.Type {
		case InvBlock:
			if !p.waitSendRoom() {
				return
			}
			raw, err := p.s.chain.Store().GetBlockBytes(it.Hash)
			if err != nil {
				missing = append(missing, it) // unknown or pruned
				continue
			}
			p.markKnown(it.Hash)
			if h := p.s.chain.MainHeightOf(it.Hash); h > 0 {
				p.noteHeight(h - 1) // it asks for this block, so it already has the parent
			}
			p.send("block", raw)
		case InvTx:
			var tx *types.Tx
			if p.s.mp != nil {
				tx = p.s.mp.Get(it.Hash)
			}
			if tx == nil {
				missing = append(missing, it)
				continue
			}
			p.markKnown(it.Hash)
			p.send("tx", tx.Bytes())
		default:
			missing = append(missing, it)
		}
	}
	if len(missing) > 0 {
		p.send("notfound", EncodeInv(missing))
	}
}

func (p *Peer) onBlock(b *types.Block) {
	h := b.Hash()
	p.markKnown(h)
	p.mu.Lock()
	delete(p.inflight, h)
	p.mu.Unlock()
	p.s.unclaim(h)
	if seed, class := p.s.chain.ClassifyRandomX(b); class == chain.RandomXBestChain || class == chain.RandomXSideBranch {
		if !p.admitRandomXKey(seed, class) {
			p.requestBlocks()
			return
		}
	}
	isRX := b.Header.Algo() == types.AlgoRandomX && b.Header.IsAuxPow()
	if isRX && p.randomXGroupMuted() {
		p.requestBlocks()
		return
	}
	err := p.s.chain.ProcessBlock(b)
	if isRX && err != nil && errors.Is(err, consensus.ErrAuxParentPow) {
		p.noteRandomXBadPow()
	}
	switch {
	case err == nil:
	case errors.Is(err, chain.ErrDuplicate), errors.Is(err, chain.ErrRandomXDeferred), errors.Is(err, chain.ErrLightDeferred):
	case errors.Is(err, chain.ErrOrphan):
		p.mu.Lock()
		p.lastLocator = types.Hash{}
		p.mu.Unlock()
		p.sendGetHeaders()
	default:
		var re *chain.RuleError
		if errors.As(err, &re) && re.Ban <= 0 {
			if p.softReject(err, time.Now()) {
				p.disconnect(fmt.Sprintf("more than %d rejected blocks in %s", SoftRejectLimit, SoftRejectWindow))
				return
			}
			break
		}
		p.s.log.Printf("p2p: block %s from peer %d rejected: %v", h, p.id, err)
		p.s.Misbehave(p, chain.BanScore(err), "invalid block: "+err.Error())
	}
	p.requestBlocks()
}

// RandomX DoS policy, per peer (pow/randomx/DESIGN.md rule B.4): a peer may offer one unknown seed key per
// RandomXKeyWindow; a second one costs RandomXKeyScore misbehaviour and its unknown-key randomx blocks are ignored
// for RandomXKeyWindow. Best-chain blocks during initial block download are exempt (a syncing node meets one new
// key per Monero epoch it downloads).
const (
	RandomXKeyWindow = time.Hour
	RandomXKeyScore  = 50
)

// rxSource is the unknown-key budget of one source network (banKey: an IPv4 address or an IPv6 /64). It used to
// live on the Peer, so it started again at every reconnect and for every address of one /64.
type rxSource struct {
	keys       map[types.Hash]time.Time
	mutedUntil time.Time
}

const maxRXSources = 4096

// Failed RandomX parent PoW per wide network (node policy, no verdict change). A junk proof costs the node one
// RandomX hash (~0.26 s of one core) before its sender is banned, and a ban covers one IPv4 address or one IPv6
// /64: a holder of an IPv6 /48 has 65,536 of those. Past RandomXBadPowPerGroup failures within RandomXBadPowWindow
// from one IPv4 /24 or IPv6 /48, randomx blocks from that network are dropped unverified (no work, no ban) for
// RandomXBadPowMute. Inbound peers only, for both the count and the mute: the sender of junk proofs has to
// connect to us, while sync depends on the outbound peers the node chose, so an attacker sharing a hosting range
// with a seed or pool node cannot cut the node off from it. An honest inbound peer in a muted range loses relay of
// its randomx blocks for that hour (the node gets them from its other peers); a dropped block is not requested
// again from that peer (requestBlocks only takes hashes still queued), so there is no request/drop loop.
const (
	RandomXBadPowPerGroup = 4
	RandomXBadPowWindow   = 10 * time.Minute
	RandomXBadPowMute     = time.Hour
	maxRXBadGroups        = 4096
)

type rxBadGroup struct {
	fails      []time.Time
	mutedUntil time.Time
}

// wideGroup is the network a failed-PoW budget is shared by: an IPv4 /24 or an IPv6 /48.
func wideGroup(host string) string {
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return ip.Mask(net.CIDRMask(48, 128)).String() + "/48"
}

// randomXGroupMuted reports whether randomx blocks from p (an inbound peer) are being dropped unverified.
func (p *Peer) randomXGroupMuted() bool {
	host := hostOf(p.addr)
	if !p.inbound || isLoopback(host) {
		return false
	}
	s := p.s
	s.rxMu.Lock()
	defer s.rxMu.Unlock()
	g := s.rxBad[wideGroup(host)]
	return g != nil && time.Now().Before(g.mutedUntil)
}

// noteRandomXBadPow records a failed randomx parent PoW from p's wide network (inbound peers only).
func (p *Peer) noteRandomXBadPow() {
	host := hostOf(p.addr)
	if !p.inbound || isLoopback(host) {
		return
	}
	now := time.Now()
	key := wideGroup(host)
	s := p.s
	s.rxMu.Lock()
	defer s.rxMu.Unlock()
	if s.rxBad == nil {
		s.rxBad = map[string]*rxBadGroup{}
	}
	if len(s.rxBad) >= maxRXBadGroups {
		for k, v := range s.rxBad {
			if now.After(v.mutedUntil) && (len(v.fails) == 0 || now.Sub(v.fails[len(v.fails)-1]) > RandomXBadPowWindow) {
				delete(s.rxBad, k)
			}
		}
		for k := range s.rxBad {
			if len(s.rxBad) < maxRXBadGroups {
				break
			}
			delete(s.rxBad, k)
		}
	}
	g := s.rxBad[key]
	if g == nil {
		g = &rxBadGroup{}
		s.rxBad[key] = g
	}
	kept := g.fails[:0]
	for _, t := range g.fails {
		if now.Sub(t) <= RandomXBadPowWindow {
			kept = append(kept, t)
		}
	}
	g.fails = append(kept, now)
	if len(g.fails) > RandomXBadPowPerGroup {
		g.mutedUntil = now.Add(RandomXBadPowMute)
		g.fails = g.fails[:0]
		s.log.Printf("p2p: randomx blocks from %s dropped for %s (more than %d failed parent PoW in %s)", key, RandomXBadPowMute, RandomXBadPowPerGroup, RandomXBadPowWindow)
	}
}

// admitRandomXKey records an unknown seed key offered by p; false = drop the block (no RandomX work).
func (p *Peer) admitRandomXKey(seed types.Hash, class chain.RandomXClass) bool {
	if class == chain.RandomXBestChain && p.s.chain.InitialDownload() {
		return true // bounded by the chain's best-chain build bucket
	}
	now := time.Now()
	src := banKey(hostOf(p.addr))
	s := p.s
	s.rxMu.Lock()
	if s.rxSrc == nil {
		s.rxSrc = map[string]*rxSource{}
	}
	if len(s.rxSrc) >= maxRXSources {
		for k, v := range s.rxSrc { // drop what has expired; if every entry is live, drop arbitrary ones
			live := now.Before(v.mutedUntil)
			for _, t := range v.keys {
				live = live || now.Sub(t) <= RandomXKeyWindow
			}
			if !live {
				delete(s.rxSrc, k)
			}
		}
		for k := range s.rxSrc {
			if len(s.rxSrc) < maxRXSources {
				break
			}
			delete(s.rxSrc, k)
		}
	}
	e := s.rxSrc[src]
	if e == nil {
		e = &rxSource{keys: map[types.Hash]time.Time{}}
		s.rxSrc[src] = e
	}
	if now.Before(e.mutedUntil) {
		s.rxMu.Unlock()
		s.log.Printf("p2p: peer %d: randomx block with unknown seed key ignored (muted)", p.id)
		return false
	}
	for k, t := range e.keys {
		if now.Sub(t) > RandomXKeyWindow {
			delete(e.keys, k)
		}
	}
	if _, ok := e.keys[seed]; !ok {
		e.keys[seed] = now
	}
	over := len(e.keys) > 1
	if over {
		delete(e.keys, seed)
		e.mutedUntil = now.Add(RandomXKeyWindow)
	}
	s.rxMu.Unlock()
	if over {
		s.Misbehave(p, RandomXKeyScore, fmt.Sprintf("more than one unknown randomx seed key per hour (%s, %s)", seed, class))
		return false
	}
	return true
}

func (p *Peer) onTx(tx *types.Tx) {
	id := tx.TxID()
	p.markKnown(id)
	if p.s.mp == nil {
		return
	}
	missing, err := p.s.mp.ProcessTx(tx, p.id)
	if errors.Is(err, mempool.ErrOrphanTx) {
		// Ask the relaying peer for the parents we lack.
		var want []InvVect
		for _, h := range missing {
			if !p.s.mp.Has(h) && !p.s.mp.HaveOrphan(h) {
				want = append(want, InvVect{Type: InvTx, Hash: h})
			}
		}
		if len(want) > 0 {
			p.send("getdata", EncodeInv(want))
		}
		return
	}
	if err == nil || errors.Is(err, mempool.ErrDuplicate) || errors.Is(err, mempool.ErrMissing) ||
		errors.Is(err, mempool.ErrInChain) || errors.Is(err, mempool.ErrConflict) || errors.Is(err, mempool.ErrLowFee) ||
		errors.Is(err, mempool.ErrFull) || errors.Is(err, mempool.ErrNonStandard) ||
		errors.Is(err, mempool.ErrNonFinal) { // policy, not misbehaviour: older nodes still relay non-final txs
		return
	}
	// Consensus-invalid transaction (bad signature, malformed values...).
	p.s.Misbehave(p, 10, "invalid tx: "+err.Error())
}

// avoidDial stops the connection manager from dialing a gossiped address (static -connect/-addnode entries are
// always retried).
func (s *Server) avoidDial(addr string, d time.Duration) {
	if addr == "" {
		return
	}
	if _, static := indexOf(s.cfg.Connect, addr); static {
		return
	}
	if _, static := indexOf(s.cfg.AddNode, addr); static {
		return
	}
	s.mu.Lock()
	s.noDial[addr] = time.Now().Add(d)
	delete(s.addrs, addr)
	s.mu.Unlock()
}

// duplicateToDrop: if another connection to the same node exists, returns the one to close. Both ends decide
// identically: keep the link initiated by the node with the lower nonce; if both links were initiated by the same
// node, close the newer one (p).
//
// "The same node" means the same version nonce AND the same remote IP. The nonce alone proves nothing: every node
// sends its nonce to every peer, so anyone can claim the nonce of an honest node. With the nonce alone, a peer
// connecting from elsewhere with the nonce of node B made this node close its own link to B, stop dialing B and
// forget B's address. The remote IP of a TCP connection cannot be claimed, so two links are merged only when both
// really end at one host; two links to one node seen under different IPs simply both stay.
func (s *Server) duplicateToDrop(p *Peer, nonce uint64) *Peer {
	host := hostOf(p.addr)
	s.mu.Lock()
	var q *Peer
	for _, x := range s.peers {
		if x != p && x.remoteNonce.Load() == nonce && hostOf(x.addr) == host {
			q = x
			break
		}
	}
	s.mu.Unlock()
	if q == nil {
		return nil
	}
	initiator := func(x *Peer) uint64 {
		if x.inbound {
			return nonce
		}
		return s.nonce
	}
	if ip, iq := initiator(p), initiator(q); ip != iq && ip < iq {
		return q
	}
	return p
}
