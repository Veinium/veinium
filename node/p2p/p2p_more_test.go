package p2p_test

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/p2p"
)

// rawPeer handshakes with n and returns the connection.
func rawPeer(t *testing.T, n *node.Node) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", n.P2P.ListenAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	before := len(n.P2P.Peers())
	v := &p2p.VersionMsg{Version: 1, Services: 1, Timestamp: time.Now().Unix(), Nonce: uint64(time.Now().UnixNano()), UserAgent: "/raw/"}
	p2p.WriteMessage(conn, n.Params.Magic, "version", v.Encode())
	p2p.WriteMessage(conn, n.Params.Magic, "verack", nil)
	testutil.Eventually(t, 5*time.Second, "handshake", func() bool { return len(n.P2P.Peers()) > before })
	return conn
}

// expect reads messages until one with command cmd arrives (other commands are skipped).
func expect(t *testing.T, conn net.Conn, magic [4]byte, cmd string) *p2p.Message {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		m, err := p2p.ReadMessage(conn, magic)
		if err != nil {
			t.Fatalf("waiting for %s: %v", cmd, err)
		}
		if m.Command == cmd {
			return m
		}
	}
}

func TestLoopbackNeverBannedByDefault(t *testing.T) {
	clk := testutil.NewClock()
	a := newNode(t, clk)
	if err := a.P2P.Ban("127.0.0.1", time.Hour); !errors.Is(err, p2p.ErrBanLoopback) {
		t.Fatalf("loopback ban: %v", err)
	}
	if err := a.P2P.Ban("::1", time.Hour); !errors.Is(err, p2p.ErrBanLoopback) {
		t.Fatalf("::1 ban: %v", err)
	}
	conn := rawPeer(t, a)
	// 100 points of misbehaviour: disconnected, but not banned.
	for i := 0; i < 6; i++ {
		p2p.WriteMessage(conn, a.Params.Magic, "headers", []byte{0xff})
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		if _, err := p2p.ReadMessage(conn, a.Params.Magic); err != nil {
			break
		}
	}
	if a.P2P.IsBanned("127.0.0.1") {
		t.Fatal("loopback peer banned")
	}
	rawPeer(t, a) // can reconnect
}

func TestBanListPersistence(t *testing.T) {
	clk := testutil.NewClock()
	dir := t.TempDir()
	cfg := func(c *node.Config) { c.DataDir = dir }
	a := newNode(t, clk, cfg)
	if err := a.P2P.Ban("10.1.2.3", time.Hour); err != nil {
		t.Fatal(err)
	}
	a.P2P.Ban("10.9.9.9", time.Hour)
	if err := a.P2P.Ban("not-an-ip", time.Hour); err == nil {
		t.Fatal("invalid ip accepted")
	}
	a.P2P.Unban("10.9.9.9")
	a.Stop()
	if _, err := os.Stat(filepath.Join(dir, "banlist.json")); err != nil {
		t.Fatal(err)
	}
	b := newNode(t, clk, cfg)
	bs := b.P2P.Bans()
	if len(bs) != 1 || bs[0].Address != "10.1.2.3" || !b.P2P.IsBanned("10.1.2.3") {
		t.Fatalf("bans after restart: %+v", bs)
	}
	b.P2P.ClearBans()
	b.Stop()
	c := newNode(t, clk, cfg)
	if len(c.P2P.Bans()) != 0 {
		t.Fatal("clearbanned not persisted")
	}
}

// getaddr/addr exchange fills the address book, which persists in peers.dat.
func TestAddrExchangeAndPersistence(t *testing.T) {
	clk := testutil.NewClock()
	a, c := newNode(t, clk), newNode(t, clk)
	connect(t, c, a) // a learns c's listening address
	testutil.Eventually(t, 5*time.Second, "c connected", func() bool { return len(a.P2P.Peers()) == 1 })
	dir := t.TempDir()
	b := newNode(t, clk, func(cfg *node.Config) { cfg.DataDir = dir; cfg.DialInterval = time.Hour })
	connect(t, b, a)
	testutil.Eventually(t, 10*time.Second, "addresses learned", func() bool { return b.P2P.AddrCount() >= 1 })
	n := b.P2P.AddrCount()
	b.Stop()
	if _, err := os.Stat(filepath.Join(dir, "peers.dat")); err != nil {
		t.Fatal(err)
	}
	b2 := newNode(t, clk, func(cfg *node.Config) { cfg.DataDir = dir; cfg.DialInterval = time.Hour })
	if b2.P2P.AddrCount() != n {
		t.Fatalf("address book after restart: %d, want %d", b2.P2P.AddrCount(), n)
	}
}

// A -seednode is contacted once for addresses while the book is empty.
func TestSeedNode(t *testing.T) {
	clk := testutil.NewClock()
	s, c := newNode(t, clk), newNode(t, clk)
	connect(t, c, s)
	testutil.Eventually(t, 5*time.Second, "c connected", func() bool { return len(s.P2P.Peers()) == 1 })
	n := newNode(t, clk, func(cfg *node.Config) { cfg.SeedNodes = []string{s.P2P.ListenAddr().String()}; cfg.NoDNSSeed = true })
	testutil.Eventually(t, 10*time.Second, "addresses from the seed node", func() bool { return n.P2P.AddrCount() >= 1 })
}

func TestMempoolMessageAndNotFound(t *testing.T) {
	clk := testutil.NewClock()
	a := newNode(t, clk)
	addr, _ := a.Wallet.NewAddress()
	pkh, _ := consensus.DecodeAddress(addr, a.Params)
	mine(t, a, clk, 101, consensus.P2PKHScript(pkh))
	txid, err := a.Wallet.Send(consensus.EncodeAddress([20]byte{7}, a.Params), consensus.CoinUnit)
	if err != nil {
		t.Fatal(err)
	}
	conn := rawPeer(t, a)
	magic := a.Params.Magic
	p2p.WriteMessage(conn, magic, "mempool", nil)
	m := expect(t, conn, magic, "inv")
	inv, _ := p2p.DecodeInv(m.Payload)
	if len(inv) != 1 || inv[0].Hash != txid || inv[0].Type != p2p.InvTx {
		t.Fatalf("mempool inv %+v", inv)
	}
	unknown := []p2p.InvVect{{Type: p2p.InvBlock, Hash: types.Hash{0xde, 0xad}}, {Type: p2p.InvTx, Hash: types.Hash{0xbe}}}
	p2p.WriteMessage(conn, magic, "getdata", p2p.EncodeInv(unknown))
	m = expect(t, conn, magic, "notfound")
	nf, _ := p2p.DecodeInv(m.Payload)
	if len(nf) != 2 || nf[0] != unknown[0] || nf[1] != unknown[1] {
		t.Fatalf("notfound %+v", nf)
	}
	// Receiving notfound is harmless.
	p2p.WriteMessage(conn, magic, "notfound", p2p.EncodeInv(unknown))
	time.Sleep(200 * time.Millisecond)
	if len(a.P2P.Peers()) != 1 {
		t.Fatal("peer dropped after notfound")
	}
}

// A child relayed before its parent waits in the orphan pool, the node asks for the parent, and both are accepted
// once the parent arrives.
func TestOrphanTxOverTheWire(t *testing.T) {
	clk := testutil.NewClock()
	a := newNode(t, clk)
	b := newNode(t, clk)
	addr, _ := a.Wallet.NewAddress()
	pkh, _ := consensus.DecodeAddress(addr, a.Params)
	mine(t, a, clk, 100, consensus.P2PKHScript(pkh)) // exactly one mature coinbase
	for h := int64(1); h <= a.Chain.Height(); h++ {
		blk, _ := a.Chain.GetBlock(a.Chain.AtHeight(h).Hash)
		if err := b.Chain.ProcessBlock(blk); err != nil {
			t.Fatal(err)
		}
	}
	dest := consensus.EncodeAddress([20]byte{9}, a.Params)
	pid, err := a.Wallet.Send(dest, consensus.CoinUnit)
	if err != nil {
		t.Fatal(err)
	}
	cid, err := a.Wallet.Send(dest, consensus.CoinUnit) // spends the unconfirmed change of pid
	if err != nil {
		t.Fatal(err)
	}
	parent, child := a.Mempool.Get(pid), a.Mempool.Get(cid)
	if child.Inputs[0].Prev.TxID != pid {
		t.Fatal("child does not spend the parent")
	}
	conn := rawPeer(t, b)
	magic := b.Params.Magic
	p2p.WriteMessage(conn, magic, "tx", child.Bytes())
	m := expect(t, conn, magic, "getdata")
	want, _ := p2p.DecodeInv(m.Payload)
	if len(want) != 1 || want[0].Hash != pid {
		t.Fatalf("parent not requested: %+v", want)
	}
	if !b.Mempool.HaveOrphan(cid) || b.Mempool.Has(cid) {
		t.Fatal("child not held as orphan")
	}
	p2p.WriteMessage(conn, magic, "tx", parent.Bytes())
	testutil.Eventually(t, 5*time.Second, "parent and child accepted", func() bool {
		return b.Mempool.Has(pid) && b.Mempool.Has(cid) && b.Mempool.OrphanCount() == 0
	})
	if len(b.P2P.Peers()) != 1 {
		t.Fatal("relaying peer punished")
	}
}
