package p2p_test

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/p2p"
)

func TestWireRoundTrip(t *testing.T) {
	magic := [4]byte{1, 2, 3, 4}
	var buf bytes.Buffer
	if err := p2p.WriteMessage(&buf, magic, "ping", []byte{1, 2, 3, 4, 5, 6, 7, 8}); err != nil {
		t.Fatal(err)
	}
	raw := append([]byte(nil), buf.Bytes()...)
	m, err := p2p.ReadMessage(bytes.NewReader(raw), magic)
	if err != nil || m.Command != "ping" || len(m.Payload) != 8 {
		t.Fatalf("roundtrip: %v %+v", err, m)
	}
	bad := append([]byte(nil), raw...)
	bad[len(bad)-1] ^= 1
	if _, err := p2p.ReadMessage(bytes.NewReader(bad), magic); err == nil {
		t.Fatal("bad checksum accepted")
	}
	if _, err := p2p.ReadMessage(bytes.NewReader(raw), [4]byte{9, 9, 9, 9}); err == nil {
		t.Fatal("wrong magic accepted")
	}
	// Oversized length is refused before reading the payload.
	big := append([]byte(nil), raw[:24]...)
	big[16], big[17], big[18], big[19] = 0xff, 0xff, 0xff, 0x7f
	if _, err := p2p.ReadMessage(bytes.NewReader(big), magic); err == nil {
		t.Fatal("oversized payload accepted")
	}
	v := &p2p.VersionMsg{Version: 1, Services: 1, Timestamp: 123, Nonce: 42, UserAgent: "/x/", StartHeight: 7, ListenPort: 17740}
	v2, err := p2p.DecodeVersion(v.Encode())
	if err != nil || *v2 != *v {
		t.Fatalf("version: %v %+v", err, v2)
	}
	hs := []types.Header{{Version: 1, Time: 5}, {Version: 2, Time: 6}}
	hs2, err := p2p.DecodeHeaders(p2p.EncodeHeaders(hs))
	if err != nil || len(hs2) != 2 || hs2[1] != hs[1] {
		t.Fatal("headers roundtrip")
	}
	inv := []p2p.InvVect{{Type: p2p.InvBlock, Hash: types.Hash{1}}}
	inv2, err := p2p.DecodeInv(p2p.EncodeInv(inv))
	if err != nil || inv2[0] != inv[0] {
		t.Fatal("inv roundtrip")
	}
	loc := &p2p.LocatorMsg{Locator: []types.Hash{{1}, {2}}, Stop: types.Hash{3}}
	loc2, err := p2p.DecodeLocator(loc.Encode())
	if err != nil || len(loc2.Locator) != 2 || loc2.Stop != loc.Stop {
		t.Fatal("locator roundtrip")
	}
	as := []p2p.NetAddr{{Time: 1, Services: 1, IP: net.ParseIP("10.0.0.1"), Port: 17740}}
	as2, err := p2p.DecodeAddr(p2p.EncodeAddr(as))
	if err != nil || as2[0].String() != "10.0.0.1:17740" {
		t.Fatal("addr roundtrip")
	}
}

func newNode(t *testing.T, clk *testutil.Clock, mod ...func(*node.Config)) *node.Node {
	t.Helper()
	cfg := node.Config{Network: "regtest", DataDir: t.TempDir(), Listen: true, ListenAddr: "127.0.0.1", Port: -1,
		NoRPC: true, Log: testutil.Logger(t), DialInterval: 200 * time.Millisecond}
	for _, f := range mod {
		f(&cfg)
	}
	n, err := node.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	n.Chain.Now = clk.Now
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Stop)
	return n
}

func connect(t *testing.T, from, to *node.Node) {
	t.Helper()
	if err := from.P2P.Connect(to.P2P.ListenAddr().String()); err != nil {
		t.Fatal(err)
	}
}

func waitTip(t *testing.T, want types.Hash, ns ...*node.Node) {
	t.Helper()
	testutil.Eventually(t, 30*time.Second, "nodes to reach tip "+want.String(), func() bool {
		for _, n := range ns {
			if n.Chain.Tip().Hash != want {
				return false
			}
		}
		return true
	})
}

func mine(t *testing.T, n *node.Node, clk *testutil.Clock, k int, script []byte) {
	t.Helper()
	testutil.MineN(t, n.Chain, n.Mempool, clk, k, script)
}

func TestHandshakeSyncAndRelay(t *testing.T) {
	clk := testutil.NewClock()
	a, b, c := newNode(t, clk), newNode(t, clk), newNode(t, clk)
	addrA, err := a.Wallet.NewAddress()
	if err != nil {
		t.Fatal(err)
	}
	pkhA, _ := consensus.DecodeAddress(addrA, a.Params)
	scriptA := consensus.P2PKHScript(pkhA)
	// a mines before anybody is connected: b and c must catch up with headers-first sync.
	mine(t, a, clk, 103, scriptA)

	connect(t, b, a) // a <- b <- c (c may also learn a's address through addr gossip)
	connect(t, c, b)
	testutil.Eventually(t, 10*time.Second, "handshakes", func() bool {
		return len(a.P2P.Peers()) >= 1 && len(b.P2P.Peers()) >= 2 && len(c.P2P.Peers()) >= 1
	})
	waitTip(t, a.Chain.Tip().Hash, b, c)

	// New blocks are relayed (inv -> getheaders -> headers -> getdata -> block).
	mine(t, a, clk, 3, scriptA)
	waitTip(t, a.Chain.Tip().Hash, b, c)
	// A block mined at the end of the line flows back.
	mine(t, c, clk, 1, testutil.OpScript)
	waitTip(t, c.Chain.Tip().Hash, a, b)

	// Transaction relay a -> b -> c.
	dest := consensus.EncodeAddress([20]byte{0x31}, a.Params)
	txid, err := a.Wallet.Send(dest, 5*consensus.CoinUnit)
	if err != nil {
		t.Fatal(err)
	}
	testutil.Eventually(t, 10*time.Second, "tx relay", func() bool { return b.Mempool.Has(txid) && c.Mempool.Has(txid) })
	// c mines it; every mempool empties.
	mine(t, c, clk, 1, testutil.OpScript)
	waitTip(t, c.Chain.Tip().Hash, a, b)
	testutil.Eventually(t, 10*time.Second, "mempools cleared", func() bool {
		return !a.Mempool.Has(txid) && !b.Mempool.Has(txid) && !c.Mempool.Has(txid)
	})
	if _, ok := a.Chain.Utxo().Get(types.OutPoint{TxID: txid}); !ok {
		t.Fatal("tx output missing on a")
	}
	// Peer info is populated.
	pi := b.P2P.Peers()[0].Info()
	if pi.SubVer == "" || pi.Version != p2p.ProtocolVersion {
		t.Fatalf("peer info %+v", pi)
	}
}

func TestReorgAcrossNodes(t *testing.T) {
	clk := testutil.NewClock()
	a, b, c := newNode(t, clk), newNode(t, clk), newNode(t, clk)
	connect(t, c, a) // b stays offline until the end (nobody knows its address)
	mine(t, a, clk, 4, testutil.OpScript)
	waitTip(t, a.Chain.Tip().Hash, c)
	for h := int64(1); h <= 4; h++ {
		blk, _ := a.Chain.GetBlock(a.Chain.AtHeight(h).Hash)
		if err := b.Chain.ProcessBlock(blk); err != nil {
			t.Fatal(err)
		}
	}
	// Divergence: a (+c) extend by 3, b extends by 6 on its own.
	mine(t, a, clk, 3, testutil.OpScript)
	waitTip(t, a.Chain.Tip().Hash, c)
	oldTip := a.Chain.Tip().Hash
	mine(t, b, clk, 6, consensus.P2PKHScript([20]byte{0xbb}))
	bTip := b.Chain.Tip().Hash

	connect(t, b, a)
	waitTip(t, bTip, a, b, c)
	if a.Chain.InMainChain(oldTip) || c.Chain.InMainChain(oldTip) {
		t.Fatal("kept the losing branch")
	}
	for _, n := range []*node.Node{a, c} {
		if n.Chain.Utxo().Len() != b.Chain.Utxo().Len() || n.Chain.Utxo().TotalValue() != b.Chain.Utxo().TotalValue() {
			t.Fatal("UTXO sets differ after reorg")
		}
	}
	// Mining continues on the new tip and reaches everybody.
	mine(t, c, clk, 2, testutil.OpScript)
	waitTip(t, c.Chain.Tip().Hash, a, b)
}

// A raw peer that sends an invalid block is disconnected and banned.
func TestBanInvalidBlock(t *testing.T) {
	clk := testutil.NewClock()
	a := newNode(t, clk, func(c *node.Config) { c.BanLoopback = true })
	mine(t, a, clk, 2, testutil.OpScript)
	conn, err := net.Dial("tcp", a.P2P.ListenAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	magic := a.Params.Magic
	v := &p2p.VersionMsg{Version: 1, Services: 1, Timestamp: time.Now().Unix(), Nonce: 77, UserAgent: "/evil/", StartHeight: 0}
	p2p.WriteMessage(conn, magic, "version", v.Encode())
	p2p.WriteMessage(conn, magic, "verack", nil)
	testutil.Eventually(t, 5*time.Second, "handshake", func() bool { return len(a.P2P.Peers()) == 1 })

	// Valid header/pow but the coinbase overpays: fails UTXO validation -> invalid -> ban.
	b := testutil.BuildBlock(t, a.Chain, nil, clk, testutil.AlgoFor(a.Chain.Height()+1), false, testutil.OpScript)
	b.Txs[0].Outputs[0].Value += 1
	b.Header.MerkleRoot = b.TxMerkleRoot()
	b.Header.Nonce = 0
	solveBlock(t, b)
	if err := p2p.WriteMessage(conn, magic, "block", b.Bytes()); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		if _, err := p2p.ReadMessage(conn, magic); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatal("not disconnected")
			}
			break // disconnected
		}
	}
	if !a.P2P.IsBanned("127.0.0.1") {
		t.Fatal("peer not banned")
	}
	// Banned IP cannot reconnect.
	c2, err := net.Dial("tcp", a.P2P.ListenAddr().String())
	if err == nil {
		c2.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := p2p.ReadMessage(c2, magic); err == nil {
			t.Fatal("banned peer got a message")
		}
		c2.Close()
	}
	a.P2P.ClearBans()
}

func TestSelfConnectionRejected(t *testing.T) {
	clk := testutil.NewClock()
	a := newNode(t, clk)
	connect(t, a, a)
	time.Sleep(500 * time.Millisecond)
	if len(a.P2P.Peers()) != 0 {
		t.Fatal("connected to self")
	}
}

// A peer that only downloads blocks from us never announces them back: its height (getpeerinfo synced_headers,
// explorer /network, wallet sync target) must still follow from its getdata and getheaders (testnet audit 18/12/2026).
func TestPeerHeightFollowsDownloads(t *testing.T) {
	clk := testutil.NewClock()
	a, b := newNode(t, clk), newNode(t, clk)
	mine(t, a, clk, 103, testutil.OpScript)
	connect(t, b, a)
	waitTip(t, a.Chain.Tip().Hash, b)
	tip := a.Chain.Tip().Height
	testutil.Eventually(t, 10*time.Second, "a sees b's height", func() bool {
		ps := a.P2P.Peers()
		return len(ps) == 1 && ps[0].Info().SyncedHeight >= tip-1
	})
	if h := a.P2P.Peers()[0].Info().SyncedHeight; h > tip {
		t.Fatalf("peer height %d above our tip %d", h, tip)
	}
}

// TestMinPeerVersion: a node whose network sets a minimum protocol version (mainnet: 2, the version that enforces
// the launch anchor) drops a peer announcing an older one, and keeps a peer at the minimum.
func TestMinPeerVersion(t *testing.T) {
	clk := testutil.NewClock()
	strict, old, ok := newNode(t, clk), newNode(t, clk), newNode(t, clk)
	strict.Chain.Params().MinPeerVersion = p2p.ProtocolVersion + 1 // every peer of this build is "older"
	connect(t, old, strict)
	time.Sleep(time.Second)
	if n := len(strict.P2P.Peers()); n != 0 {
		t.Fatalf("a peer below the minimum version stayed connected (%d peers)", n)
	}
	strict.Chain.Params().MinPeerVersion = p2p.ProtocolVersion
	connect(t, ok, strict)
	testutil.Eventually(t, 10*time.Second, "peer at the minimum version", func() bool { return len(strict.P2P.Peers()) == 1 })
}
