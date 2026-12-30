package p2p_test

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/p2p"
)

// waitClosed reads until the node closes conn; returns how long it took.
func waitClosed(t *testing.T, conn net.Conn, magic [4]byte, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	conn.SetReadDeadline(start.Add(limit))
	for {
		if _, err := p2p.ReadMessage(conn, magic); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatalf("not disconnected within %v", limit)
			}
			return time.Since(start)
		}
	}
}

// directHeaders builds n continuous direct sha256d headers on prev; valid=false gives each a hard target that the
// (unground) hash does not meet.
func directHeaders(prev types.Hash, t0 uint32, n int, valid bool) []types.Header {
	out := make([]types.Header, 0, n)
	for i := 0; i < n; i++ {
		h := types.Header{Version: 1, PrevBlock: prev, Time: t0 + uint32(i), Bits: 0x207fffff}
		h.SetAlgo(types.AlgoSHA256D)
		if valid {
			for consensus.HashToBig(h.Hash()).Cmp(consensus.CompactToBig(h.Bits)) > 0 {
				h.Nonce++
			}
		} else {
			h.Bits = 0x1d00ffff // Bitcoin's difficulty 1: an unground header never meets it
		}
		out = append(out, h)
		prev = h.Hash()
	}
	return out
}

// Header spam with invalid PoW: the first bad header bans the peer, so a 2000-header message costs one hash.
func TestHeaderSpamInvalidPowBanned(t *testing.T) {
	clk := testutil.NewClock()
	a := newNode(t, clk, func(c *node.Config) { c.BanLoopback = true })
	defer a.P2P.ClearBans()
	conn := rawPeer(t, a)
	hs := directHeaders(a.Params.GenesisHash, consensus.GenesisTime+1, p2p.MaxHeadersMsg, false)
	start := time.Now()
	if err := p2p.WriteMessage(conn, a.Params.Magic, "headers", p2p.EncodeHeaders(hs)); err != nil {
		t.Fatal(err)
	}
	d := waitClosed(t, conn, a.Params.Magic, 10*time.Second)
	t.Logf("2000 invalid-PoW headers: peer banned and disconnected after %v", time.Since(start))
	if !a.P2P.IsBanned("127.0.0.1") {
		t.Fatal("peer not banned")
	}
	if d > 3*time.Second {
		t.Fatalf("ban took %v", d)
	}
}

// Header spam with valid floor-difficulty PoW: the per-peer download queue stays bounded.
func TestHeaderQueueBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("52,000 headers")
	}
	clk := testutil.NewClock()
	a := newNode(t, clk)
	conn := rawPeer(t, a)
	prev, t0 := a.Params.GenesisHash, consensus.GenesisTime+1
	const msgs = 26 // 52,000 headers
	for m := 0; m < msgs; m++ {
		hs := directHeaders(prev, t0, p2p.MaxHeadersMsg, true)
		if err := p2p.WriteMessage(conn, a.Params.Magic, "headers", p2p.EncodeHeaders(hs)); err != nil {
			t.Fatal(err)
		}
		prev, t0 = hs[len(hs)-1].Hash(), t0+p2p.MaxHeadersMsg
	}
	var q, inflight int
	testutil.Eventually(t, 30*time.Second, "headers processed", func() bool {
		ps := a.P2P.Peers()
		if len(ps) != 1 {
			return false
		}
		i := ps[0].Info()
		q, inflight = i.Queued, i.InFlight
		return i.SyncedHeight >= 50_000
	})
	t.Logf("52,000 floor-PoW headers: %d blocks queued, %d in flight", q, inflight)
	if q > 50_000 || inflight > p2p.MaxInFlightPerPeer {
		t.Fatalf("download queue unbounded: %d queued, %d in flight", q, inflight)
	}
}

// getdata flood from a peer that does not read: the node buffers a bounded amount and keeps serving others.
func TestGetDataFloodBounded(t *testing.T) {
	clk := testutil.NewClock()
	a := newNode(t, clk)
	mine(t, a, clk, 30, testutil.OpScript)
	var inv []p2p.InvVect
	for len(inv) < p2p.MaxInvMsg {
		for h := int64(1); h <= 30 && len(inv) < p2p.MaxInvMsg; h++ {
			inv = append(inv, p2p.InvVect{Type: p2p.InvBlock, Hash: a.Chain.AtHeight(h).Hash})
		}
	}
	conn := rawPeer(t, a)
	payload := p2p.EncodeInv(inv)
	go func() { // 200,000 block requests (~50 MB of answers), never read; the writes block once the node stops reading
		for i := 0; i < 4; i++ {
			if p2p.WriteMessage(conn, a.Params.Magic, "getdata", payload) != nil {
				return
			}
		}
	}()
	time.Sleep(3 * time.Second)
	var maxQ int64
	for _, p := range a.P2P.Peers() {
		maxQ = max(maxQ, p.Info().SendQueue)
	}
	t.Logf("getdata flood (200,000 blocks, reader stalled): %d bytes queued for the peer", maxQ)
	if maxQ > 8<<20+consensus.MaxBlockSize {
		t.Fatalf("send queue unbounded: %d bytes", maxQ)
	}
	// The node still serves an honest peer.
	b := newNode(t, clk)
	connect(t, b, a)
	waitTip(t, a.Chain.Tip().Hash, b)
}

// addr flood: a peer can make the node process 1000 addresses at once, then 0.1 per second (Bitcoin Core's
// budget); the rest is dropped without a penalty.
func TestAddrFloodRateLimited(t *testing.T) {
	clk := testutil.NewClock()
	a := newNode(t, clk)
	conn := rawPeer(t, a)
	start := time.Now()
	for m := 0; m < 5; m++ {
		as := make([]p2p.NetAddr, p2p.MaxAddrMsg)
		for i := range as {
			as[i] = p2p.NetAddr{Time: uint32(time.Now().Unix()), IP: net.IPv4(10, byte(m), byte(i>>8), byte(i)), Port: 9333}
		}
		if err := p2p.WriteMessage(conn, a.Params.Magic, "addr", p2p.EncodeAddr(as)); err != nil {
			t.Fatal(err)
		}
	}
	// A ping round trip proves the addr messages were processed.
	if err := p2p.WriteMessage(conn, a.Params.Magic, "ping", make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		m, err := p2p.ReadMessage(conn, a.Params.Magic)
		if err != nil {
			t.Fatal(err)
		}
		if m.Command == "pong" {
			break
		}
	}
	n := a.P2P.AddrCount()
	t.Logf("5 x 1000 fresh addresses in %v: %d entered the address book; peer still connected: %v",
		time.Since(start), n, a.P2P.PeerCount() == 1)
	if n > p2p.MaxAddrMsg+5 || a.P2P.PeerCount() != 1 {
		t.Fatalf("address book %d, peers %d", n, a.P2P.PeerCount())
	}
}

// Oversized message: the length field is checked before any allocation; the peer is disconnected (+50).
func TestOversizedMessageDisconnects(t *testing.T) {
	clk := testutil.NewClock()
	a := newNode(t, clk)
	conn := rawPeer(t, a)
	var hdr [24]byte
	copy(hdr[:4], a.Params.Magic[:])
	copy(hdr[4:], "block")
	binary.LittleEndian.PutUint32(hdr[16:], p2p.MaxPayload+1)
	if _, err := conn.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, conn, a.Params.Magic, 10*time.Second)
	// The socket can close before the node drops the peer from its list: wait, or rawPeer below counts it as
	// already connected and never sees the list grow.
	testutil.Eventually(t, 10*time.Second, "first peer removed", func() bool { return len(a.P2P.Peers()) == 0 })
	// A block message whose payload decodes to more than MaxBlockSize is refused with a full ban score.
	conn2 := rawPeer(t, a)
	cb := consensus.CreateCoinbase(1, 0, make([]byte, consensus.MaxBlockSize), nil)
	blk := &types.Block{Txs: []*types.Tx{cb}}
	blk.Header = types.Header{Version: 1, PrevBlock: types.Hash{1}, MerkleRoot: blk.TxMerkleRoot()}
	if err := p2p.WriteMessage(conn2, a.Params.Magic, "block", blk.Bytes()); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, conn2, a.Params.Magic, 10*time.Second)
	if n, _, _ := a.Chain.OrphanStats(); n != 0 {
		t.Fatal("oversized orphan stored")
	}
}
