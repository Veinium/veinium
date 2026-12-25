package p2p

import (
	"net"
	"testing"
	"time"

	"github.com/Veinium/veinium/core/types"
)

// Send-buffer limits (security report of 2026-12-20, second finding): a peer that finishes the handshake and then
// stops reading must not make the node queue hundreds of megabytes of replies for it.

// stalledPeer returns a registered, handshaked peer whose remote end never reads.
func stalledPeer(t *testing.T, s *Server) *Peer {
	t.Helper()
	local, remote := net.Pipe()
	p := newPeer(s, local, true, "")
	p.gotVersion.Store(true)
	p.gotVerack.Store(true)
	p.ready.Store(true)
	s.mu.Lock()
	s.peers[p.id] = p
	s.mu.Unlock()
	t.Cleanup(func() { p.disconnect("test done"); remote.Close() })
	return p
}

func waitQuit(t *testing.T, p *Peer, d time.Duration) bool {
	t.Helper()
	select {
	case <-p.quit:
		return true
	case <-time.After(d):
		return false
	}
}

func TestSendBufferHardLimit(t *testing.T) {
	s := newLimitServer(t, Config{})
	p := stalledPeer(t, s)
	payload := make([]byte, 162_000) // one full headers message
	peak := int64(0)
	for i := 0; i < sendQueueSize; i++ { // the reporter's 2048 x 162 KB = 332 MB
		p.send("headers", payload)
		if b := p.sendBytes.Load(); b > peak {
			peak = b
		}
	}
	if peak > maxSendBufferBytes {
		t.Fatalf("%d bytes queued for one peer, hard limit %d", peak, maxSendBufferBytes)
	}
	if !waitQuit(t, p, 2*time.Second) {
		t.Fatal("a peer over the send-buffer limit was not disconnected")
	}
	if n := len(p.sendCh); n > maxSendBufferBytes/len(payload)+1 {
		t.Fatalf("%d messages queued", n)
	}
}

func TestRepeatedGetHeadersFromStalledPeerIsBounded(t *testing.T) {
	old := sendRoomTimeout
	sendRoomTimeout = 300 * time.Millisecond
	defer func() { sendRoomTimeout = old }()
	s := newLimitServer(t, Config{})
	p := stalledPeer(t, s)
	// the peer already has a full soft budget of unread replies queued
	chunk := make([]byte, 1<<20)
	for p.sendBytes.Load() <= maxQueuedSendBytes {
		p.send("headers", chunk)
	}
	before := p.sendBytes.Load()
	req := (&LocatorMsg{Locator: []types.Hash{s.chain.Tip().Hash}}).Encode()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ { // it keeps asking without reading
			if err := p.handle(&Message{Command: "getheaders", Payload: req}); err != nil {
				return
			}
			if err := p.handle(&Message{Command: "getblocks", Payload: req}); err != nil {
				return
			}
			p.handle(&Message{Command: "mempool"})
			p.handle(&Message{Command: "getaddr"})
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("handlers did not return")
	}
	if after := p.sendBytes.Load(); after > before {
		t.Fatalf("queued bytes grew from %d to %d while the peer was not reading", before, after)
	}
	if !waitQuit(t, p, 2*time.Second) {
		t.Fatal("a peer that never reads its replies was not disconnected")
	}
}

func TestMempoolRequestsAreRateLimited(t *testing.T) {
	s := newLimitServer(t, Config{})
	p := stalledPeer(t, s)
	t0 := time.Now()
	if !p.mempoolReplyAllowed(t0) {
		t.Fatal("first mempool request refused")
	}
	for i := 1; i < 100; i++ {
		if p.mempoolReplyAllowed(t0.Add(time.Duration(i) * 100 * time.Millisecond)) {
			t.Fatalf("mempool request %d answered inside the interval", i)
		}
	}
	if !p.mempoolReplyAllowed(t0.Add(mempoolReplyInterval)) {
		t.Fatal("mempool request refused after the interval")
	}
}

func TestReadingPeerStillGetsItsReplies(t *testing.T) {
	s := newLimitServer(t, Config{})
	local, remote := net.Pipe()
	p := newPeer(s, local, true, "")
	p.ready.Store(true)
	s.mu.Lock()
	s.peers[p.id] = p
	s.wg.Add(1)
	s.mu.Unlock()
	go p.writeLoop()
	defer func() { p.disconnect("test done"); remote.Close() }()
	got := make(chan string, 8)
	go func() {
		for {
			m, err := ReadMessage(remote, s.p.Magic)
			if err != nil {
				return
			}
			got <- m.Command
		}
	}()
	req := (&LocatorMsg{Locator: []types.Hash{s.chain.Tip().Hash}}).Encode()
	for i := 0; i < 5; i++ {
		if err := p.handle(&Message{Command: "getheaders", Payload: req}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 5; i++ {
		select {
		case c := <-got:
			if c != "headers" {
				t.Fatalf("got %q, want headers", c)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("reply %d not received", i)
		}
	}
}
