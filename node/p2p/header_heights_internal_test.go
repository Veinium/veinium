package p2p

import (
	"testing"

	"github.com/Veinium/veinium/core/types"
)

// Header heights are per peer (2026-12-20 review): a peer flooding free headers of merged-mined blocks must not
// be able to erase the header heights the other peers rely on while they sync.

func hashN(tag byte, n int) types.Hash {
	var h types.Hash
	h[0], h[1], h[2], h[3] = tag, byte(n), byte(n>>8), byte(n>>16)
	return h
}

func TestHeaderFloodCannotEraseOtherPeersHeaders(t *testing.T) {
	s := newLimitServer(t, Config{})
	honest := stalledPeer(t, s)
	attacker := stalledPeer(t, s)
	last := hashN(1, 0) // the last header of the honest peer's previous message, not in the chain yet
	honest.setHeaderHeight(last, 2000)
	for i := 0; i < 500_000; i++ { // the old shared table was reset after 200,000 entries
		attacker.setHeaderHeight(hashN(2, i), int64(i))
	}
	if h, ok := s.headerHeight(honest, last); !ok || h != 2000 {
		t.Fatal("a header flood from another peer erased the honest peer's header height")
	}
	attacker.hdrMu.Lock()
	n := len(attacker.hdrHeight)
	attacker.hdrMu.Unlock()
	if n > maxPeerHeaderHeights {
		t.Fatalf("a peer keeps %d header heights, limit %d", n, maxPeerHeaderHeights)
	}
	// the most recent headers of a peer stay, the oldest leave
	if _, ok := attacker.headerHeight(hashN(2, 499_999)); !ok {
		t.Fatal("the newest header height was dropped")
	}
	if _, ok := attacker.headerHeight(hashN(2, 0)); ok {
		t.Fatal("the oldest header height was kept beyond the limit")
	}
	// a header announced by one peer can be continued by another
	if h, ok := s.headerHeight(attacker, last); !ok || h != 2000 {
		t.Fatal("heights announced by another peer are not found")
	}
	if _, ok := s.headerHeight(honest, hashN(9, 9)); ok {
		t.Fatal("unknown header reported as known")
	}
}
