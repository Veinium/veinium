package p2p

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/Veinium/veinium/node/chain"
)

// A block rejected without a ban score (time too far in the future, fork below the final block) costs the sender
// no PoW: the future-time rule runs before any PoW check. Such rejections are logged at most SoftRejectLogPerWindow
// times per peer and window, and a peer past SoftRejectLimit in one window is disconnected (never banned: an
// honest peer with a skewed clock gets here too).
func TestSoftRejectFloodBounded(t *testing.T) {
	var buf bytes.Buffer
	s := &Server{log: log.New(&buf, "", 0)}
	p := &Peer{s: s, addr: "203.0.113.9:17740", inbound: true, quit: make(chan struct{})}
	now := time.Unix(1_800_000_000, 0)
	soft := &chain.RuleError{Err: errors.New("block x: block: time too far in the future"), Ban: 0}
	for i := range SoftRejectLimit {
		if p.softReject(soft, now.Add(time.Duration(i)*time.Millisecond)) {
			t.Fatalf("dropped after %d soft rejections, limit %d", i+1, SoftRejectLimit)
		}
	}
	if n := strings.Count(buf.String(), "rejected"); n > SoftRejectLogPerWindow+1 {
		t.Fatalf("%d log lines for %d soft rejections, want at most %d", n, SoftRejectLimit, SoftRejectLogPerWindow+1)
	}
	if !p.softReject(soft, now.Add(time.Second)) {
		t.Fatal("peer kept past the soft-rejection limit")
	}
	if p.score.Load() != 0 {
		t.Fatalf("soft rejections added misbehaviour %d", p.score.Load())
	}
	// A new window starts clean.
	q := &Peer{s: s, addr: "203.0.113.10:17740", inbound: true, quit: make(chan struct{})}
	for i := range SoftRejectLimit {
		q.softReject(soft, now.Add(time.Duration(i)*SoftRejectWindow/time.Duration(SoftRejectLimit)/2))
	}
	if q.softReject(soft, now.Add(SoftRejectWindow+time.Second)) {
		t.Fatal("dropped in a fresh window")
	}
}
