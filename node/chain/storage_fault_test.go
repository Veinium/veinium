package chain_test

import (
	"errors"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
)

// A disk fault while applying block N must not cost the node the next good block: N+1 has to end up on the main
// chain, never marked invalid, and the peer that sent it must not be banned.
// Reported by hypothesis-next, 2026-12-24 (follow-up on the disk-error handling of testnet16).
func TestStorageFaultDoesNotInvalidateNextBlock(t *testing.T) {
	p := consensus.RegTestParams()
	clk := testutil.NewClock()
	clk.Set(int64(p.Genesis.Header.Time) + 200000)
	dir := t.TempDir()
	c := testutil.OpenChain(t, dir, clk)
	for h := 1; h <= 3; h++ {
		b, _ := buildOn(t, p, c.Tip(), "common", 0)
		if err := c.ProcessBlock(b); err != nil {
			t.Fatal(err)
		}
	}
	base := c.Tip()

	// Block N: the undo write fails once.
	n, nIdx := buildOn(t, p, base, "n", 0)
	fault := errors.New("simulated disk full")
	c.Store().FailPutUndo = func(types.Hash) error { return fault }
	err := c.ProcessBlock(n)
	c.Store().FailPutUndo = nil // the disk recovers
	if !errors.Is(err, chain.ErrStorage) {
		t.Fatalf("block N with a failing undo write: want ErrStorage, got %v", err)
	}
	if chain.BanScore(err) != 0 {
		t.Fatalf("storage error must not ban: score %d", chain.BanScore(err))
	}
	if c.Tip() != base {
		t.Fatalf("applied tip moved to %d after a storage error", c.Tip().Height)
	}

	// Block N+1 is good and built on N.
	n1, _ := buildOn(t, p, nIdx, "n1", 0)
	if err := c.ProcessBlock(n1); err != nil {
		t.Fatalf("block N+1 after the disk recovered: %v (ban score %d)", err, chain.BanScore(err))
	}
	if c.Tip().Hash != n1.Hash() {
		t.Fatalf("tip is height %d %s, want N+1 %s", c.Tip().Height, c.Tip().Hash, n1.Hash())
	}
	if err := c.ProcessBlock(n1); errors.Is(err, chain.ErrKnownInvalid) {
		t.Fatal("block N+1 was marked invalid")
	}

	// The mark, if any, would survive a restart: reopen and check again.
	c.Close()
	c = testutil.OpenChain(t, dir, clk)
	defer c.Close()
	if c.Tip().Hash != n1.Hash() {
		t.Fatalf("after restart: tip is height %d, want N+1", c.Tip().Height)
	}
}
