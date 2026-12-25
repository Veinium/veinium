package chain_test

import (
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/internal/testutil"
)

// TestSyncQueries checks the read-only queries peers use during sync: Locator,
// FindLocatorFork, MainHeaders, MainChainHashes, MainHeightOf and IsKnown.
func TestSyncQueries(t *testing.T) {
	clk := testutil.NewClock()
	a := testutil.OpenChain(t, t.TempDir(), clk)
	defer a.Close()
	b := testutil.OpenChain(t, t.TempDir(), clk)
	defer b.Close()
	common := testutil.MineN(t, a, nil, clk, 4, testutil.OpScript)
	for _, blk := range common {
		if err := b.ProcessBlock(blk); err != nil {
			t.Fatal(err)
		}
	}
	aOwn := testutil.MineN(t, a, nil, clk, 20, testutil.OpScript)
	testutil.MineN(t, b, nil, clk, 3, consensus.P2PKHScript([20]byte{9}))

	// Locator: starts at the tip, ends at genesis, strictly decreasing heights, all on the main chain.
	loc := a.Locator()
	if loc[0] != a.Tip().Hash {
		t.Fatal("locator does not start at tip")
	}
	all := a.MainChainHashes(0, 1000)
	if int64(len(all)) != a.Height()+1 || loc[len(loc)-1] != all[0] {
		t.Fatalf("locator/genesis mismatch: %d hashes, height %d", len(all), a.Height())
	}
	prev := int64(1 << 62)
	for _, h := range loc {
		hh := a.MainHeightOf(h)
		if hh < 0 || hh >= prev {
			t.Fatalf("locator entry height %d after %d", hh, prev)
		}
		prev = hh
	}
	if len(loc) > 10+8 {
		t.Fatalf("locator not exponential: %d entries for height %d", len(loc), a.Height())
	}

	// Fork point: b's locator meets a's main chain at the last common block (height 4).
	if f := a.FindLocatorFork(b.Locator()); f != 4 {
		t.Fatalf("fork at %d, want 4", f)
	}
	if f := a.FindLocatorFork([]types.Hash{{1, 2, 3}}); f != 0 {
		t.Fatalf("unknown locator gave %d", f)
	}

	// MainHeaders: from the fork, contiguous, honours max and stop.
	hs := a.MainHeaders(4, types.Hash{}, 2000)
	if len(hs) != len(aOwn) {
		t.Fatalf("MainHeaders %d, want %d", len(hs), len(aOwn))
	}
	for i, h := range hs {
		if h.Hash() != aOwn[i].Hash() {
			t.Fatalf("header %d differs", i)
		}
	}
	if n := len(a.MainHeaders(4, types.Hash{}, 5)); n != 5 {
		t.Fatalf("max ignored: %d", n)
	}
	if hs := a.MainHeaders(4, aOwn[2].Hash(), 2000); len(hs) != 3 {
		t.Fatalf("stop ignored: %d", len(hs))
	}
	if n := len(a.MainHeaders(a.Height(), types.Hash{}, 10)); n != 0 {
		t.Fatalf("headers past tip: %d", n)
	}

	// MainChainHashes bounds.
	if n := len(a.MainChainHashes(-1, 10)); n != 0 {
		t.Fatalf("negative from: %d", n)
	}
	if n := len(a.MainChainHashes(a.Height()+5, 10)); n != 0 {
		t.Fatalf("from past tip: %d", n)
	}

	// MainHeightOf / IsKnown for a block on a's side chain (b's fork block) and an unknown hash.
	bTip := b.Tip().Hash
	if a.MainHeightOf(bTip) != -1 || a.IsKnown(bTip) {
		t.Fatal("b-only block known to a")
	}
	if !a.IsKnown(aOwn[0].Hash()) || a.MainHeightOf(aOwn[0].Hash()) != 5 {
		t.Fatal("own block not known at height 5")
	}
	if a.BestHeader().Hash != a.Tip().Hash {
		t.Fatal("best header is not the tip")
	}
}
