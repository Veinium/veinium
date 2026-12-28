package rpc

import (
	"errors"
	"testing"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/mining"
)

// A search that cannot succeed stops at the first check after the tip moved, and not before.
func TestSolveUnlessStale(t *testing.T) {
	hard := func() *types.Block {
		b := &types.Block{Header: types.Header{Version: 1, Bits: 0x03000001}} // target 1: no hash meets it
		b.Header.SetAlgo(types.AlgoSHA256D)
		return b
	}
	checks := 0
	b := hard()
	stale, err := solveUnlessStale(b, 1<<32, func() bool { checks++; return checks == 3 })
	if err != nil || !stale {
		t.Fatalf("tip moved: stale=%v err=%v", stale, err)
	}
	if checks != 3 || b.Header.Nonce != 3*256 {
		t.Fatalf("checks=%d nonce=%d, want 3 checks and nonce 768 (the search continues, it does not restart)", checks, b.Header.Nonce)
	}
	// Tip never moves: all tries are used, then ErrNoSolution.
	if stale, err := solveUnlessStale(hard(), 1024, func() bool { return false }); stale || !errors.Is(err, mining.ErrNoSolution) {
		t.Fatalf("no solution: stale=%v err=%v", stale, err)
	}
	// Easy target: solved, the tip is never reported stale.
	e := &types.Block{Header: types.Header{Version: 1, Bits: 0x207fffff}}
	e.Header.SetAlgo(types.AlgoSHA256D)
	if stale, err := solveUnlessStale(e, 1<<32, func() bool { return false }); stale || err != nil {
		t.Fatalf("easy target: stale=%v err=%v", stale, err)
	}
}
