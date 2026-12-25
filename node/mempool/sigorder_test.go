package mempool_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/mempool"
)

// A transaction that is refused for a cheap reason (low fee, conflict, missing input) must be refused for that
// reason before any signature is checked: the signature hash is quadratic in the transaction size, and these
// refusals cost the sending peer nothing. The transactions here carry signatures from the wrong key, so reaching
// the signature check would give a script error instead.
func TestCheapRefusalsComeBeforeSignatures(t *testing.T) {
	e := setup(t)
	other, _ := secp256k1.GeneratePrivateKey()
	wrongSig := func(tx *types.Tx) *types.Tx {
		for i := range tx.Inputs {
			ss, err := consensus.SignP2PKH(tx, i, e.script, other)
			if err != nil {
				t.Fatal(err)
			}
			tx.Inputs[i].ScriptSig = ss
		}
		return tx
	}
	low := wrongSig(e.simple(t, e.coins[0], 1))
	if _, err := e.mp.Accept(low); !errors.Is(err, mempool.ErrLowFee) {
		t.Fatalf("low fee with bad signature: %v", err)
	}
	two := []types.OutPoint{e.coins[0], e.coins[1]}
	scripts := [][]byte{e.script, e.script}
	miss := e.spend(t, two, scripts, e.value(e.coins[0]))
	miss.Inputs[1].Prev.TxID[0] ^= 1
	if _, err := e.mp.Accept(wrongSig(miss)); !errors.Is(err, mempool.ErrMissing) {
		t.Fatalf("missing last input with bad signature: %v", err)
	}
	if _, err := e.mp.Accept(e.simple(t, e.coins[1], 10_000)); err != nil {
		t.Fatal(err)
	}
	conf := wrongSig(e.spend(t, two, scripts, e.value(e.coins[0])))
	if _, err := e.mp.Accept(conf); !errors.Is(err, mempool.ErrConflict) {
		t.Fatalf("conflicting last input with bad signature: %v", err)
	}
	// With nothing cheap to refuse, the bad signature is what stops it.
	bad := wrongSig(e.simple(t, e.coins[2], 10_000))
	if _, err := e.mp.Accept(bad); err == nil || errors.Is(err, mempool.ErrLowFee) || errors.Is(err, mempool.ErrMissing) {
		t.Fatalf("bad signature: %v", err)
	}
}

// Signatures are checked outside the pool lock, so two transactions spending the same coin can be verified at
// the same time. Exactly one may enter the pool.
func TestConcurrentDoubleSpendOneWins(t *testing.T) {
	e := setup(t)
	for round := 0; round < 3; round++ {
		a := e.simple(t, e.coins[round], 10_000)
		b := e.simple(t, e.coins[round], 20_000)
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i, tx := range []*types.Tx{a, b} {
			wg.Add(1)
			go func() { defer wg.Done(); _, errs[i] = e.mp.Accept(tx) }()
		}
		wg.Wait()
		ok := 0
		for _, err := range errs {
			if err == nil {
				ok++
			} else if !errors.Is(err, mempool.ErrConflict) {
				t.Fatalf("round %d: loser: %v", round, err)
			}
		}
		if ok != 1 {
			t.Fatalf("round %d: %d accepted, want 1", round, ok)
		}
	}
	if n, _ := e.mp.Info(); n != 3 {
		t.Fatalf("pool size %d, want 3", n)
	}
}
