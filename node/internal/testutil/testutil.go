// Package testutil has helpers shared by the node tests: a virtual clock (so mining hundreds of regtest blocks
// never trips the future-time rule and LWMA stays near the target spacing) and CPU block mining.
package testutil

import (
	"io"
	"log"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/mempool"
	"github.com/Veinium/veinium/node/mining"
)

// BlockStep is how far the virtual clock advances per mined block (2 alternating algos * 90 s = 180 s per algo,
// i.e. the per-algo target spacing, so LWMA stays at the regtest pow limit).
const BlockStep = 90

// Clock is a virtual unix clock shared by all nodes of a test. With a non-zero Step every Now() call advances it
// (for code paths that mine without calling Advance, e.g. the generatetoaddress RPC).
type Clock struct {
	t    atomic.Int64
	Step int64
}

func NewClock() *Clock {
	c := &Clock{}
	c.t.Store(time.Now().Unix())
	return c
}

func (c *Clock) Now() int64      { return c.t.Add(c.Step) }
func (c *Clock) Advance(d int64) { c.t.Add(d) }
func (c *Clock) Set(v int64)     { c.t.Store(v) }

// Logger returns a logger writing to the test log when VEINIUM_TEST_LOG=1 (legacy VEIN_TEST_LOG=1), else
// discarding.
func Logger(t testing.TB) *log.Logger {
	if os.Getenv("VEINIUM_TEST_LOG") == "1" || os.Getenv("VEIN_TEST_LOG") == "1" {
		return log.New(testWriter{t}, "", log.Lmicroseconds)
	}
	return log.New(io.Discard, "", 0)
}

type testWriter struct{ t testing.TB }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(string(p))
	return len(p), nil
}

// AlgoFor alternates sha256d / scrypt by height so MaxConsecutive is never hit.
func AlgoFor(height int64) int {
	if height%2 == 0 {
		return types.AlgoSHA256D
	}
	return types.AlgoScrypt
}

// OpScript is a trivial anyone-can-spend-looking payout script used where the payout does not matter.
var OpScript = consensus.P2PKHScript([20]byte{1, 2, 3})

// BuildBlock builds and solves (without submitting) a block on c's tip.
func BuildBlock(t testing.TB, c *chain.Chain, mp *mempool.Mempool, clk *Clock, algo int, aux bool, script []byte) *types.Block {
	t.Helper()
	clk.Advance(BlockStep)
	tpl, err := mining.NewTemplate(c, mp, algo, aux, script)
	if err != nil {
		t.Fatalf("template: %v", err)
	}
	b := tpl.Block
	if aux {
		a, err := mining.FakeAuxPowForBlock(b, tpl.Target, tagFor(algo), tpl.Height, 1<<20)
		if err != nil {
			t.Fatalf("aux: %v", err)
		}
		b.AuxPow = a
	} else if err := mining.SolveDirect(b, 1<<24); err != nil {
		t.Fatalf("solve: %v", err)
	}
	return b
}

func tagFor(algo int) string {
	return []string{"BTC", "LTC", "RVN", "DASH", "GRS", "ZEC", "BTCZ", "XMR"}[algo]
}

// Mine builds, solves and processes one block.
func Mine(t testing.TB, c *chain.Chain, mp *mempool.Mempool, clk *Clock, algo int, aux bool, script []byte) *types.Block {
	t.Helper()
	b := BuildBlock(t, c, mp, clk, algo, aux, script)
	if err := c.ProcessBlock(b); err != nil {
		t.Fatalf("process mined block at height %d: %v", c.Height()+1, err)
	}
	return b
}

// MineN mines n blocks alternating sha256d/scrypt (direct).
func MineN(t testing.TB, c *chain.Chain, mp *mempool.Mempool, clk *Clock, n int, script []byte) []*types.Block {
	t.Helper()
	var out []*types.Block
	for i := 0; i < n; i++ {
		out = append(out, Mine(t, c, mp, clk, AlgoFor(c.Height()+1), false, script))
	}
	return out
}

// OpenChain opens a regtest chain in a temp dir using clk.
func OpenChain(t testing.TB, dir string, clk *Clock) *chain.Chain {
	t.Helper()
	c, err := chain.Open(dir, consensus.RegTestParams(), Logger(t))
	if err != nil {
		t.Fatalf("open chain: %v", err)
	}
	c.Now = clk.Now
	return c
}

// Eventually polls cond until true or timeout.
func Eventually(t testing.TB, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}
