package chain_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
)

// TestStartupBenchmark measures chain.Open on a large regtest chain. Opt-in (slow):
//
//	VEINIUM_BENCH_STARTUP=<dir> [VEINIUM_BENCH_BLOCKS=20000] go test -run TestStartupBenchmark ./node/chain/
//
// The chain is generated into <dir> on the first run and reused afterwards.
func TestStartupBenchmark(t *testing.T) {
	dir := os.Getenv("VEINIUM_BENCH_STARTUP")
	if dir == "" {
		t.Skip("set VEINIUM_BENCH_STARTUP=<dir> to run")
	}
	n := 20000
	if v, err := strconv.Atoi(os.Getenv("VEINIUM_BENCH_BLOCKS")); err == nil && v > 0 {
		n = v
	}
	clk := testutil.NewClock()
	cdir := filepath.Join(dir, "chain")
	c, err := chain.OpenWithOptions(cdir, consensus.RegTestParams(), testutil.Logger(t), chain.Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	c.Now = clk.Now
	if h := c.Height(); h < int64(n) {
		start := time.Now()
		testutil.MineN(t, c, nil, clk, n-int(h), testutil.OpScript)
		t.Logf("generated %d blocks in %v", n-int(h), time.Since(start))
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		c = testutil.OpenChain(t, cdir, clk)
		el := time.Since(start)
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		t.Logf("open #%d: height %d in %v (alloc during open %d MB, heap in use %d MB)", i+1, c.Height(), el,
			(after.TotalAlloc-before.TotalAlloc)>>20, after.HeapInuse>>20)
		c.Close()
	}
}
