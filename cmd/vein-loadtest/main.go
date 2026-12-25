// Command vein-loadtest runs load tests against running Veinium nodes and writes a markdown report to
// <out>/loadtest-<timestamp>.md (default ./reports; see tools/loadtest).
//
//	vein-loadtest -rpc http://127.0.0.1:27741,http://127.0.0.1:27751,http://127.0.0.1:27761 -rpcuser u -rpcpass p \
//	    -network regtest -block-phase 60s -skew-phase 60s -tx-phase 60s -rpc-phase 30s -rpc-clients 128
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"time"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/tools/loadtest"
)

func main() {
	urls := flag.String("rpc", "http://127.0.0.1:27741", "comma-separated node RPC URLs (node 0 = submit node)")
	user := flag.String("rpcuser", "", "RPC user")
	pass := flag.String("rpcpass", "", "RPC password")
	network := flag.String("network", "regtest", "regtest|testnet (reward parameters)")
	algos := flag.String("algos", "sha256d,scrypt,kawpow", "algos")
	baseRate := flag.Float64("rate", 0, "hashes/s per algo in the balanced phase (0 = unlimited)")
	blockPhase := flag.Duration("block-phase", 60*time.Second, "balanced block phase duration (0 = skip)")
	skewPhase := flag.Duration("skew-phase", 60*time.Second, "skewed block phase duration (0 = skip)")
	skewAlgo := flag.String("skew-algo", "sha256d", "algo that gets more hashrate in the skewed phase")
	skewFactor := flag.Float64("skew-factor", 6, "hashrate multiplier of the skewed algo")
	txPhase := flag.Duration("tx-phase", 60*time.Second, "tx flood duration (wallet half + raw half, 0 = skip)")
	txWorkers := flag.Int("tx-workers", 8, "concurrent tx senders")
	rawFund := flag.Int("raw-fund", 10, "funding txs for the raw flood")
	rawFanout := flag.Int("raw-fanout", 50, "outputs per fan-out tx in the raw flood")
	rpcPhase := flag.Duration("rpc-phase", 30*time.Second, "RPC concurrency phase (0 = skip)")
	rpcClients := flag.Int("rpc-clients", 128, "concurrent RPC clients")
	propTx := flag.Int("prop-tx", 20, "tx propagation samples")
	txMining := flag.Float64("tx-mining-rate", 2, "hashes/s per algo while txs flood (regtest: ~blocks/s)")
	reorg := flag.Int("reorg-depth", 3, "parent reorg probe depth (0 = skip)")
	out := flag.String("out", "reports", "report directory")
	procs := flag.Int("gomaxprocs", 4, "GOMAXPROCS cap for the generator")
	verbose := flag.Bool("v", false, "verbose")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "vein-loadtest: load tests against running Veinium (VNM) nodes (veiniumd), markdown report in -out.")
		fmt.Fprintln(flag.CommandLine.Output(), "usage: vein-loadtest [options]")
		flag.PrintDefaults()
	}
	flag.Parse()
	runtime.GOMAXPROCS(*procs)

	var al []int
	for _, n := range strings.Split(*algos, ",") {
		a, ok := types.AlgoFromName(strings.TrimSpace(n))
		if !ok {
			log.Fatalf("unknown algo %q", n)
		}
		al = append(al, a)
	}
	sk, ok := types.AlgoFromName(*skewAlgo)
	if !ok {
		log.Fatalf("unknown skew algo %q", *skewAlgo)
	}
	cfg := loadtest.Config{URLs: splitList(*urls), User: *user, Pass: *pass, Network: *network, Algos: al,
		BaseRate: *baseRate, BlockPhase: *blockPhase, SkewPhase: *skewPhase, SkewAlgo: sk, SkewFactor: *skewFactor,
		TxPhase: *txPhase, TxWorkers: *txWorkers, RawFundTxs: *rawFund, RawFanout: *rawFanout, RPCPhase: *rpcPhase,
		RPCClients: *rpcClients, PropTxSamples: *propTx, MiningRateTx: *txMining, ReorgDepth: *reorg, ReportDir: *out}
	cfg.Logf = func(f string, a ...interface{}) {
		if *verbose {
			log.Printf(f, a...)
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	rep, err := loadtest.Run(ctx, cfg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(rep.String())
	fmt.Fprintln(os.Stderr, "report:", rep.Path)
}

func splitList(s string) []string {
	var r []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			r = append(r, x)
		}
	}
	return r
}
