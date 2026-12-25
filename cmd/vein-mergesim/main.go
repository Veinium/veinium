// Command vein-mergesim is a merged-mining pool simulator for Veinium (see tools/mergesim).
//
//	vein-mergesim -rpc http://127.0.0.1:17741 -rpcuser u -rpcpass p -algos sha256d,scrypt,kawpow \
//	    -rates sha256d=50,scrypt=20,kawpow=5 -duration 5m -parents 2 -dummy-aux -reorg-every 2m -reorg-depth 3
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/tools/mergesim"
	"github.com/Veinium/veinium/tools/rpc"
)

func main() {
	rpcURLs := flag.String("rpc", "http://127.0.0.1:17741", "comma-separated node RPC URLs")
	user := flag.String("rpcuser", "", "RPC user")
	pass := flag.String("rpcpass", "", "RPC password")
	algos := flag.String("algos", "sha256d,scrypt,kawpow", "algos to merge-mine")
	rates := flag.String("rates", "", "hashes/s per algo, e.g. sha256d=100,scrypt=20,kawpow=5 (absent/0 = unlimited)")
	duration := flag.Duration("duration", 5*time.Minute, "run time (0 = until Ctrl-C)")
	parents := flag.Int("parents", 1, "simulated parent chains per algo")
	dummy := flag.Bool("dummy-aux", true, "also commit a dummy second aux chain (multi-aux merkle tree)")
	extraTxs := flag.Int("parent-txs", 3, "fake non-coinbase txs per parent block")
	address := flag.String("address", "", "Veinium payout address (default: getnewaddress on the node)")
	spread := flag.Bool("spread", false, "algo i submits to node i%len(rpc) instead of the first node")
	maxBlocks := flag.Int("max-blocks", 0, "stop after N accepted blocks (0 = no limit)")
	parentEvery := flag.Duration("parent-interval", 0, "a foreign parent block every interval (0 = never)")
	sharesPerHeight := flag.Bool("shares-same-height", false, "do NOT advance the parent per Veinium block (several Veinium blocks per parent height, like real shares)")
	reorgEvery := flag.Duration("reorg-every", 0, "simulate a parent reorg every interval (0 = never)")
	reorgDepth := flag.Int("reorg-depth", 3, "parent reorg depth")
	reorgNow := flag.String("reorg-now", "", "run one parent reorg on this algo first, then continue")
	procs := flag.Int("gomaxprocs", 4, "GOMAXPROCS cap")
	verbose := flag.Bool("v", false, "verbose log")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "vein-mergesim: merged-mining pool simulator for Veinium (VNM): simulated sha256d/scrypt/kawpow")
		fmt.Fprintln(flag.CommandLine.Output(), "parent chains commit Veinium aux blocks (createauxblock/submitauxblock) on running veiniumd nodes.")
		fmt.Fprintln(flag.CommandLine.Output(), "usage: vein-mergesim [options]")
		flag.PrintDefaults()
	}
	flag.Parse()
	runtime.GOMAXPROCS(*procs)

	var nodes []*rpc.Client
	for _, u := range strings.Split(*rpcURLs, ",") {
		if u = strings.TrimSpace(u); u != "" {
			nodes = append(nodes, rpc.New(u, *user, *pass, 16))
		}
	}
	al, err := ParseAlgos(*algos)
	if err != nil {
		log.Fatal(err)
	}
	rt, err := ParseRates(*rates)
	if err != nil {
		log.Fatal(err)
	}
	cfg := mergesim.Config{Nodes: nodes, Spread: *spread, Address: *address, Algos: al, Rates: rt,
		ParentsPerAlgo: *parents, Duration: *duration, MaxBlocks: *maxBlocks, DummyAux: *dummy,
		ExtraParentTxs: *extraTxs, ParentInterval: *parentEvery, AdvanceParentOnBlock: !*sharesPerHeight,
		ReorgEvery: *reorgEvery, ReorgDepth: *reorgDepth}
	cfg.Logf = func(f string, a ...interface{}) {
		if *verbose {
			log.Printf(f, a...)
		}
	}
	cfg.OnSubmit = func(e mergesim.Event) {
		if *verbose || !e.Accepted {
			log.Printf("%-7s h=%d %s parent=%s@%d accepted=%v err=%v %s", types.AlgoName(e.Algo), e.Height,
				short(e.Hash), e.ParentTag, e.ParentHt, e.Accepted, e.Err, e.Latency.Round(time.Millisecond))
		}
	}
	sim, err := mergesim.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	start := time.Now()
	if *reorgNow != "" {
		a, ok := types.AlgoFromName(*reorgNow)
		if !ok {
			log.Fatalf("bad -reorg-now algo %q", *reorgNow)
		}
		if err := sim.Prepare(ctx); err != nil {
			log.Fatal(err)
		}
		r := sim.SimulateParentReorg(ctx, a, *reorgDepth)
		log.Printf("parent reorg on %s: %+v", *reorgNow, r)
	}
	if err := sim.Run(ctx); err != nil {
		log.Fatal(err)
	}
	fmt.Print(sim.Summary(time.Since(start)))
}

// ParseAlgos parses "sha256d,scrypt".
func ParseAlgos(s string) ([]int, error) {
	var r []int
	for _, n := range strings.Split(s, ",") {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		a, ok := types.AlgoFromName(n)
		if !ok {
			return nil, fmt.Errorf("unknown algo %q", n)
		}
		r = append(r, a)
	}
	return r, nil
}

// ParseRates parses "sha256d=100,scrypt=20".
func ParseRates(s string) (map[int]float64, error) {
	r := map[int]float64{}
	for _, kv := range strings.Split(s, ",") {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return nil, fmt.Errorf("bad rate %q", kv)
		}
		a, ok := types.AlgoFromName(k)
		if !ok {
			return nil, fmt.Errorf("unknown algo %q", k)
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, err
		}
		r[a] = f
	}
	return r, nil
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
