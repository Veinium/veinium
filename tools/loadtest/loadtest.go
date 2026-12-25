// Package loadtest drives load tests against running Veinium nodes and writes a markdown report:
// (a) aux block throughput across the 3 algos + LWMA + auto-balancing + max-consecutive,
// (b) transaction throughput (wallet sendtoaddress and self-signed raw tx floods),
// (c) RPC concurrency, (d) P2P block/tx propagation across nodes.
package loadtest

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/tools/mergesim"
	"github.com/Veinium/veinium/tools/rpc"
	"github.com/Veinium/veinium/tools/txutil"
)

// Config of a load test run.
type Config struct {
	URLs       []string
	User, Pass string
	Network    string // regtest | testnet (reward params, address version fallback)

	Algos         []int
	BaseRate      float64       // hashes/s per algo for the balanced phase (0 = unlimited)
	BlockPhase    time.Duration // balanced phase
	SkewPhase     time.Duration // skewed phase: SkewAlgo gets SkewFactor x the others' rate
	SkewAlgo      int
	SkewFactor    float64
	TxPhase       time.Duration
	TxWorkers     int
	RawFundTxs    int
	RawFanout     int
	RPCPhase      time.Duration
	RPCClients    int
	PropTxSamples int
	MiningRateTx  float64 // hashes/s per algo while the tx phases run
	ReorgDepth    int     // 0 = skip the parent-reorg probe
	ReportDir     string
	Logf          func(string, ...interface{})
}

// Report collects results and renders markdown.
type Report struct {
	cfg      Config
	start    time.Time
	sections []string
	Path     string
}

func (r *Report) add(format string, a ...interface{}) {
	r.sections = append(r.sections, fmt.Sprintf(format, a...))
}

func dur(d time.Duration) string {
	switch {
	case d == 0:
		return "0"
	case d < time.Millisecond:
		return fmt.Sprintf("%.0fµs", float64(d)/1e3)
	case d < 10*time.Second:
		return fmt.Sprintf("%.1fms", float64(d)/1e6)
	}
	return d.Round(100 * time.Millisecond).String()
}

// Run executes all phases and writes the report. It returns the report path.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...interface{}) {}
	}
	if len(cfg.Algos) == 0 {
		cfg.Algos = []int{types.AlgoSHA256D, types.AlgoScrypt, types.AlgoKawPow}
	}
	rep := &Report{cfg: cfg, start: time.Now()}
	var nodes []*rpc.Client
	for _, u := range cfg.URLs {
		nodes = append(nodes, rpc.New(u, cfg.User, cfg.Pass, 32))
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("no nodes")
	}
	rp := RegTestRewardParams
	if cfg.Network == "testnet" {
		rp = TestNetRewardParams
	}

	// ---- preflight
	var pre strings.Builder
	pre.WriteString("| node | height | peers | best |\n|---|---|---|---|\n")
	for i, n := range nodes {
		h, err := n.GetBlockCount(ctx)
		if err != nil {
			return nil, fmt.Errorf("node %d (%s) unreachable: %w", i, cfg.URLs[i], err)
		}
		p, _ := n.PeerCount(ctx)
		b, _ := n.GetBestBlockHash(ctx)
		fmt.Fprintf(&pre, "| %d `%s` | %d | %d | `%s` |\n", i, cfg.URLs[i], h, p, short(b))
	}
	rep.add("## Setup\n\n%s", pre.String())
	startHeight, _ := nodes[0].GetBlockCount(ctx)

	// ---- (a)+(d) block throughput, balanced, with propagation watcher
	prop := NewPropWatcher(nodes)
	pctx, pcancel := context.WithCancel(ctx)
	var pwg sync.WaitGroup
	pwg.Add(1)
	go func() { defer pwg.Done(); prop.Run(pctx) }()

	var rejMu sync.Mutex
	var rejected []mergesim.Event
	runSim := func(name string, rates map[int]float64, d time.Duration) (*mergesim.Sim, time.Duration, error) {
		cfg.Logf("phase %s: mergesim %v for %s", name, rates, d)
		sim, err := mergesim.New(mergesim.Config{Nodes: nodes[:1], Algos: cfg.Algos, Rates: rates, ParentsPerAlgo: 2,
			Duration: d, DummyAux: true, ExtraParentTxs: 3, AdvanceParentOnBlock: true,
			OnSubmit: func(e mergesim.Event) {
				if e.Accepted {
					prop.Accepted(e.Height, e.SubmitAt.Add(e.Latency))
				} else {
					rejMu.Lock()
					rejected = append(rejected, e)
					rejMu.Unlock()
				}
			}})
		if err != nil {
			return nil, 0, err
		}
		t0 := time.Now()
		err = sim.Run(ctx)
		return sim, time.Since(t0), err
	}
	simTable := func(sim *mergesim.Sim, el time.Duration) string {
		st, _ := sim.Stats()
		var b strings.Builder
		b.WriteString("| algo | jobs | stale | hashes | found | accepted | rejected | accept rate | blocks/min | submit p50 | submit p95 |\n|---|---|---|---|---|---|---|---|---|---|---|\n")
		tot := 0
		for _, a := range cfg.Algos {
			x := st[a]
			tot += x.Accepted
			rate := 0.0
			if x.Found > 0 {
				rate = 100 * float64(x.Accepted) / float64(x.Found)
			}
			p50, p95, _, _ := Percentiles(x.SubmitLatency)
			fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %.1f%% | %.1f | %s | %s |\n", types.AlgoName(a), x.Jobs,
				x.StaleJobs, x.Hashes, x.Found, x.Accepted, x.Rejected, rate, float64(x.Accepted)/el.Minutes(), dur(p50), dur(p95))
		}
		fmt.Fprintf(&b, "\nTotal accepted: **%d** blocks in %s (%.1f blocks/min).\n", tot, el.Round(time.Second), float64(tot)/el.Minutes())
		var reasons []string
		for _, a := range cfg.Algos {
			for k, v := range st[a].Reasons {
				reasons = append(reasons, fmt.Sprintf("- %s: `%s` x%d", types.AlgoName(a), k, v))
			}
		}
		sort.Strings(reasons)
		if len(reasons) > 0 {
			b.WriteString("\nRejections / errors:\n\n" + strings.Join(reasons, "\n") + "\n")
		}
		return b.String()
	}
	rates := map[int]float64{}
	for _, a := range cfg.Algos {
		rates[a] = cfg.BaseRate
	}
	if cfg.BlockPhase > 0 {
		sim, el, err := runSim("balanced", rates, cfg.BlockPhase)
		if err != nil {
			rep.add("## (a) Block throughput — balanced\n\nFAILED: %v\n", err)
		} else {
			rep.add("## (a) Block throughput — balanced hashrate (%s each, %s)\n\n%s", rateStr(cfg.BaseRate), cfg.BlockPhase, simTable(sim, el))
		}
	}
	skewStart, _ := nodes[0].GetBlockCount(ctx)
	if cfg.SkewPhase > 0 {
		sk := map[int]float64{}
		for _, a := range cfg.Algos {
			sk[a] = cfg.BaseRate
		}
		if cfg.BaseRate > 0 {
			sk[cfg.SkewAlgo] = cfg.BaseRate * cfg.SkewFactor
		} else {
			// unlimited base: throttle the others instead
			for _, a := range cfg.Algos {
				if a != cfg.SkewAlgo {
					sk[a] = 4
				}
			}
			sk[cfg.SkewAlgo] = 0
		}
		sim, el, err := runSim("skewed", sk, cfg.SkewPhase)
		if err != nil {
			rep.add("## (a) Block throughput — skewed\n\nFAILED: %v\n", err)
		} else {
			rep.add("## (a) Block throughput — skewed hashrate (%s x%.0f, %s)\n\n%s",
				types.AlgoName(cfg.SkewAlgo), cfg.SkewFactor, cfg.SkewPhase, simTable(sim, el))
		}
	}
	pcancel()
	pwg.Wait()

	// chain analysis (whole chain from genesis: needed for exact reward recomputation)
	tip, _ := nodes[0].GetBlockCount(ctx)
	blocks, err := ScanChain(ctx, nodes[0], 0, tip)
	if err != nil {
		rep.add("## Chain analysis\n\nscan failed: %v\n", err)
	} else {
		var b strings.Builder
		run, runAlgo := MaxRun(blocks)
		fmt.Fprintf(&b, "Chain height %d (this run: %d → %d). Longest same-algo run: **%d** (%s) — rule max is 6.\n\n",
			tip, startHeight, tip, run, types.AlgoName(runAlgo))
		// submitauxblock only returns false (reason in the node log): classify rejections from the chain.
		cons, stale, other := ClassifyRejections(blocks, rejected)
		fmt.Fprintf(&b, "Rejected submissions: %d — **max-consecutive rule hits: %d** (the 6 main-chain blocks below were all the same algo), %d stale/race (tip moved), %d other.\n\n",
			len(rejected), cons, stale, other)
		window := blocks
		if len(blocks) > rp.Window {
			window = blocks[len(blocks)-rp.Window:]
		}
		c, n := AlgoShare(window)
		skewBlocks := blocks
		if int(skewStart) < len(blocks) {
			skewBlocks = blocks[skewStart:]
		}
		cs, ns := AlgoShare(skewBlocks)
		b.WriteString("| algo | share last W blocks | share in skew phase | target | mean coinbase (skew phase, VNM) |\n|---|---|---|---|---|\n")
		rcSkew := CheckRewards(blocks, rp, skewStart+1)
		for _, a := range cfg.Algos {
			fmt.Fprintf(&b, "| %s | %.1f%% (%d/%d) | %.1f%% (%d/%d) | 33.3%% | %.4f |\n", types.AlgoName(a),
				pct(c[a], n), c[a], n, pct(cs[a], ns), cs[a], ns, rcSkew.PerAlgoMean[a])
		}
		rc := CheckRewards(blocks, rp, 1)
		fmt.Fprintf(&b, "\nReward check (SPEC §6 recomputed independently, coinbase-only blocks): %d checked, **%d exact**, %d mismatches. %s\n",
			rc.Checked, rc.Exact, rc.Mismatch, rc.FirstMismatch)
		fmt.Fprintf(&b, "\nDevelopment fund check (SPEC §6.1, 3 %% of the subsidy): %d blocks owe it, **%d missing**, %.8f VNM paid to the fund. %s\n",
			rc.FundChecked, rc.FundMissing, float64(rc.FundTotal)/1e8, rc.FirstFundMissing)
		b.WriteString("\n### LWMA per algo\n\n| algo | blocks | LWMA active (>=46) | first bits | last bits | difficulty x | mean solvetime last 45 | target |\n|---|---|---|---|---|---|---|---|\n")
		for _, s := range LWMAStats(blocks, 45, float64(60*rp.AlgosAt(int64(len(blocks))).Count())) {
			fmt.Fprintf(&b, "| %s | %d | %v | %08x | %08x | %.1f | %.1fs | %.0fs |\n", types.AlgoName(s.Algo), s.Blocks, s.Active,
				s.FirstBits, s.LastBits, s.DiffGrowth, s.MeanSolveLast, s.TargetSpacingAlgo)
		}
		if mi, err := nodes[0].Raw(ctx, "getmininginfo"); err == nil {
			fmt.Fprintf(&b, "\n`getmininginfo` at end of block phases:\n\n```json\n%s\n```\n", indent(mi))
		}
		rep.add("## (a) Chain analysis: auto-balancing, rewards, LWMA\n\n%s", b.String())
	}

	// (d) propagation
	{
		d, miss := prop.Delays(0)
		var b strings.Builder
		if len(nodes) < 2 {
			b.WriteString("Single node: propagation not measured.\n")
		} else {
			b.WriteString("Delay between `submitauxblock` returning on node 0 and node k reporting that height (`getblockcount` polled every 20 ms).\n\n| node | blocks | p50 | p95 | p99 | max | never seen |\n|---|---|---|---|---|---|---|\n")
			for i := 1; i < len(nodes); i++ {
				p50, p95, p99, mx := Percentiles(d[i])
				fmt.Fprintf(&b, "| %d | %d | %s | %s | %s | %s | %d |\n", i, len(d[i]), dur(p50), dur(p95), dur(p99), dur(mx), miss[i])
			}
		}
		rep.add("## (d) P2P block propagation\n\n%s", b.String())
	}

	// ---- (b) transactions, with background mining
	if cfg.TxPhase > 0 {
		rep.add("%s", txPhase(ctx, cfg, nodes, rp))
	}

	// ---- (c) RPC concurrency
	if cfg.RPCPhase > 0 {
		r := RPCBench(ctx, cfg.URLs, cfg.User, cfg.Pass, cfg.RPCClients, cfg.RPCPhase)
		var b strings.Builder
		p50, p95, p99, mx := Percentiles(r.Lat)
		fmt.Fprintf(&b, "%d concurrent clients over %d node(s) for %s: **%d calls, %.0f calls/s, error rate %.2f%%**, p50 %s, p95 %s, p99 %s, max %s.\n\n",
			r.Clients, len(cfg.URLs), r.Duration.Round(time.Second), r.Calls, float64(r.Calls)/r.Duration.Seconds(),
			100*float64(r.Errors)/float64(max(r.Calls, 1)), dur(p50), dur(p95), dur(p99), dur(mx))
		b.WriteString("| method | calls | errors | p50 | p95 | p99 | last error |\n|---|---|---|---|---|---|---|\n")
		for _, m := range r.Methods {
			p50, p95, p99, _ := Percentiles(m.Lat)
			fmt.Fprintf(&b, "| %s | %d | %d | %s | %s | %s | %s |\n", m.Method, m.Calls, m.Errors, dur(p50), dur(p95), dur(p99), trunc(m.LastErr, 60))
		}
		rep.add("## (c) RPC concurrency\n\n%s", b.String())
	}

	// ---- parent reorg probe (registry alert path)
	if cfg.ReorgDepth > 0 {
		sim, err := mergesim.New(mergesim.Config{Nodes: nodes[:1], Algos: cfg.Algos, DummyAux: true, AdvanceParentOnBlock: true})
		if err == nil {
			err = sim.Prepare(ctx)
		}
		if err != nil {
			rep.add("## Parent reorg probe\n\nFAILED: %v\n", err)
		} else {
			a := cfg.Algos[len(cfg.Algos)-1]
			if len(cfg.Algos) > 1 {
				a = cfg.Algos[1]
			}
			// keep other algos mining meanwhile so max-consecutive does not block the probe
			bctx, bcancel := context.WithCancel(ctx)
			bg, _ := mergesim.New(mergesim.Config{Nodes: nodes[:1], Algos: others(cfg.Algos, a), DummyAux: true, AdvanceParentOnBlock: true,
				Rates: uniform(others(cfg.Algos, a), 20)})
			var bw sync.WaitGroup
			if bg != nil {
				bw.Add(1)
				go func() { defer bw.Done(); _ = bg.Run(bctx) }()
			}
			r := sim.SimulateParentReorg(ctx, a, cfg.ReorgDepth)
			bcancel()
			bw.Wait()
			alerts, _ := nodes[0].Raw(ctx, "getparentalerts")
			rep.add("## Parent reorg probe (registry)\n\nParent `%s` (%s), fork at parent height %d, depth %d: %d/%d competing blocks accepted, new alert visible in `getparentalerts`: **%v**. %s\n\n```json\n%s\n```\n",
				r.Tag, types.AlgoName(a), r.ForkHeight, r.Depth, r.Accepted, r.Depth, r.AlertSeen, r.Detail, trunc(indent(alerts), 3000))
		}
	}

	return rep, rep.write()
}

func txPhase(ctx context.Context, cfg Config, nodes []*rpc.Client, rp RewardParams) string {
	var b strings.Builder
	b.WriteString("## (b) Transaction throughput\n\n")
	mctx, mcancel := context.WithCancel(ctx)
	defer mcancel()
	var wg sync.WaitGroup
	if sim, err := mergesim.New(mergesim.Config{Nodes: nodes[:1], Algos: cfg.Algos, Rates: uniform(cfg.Algos, cfg.MiningRateTx),
		DummyAux: true, AdvanceParentOnBlock: true}); err == nil {
		wg.Add(1)
		go func() { defer wg.Done(); _ = sim.Run(mctx) }()
	}
	tr := NewBlockTracker(nodes[0])
	ms := &MempoolSampler{Nodes: nodes}
	wg.Add(2)
	go func() { defer wg.Done(); tr.Run(mctx) }()
	go func() { defer wg.Done(); ms.Run(mctx) }()

	bal, err := nodes[0].GetBalance(ctx)
	fmt.Fprintf(&b, "Node 0 wallet balance before: %.8f VNM (err=%v).\n\n", bal, err)
	dstNode := nodes[len(nodes)-1]
	dst, err := dstNode.GetNewAddress(ctx)
	if err != nil {
		fmt.Fprintf(&b, "getnewaddress failed on destination node: %v\n", err)
		mcancel()
		wg.Wait()
		return b.String()
	}
	// address version from a node address
	ver := byte(0x7f)
	if v, _, err := txutil.Base58CheckDecode(dst); err == nil {
		ver = v
	}
	// tx propagation sample
	if len(nodes) > 1 && cfg.PropTxSamples > 0 {
		d, miss := TxPropagation(ctx, nodes[0], nodes[1:], dst, cfg.PropTxSamples)
		b.WriteString("### Tx propagation (wallet tx on node 0 → visible via `getrawtransaction` on node k)\n\n| node | seen | p50 | p95 | max | not seen in 5s |\n|---|---|---|---|---|---|\n")
		for i := range nodes[1:] {
			p50, p95, _, mx := Percentiles(d[i])
			fmt.Fprintf(&b, "| %d | %d | %s | %s | %s | %d |\n", i+1, len(d[i]), dur(p50), dur(p95), dur(mx), miss[i])
		}
		if miss[-1] > 0 {
			fmt.Fprintf(&b, "\n%d sample sends failed.\n", miss[-1])
		}
		b.WriteString("\n")
	}
	// raw first: its funding needs a few mature wallet UTXOs that the wallet flood would otherwise consume
	raw := RawFlood(ctx, nodes[0], nodes[0], ver, cfg.RawFundTxs, cfg.RawFanout, cfg.TxWorkers, 1.0, cfg.TxPhase/2)
	wal := WalletFlood(ctx, nodes[0], dst, 0.001, cfg.TxWorkers, cfg.TxPhase/2)
	floods := []*TxFloodResult{wal, raw}
	// let a few blocks include the backlog
	drain := time.Now()
	for time.Since(drain) < 30*time.Second && ctx.Err() == nil {
		if s, err := nodes[0].MempoolSize(ctx); err == nil && s == 0 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	time.Sleep(time.Second)
	mcancel()
	wg.Wait()
	b.WriteString("| flood | workers | duration | sent | errors | tx/s | send p50 | send p95 | send p99 | confirmed | confirm p50 | confirm p95 |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, f := range floods {
		p50, p95, p99, _ := Percentiles(f.Lat)
		cl, _ := tr.ConfirmLatency(f.SentAt)
		c50, c95, _, _ := Percentiles(cl)
		tps := 0.0
		if f.Duration > 0 {
			tps = float64(f.Sent) / f.Duration.Seconds()
		}
		fmt.Fprintf(&b, "| %s | %d | %s | %d | %d | %.1f | %s | %s | %s | %d/%d | %s | %s |\n", f.Kind, f.Workers, f.Duration.Round(time.Second),
			f.Sent, f.Errors, tps, dur(p50), dur(p95), dur(p99), len(cl), f.Sent, dur(c50), dur(c95))
	}
	for _, f := range floods {
		if f.Note != "" {
			fmt.Fprintf(&b, "\n- %s: %s", f.Kind, f.Note)
		}
		for k, v := range f.ErrKinds {
			fmt.Fprintf(&b, "\n- %s error `%s` x%d", f.Kind, k, v)
		}
	}
	tpb := tr.TxsPerBlock()
	mx, sum := 0, 0
	for _, x := range tpb {
		sum += x
		mx = max(mx, x)
	}
	avg := 0.0
	if len(tpb) > 0 {
		avg = float64(sum) / float64(len(tpb))
	}
	fmt.Fprintf(&b, "\n\nBlocks during tx phase: %d, txs/block avg %.1f max %d (total %d non-coinbase txs mined).\n", len(tpb), avg, mx, sum)
	fmt.Fprintf(&b, "Mempool size max per node: %v, at end: %v (%d samples).\n", ms.Max, ms.Last, ms.N)
	return b.String()
}

func (r *Report) write() error {
	dir := r.cfg.ReportDir
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	r.Path = filepath.Join(dir, "loadtest-"+r.start.Format("20060102-150405")+".md")
	var b strings.Builder
	fmt.Fprintf(&b, "# Veinium load test — %s\n\n", r.start.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "Network `%s`, nodes %v, algos %v, wall time %s. Generator GOMAXPROCS-capped; numbers are from a single desktop host that also runs production workloads, so absolute latencies are indicative only.\n\n",
		r.cfg.Network, r.cfg.URLs, algoNames(r.cfg.Algos), time.Since(r.start).Round(time.Second))
	b.WriteString(strings.Join(r.sections, "\n"))
	return os.WriteFile(r.Path, []byte(b.String()), 0o644)
}

// String returns the rendered markdown (after Run).
func (r *Report) String() string {
	data, _ := os.ReadFile(r.Path)
	return string(data)
}

func algoNames(as []int) string {
	var s []string
	for _, a := range as {
		s = append(s, types.AlgoName(a))
	}
	return strings.Join(s, ",")
}

func others(as []int, x int) []int {
	var r []int
	for _, a := range as {
		if a != x {
			r = append(r, a)
		}
	}
	return r
}

func uniform(as []int, v float64) map[int]float64 {
	m := map[int]float64{}
	for _, a := range as {
		m[a] = v
	}
	return m
}

func pct(a, n int) float64 {
	if n == 0 {
		return 0
	}
	return 100 * float64(a) / float64(n)
}

func rateStr(r float64) string {
	if r <= 0 {
		return "unlimited H/s"
	}
	return fmt.Sprintf("%.0f H/s", r)
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func indent(raw json.RawMessage) string {
	var v interface{}
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}
