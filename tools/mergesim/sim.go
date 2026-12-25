// Package mergesim is a merged-mining pool simulator for Veinium: per algo it runs N simulated parent chains
// (BTC-like sha256d, LTC-like scrypt, RVN-like kawpow), fetches Veinium aux blocks with createauxblock, commits
// them (plus a dummy second aux chain) in a parent coinbase, grinds parent nonces at a throttled hashrate until
// the Veinium target is met and submits with submitauxblock — exactly the pool-side flow of SPEC §3.
// It can also simulate a parent-chain reorg to exercise the parent registry (SPEC §8).
package mergesim

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"math/rand/v2"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/tools/mm"
	"github.com/Veinium/veinium/tools/rpc"
)

// DummyChainID is the chain id of the fake second aux chain committed next to Veinium.
const DummyChainID uint32 = 0x0001

// Config of a simulation run.
type Config struct {
	Nodes   []*rpc.Client // nodes; algo i submits to Nodes[i%len] if Spread, else Nodes[0]
	Spread  bool
	Address string // Veinium payout address (empty = getnewaddress on the submit node)
	Algos   []int
	// Rates: simulated hashrate per algo in hashes/s (0 = unlimited). At regtest difficulty every few hashes
	// solve a block so this effectively bounds the block rate of the algo.
	Rates          map[int]float64
	ParentsPerAlgo int
	Duration       time.Duration // 0 = until ctx is cancelled or MaxBlocks reached
	MaxBlocks      int           // stop after this many accepted blocks in total (0 = unlimited)
	MaxBlocksAlgo  map[int]int   // per-algo cap of accepted blocks (0/absent = unlimited)
	DummyAux       bool          // also commit a dummy second aux chain (multi-aux merkle tree)
	ExtraParentTxs int           // fake txs in parent blocks (exercises the coinbase branch)
	// ParentInterval: a parent block "found by others" every interval (no Veinium block attached), 0 = never.
	ParentInterval time.Duration
	// AdvanceParentOnBlock: every Veinium block found advances its parent chain (one Veinium block per parent
	// height). If false, several Veinium blocks may share a parent height with different headers (like real
	// shares) — useful to probe registry false positives.
	AdvanceParentOnBlock bool
	ReorgEvery           time.Duration // simulate a parent reorg every interval (0 = never)
	ReorgDepth           int
	RejectBackoff        time.Duration
	Logf                 func(format string, args ...interface{})
	OnSubmit             func(Event)
	ParentStartHeight    map[int]int64
	// PrivateParents: do not share parent chains with other Sims of this process. By default every Sim in a
	// process mines the SAME simulated parent chain per name (one LTC chain, like the real world), so restarting
	// a simulator does not look like a parent reorg to the Veinium registry.
	PrivateParents bool
}

var (
	sharedMu      sync.Mutex
	sharedParents = map[string]*mm.ParentChain{}
)

// sharedParent returns the process-wide parent chain `name`, creating it at a random height (bitcoin-family:
// 100k..900k; kawpow: 1000..6000 so the light cache stays in epoch 0) unless a start height is configured.
func sharedParent(name string, algo int, starts map[int]int64, private bool) *mm.ParentChain {
	sharedMu.Lock()
	defer sharedMu.Unlock()
	if p, ok := sharedParents[name]; ok && !private {
		return p
	}
	start := 100000 + int64(rand.IntN(800000))
	if algo == types.AlgoKawPow {
		start = 1000 + int64(rand.IntN(5000))
	}
	if algo == types.AlgoFiroPow {
		start = 100 + int64(rand.IntN(1000)) // FiroPoW epoch 0 (1300-block epochs)
	}
	if v, ok := starts[algo]; ok {
		start = v
	}
	p := mm.NewParentChain(name, algo, start)
	if !private {
		sharedParents[name] = p
	}
	return p
}

// Event describes one submitauxblock call.
type Event struct {
	Algo       int
	Hash       string
	Height     int64
	ParentTag  string
	ParentHt   int64
	ParentHash types.Hash
	ParentPrev types.Hash
	Accepted   bool
	Err        error
	SubmitAt   time.Time
	Latency    time.Duration
	Hashes     uint64
	Reorg      bool
	CoinbaseV  int64
	JobCreated time.Time
}

// AlgoStats aggregates per-algo results.
type AlgoStats struct {
	Hashes        uint64
	Jobs          int
	StaleJobs     int
	Found         int
	Accepted      int
	Rejected      int
	CreateErrors  int
	SubmitErrors  int
	Reasons       map[string]int
	SubmitLatency []time.Duration
}

// ReorgResult is the outcome of one simulated parent reorg.
type ReorgResult struct {
	Tag        string
	Algo       int
	ForkHeight int64
	Depth      int
	Submitted  int
	Accepted   int
	AlertSeen  bool
	AlertCount int
	Detail     string
}

// Sim is a running simulator.
type Sim struct {
	cfg     Config
	parents map[int][]*mm.ParentChain
	mu      sync.Mutex
	stats   map[int]*AlgoStats
	reorgs  []ReorgResult
	total   atomic.Int64
	perAlgo map[int]*atomic.Int64
	tips    []atomic.Value // per node best hash
	addr    map[int]string
	reorgCh map[int]chan struct{}
}

var parentNames = map[int][]string{
	types.AlgoSHA256D: {"BTC", "BCH", "XEC", "DGB"},
	types.AlgoScrypt:  {"LTC", "DOGE", "PEP", "LKY"},
	types.AlgoKawPow:  {"RVN", "CLORE", "NEOX", "XNA"},
	types.AlgoX11:     {"DASH", "PIVX", "CRW"},
	types.AlgoGroestl: {"GRS"},
	// 2026-12-16 algos
	types.AlgoSHA512256D: {"RXD"},
	types.AlgoSkein:      {"DGB-SKEIN", "XMY-SKEIN"},
	types.AlgoQubit:      {"DGB-QUBIT", "XMY-QUBIT"},
	types.AlgoOdocrypt:   {"DGB-ODO"},
	types.AlgoFiroPow:    {"FIRO"},
}

// New prepares a simulator (parent chains are created here).
func New(cfg Config) (*Sim, error) {
	if len(cfg.Nodes) == 0 {
		return nil, errors.New("mergesim: no nodes")
	}
	if len(cfg.Algos) == 0 {
		cfg.Algos = []int{types.AlgoSHA256D, types.AlgoScrypt, types.AlgoKawPow}
	}
	if cfg.ParentsPerAlgo <= 0 {
		cfg.ParentsPerAlgo = 1
	}
	if cfg.RejectBackoff == 0 {
		cfg.RejectBackoff = 500 * time.Millisecond
	}
	if cfg.ReorgDepth <= 0 {
		cfg.ReorgDepth = 3
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...interface{}) {}
	}
	s := &Sim{cfg: cfg, parents: map[int][]*mm.ParentChain{}, stats: map[int]*AlgoStats{},
		perAlgo: map[int]*atomic.Int64{}, tips: make([]atomic.Value, len(cfg.Nodes)), addr: map[int]string{},
		reorgCh: map[int]chan struct{}{}}
	for _, a := range cfg.Algos {
		if types.AlgoParentFormat(a) == types.ParentKawPow && mm.ProgPowCompute(a) == nil {
			return nil, fmt.Errorf("mergesim: %s requested but its pow is not available", types.AlgoName(a))
		}
		names, ok := parentNames[a]
		if !ok {
			return nil, fmt.Errorf("mergesim: no simulated parent for %s (bitcoin80 and kawpow only)", types.AlgoName(a))
		}
		for i := 0; i < cfg.ParentsPerAlgo; i++ {
			name := names[i%len(names)]
			if i >= len(names) {
				name = fmt.Sprintf("%s%d", name, i/len(names))
			}
			s.parents[a] = append(s.parents[a], sharedParent(name, a, cfg.ParentStartHeight, cfg.PrivateParents))
		}
		s.stats[a] = &AlgoStats{Reasons: map[string]int{}}
		s.perAlgo[a] = &atomic.Int64{}
		s.reorgCh[a] = make(chan struct{}, 1)
	}
	return s, nil
}

// Parents returns the simulated parent chains of an algo.
func (s *Sim) Parents(algo int) []*mm.ParentChain { return s.parents[algo] }

func (s *Sim) node(algo int) (*rpc.Client, int) {
	if s.cfg.Spread {
		i := algo % len(s.cfg.Nodes)
		return s.cfg.Nodes[i], i
	}
	return s.cfg.Nodes[0], 0
}

// Run runs the simulator until Duration elapses, MaxBlocks is reached or ctx is done.
func (s *Sim) Run(ctx context.Context) error {
	if s.cfg.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.cfg.Duration)
		defer cancel()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := s.Prepare(ctx); err != nil {
		return err
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); s.watchTips(ctx) }()
	if s.cfg.ParentInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(s.cfg.ParentInterval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					for _, ps := range s.parents {
						for _, p := range ps {
							p.AdvanceEmpty()
						}
					}
				}
			}
		}()
	}
	if s.cfg.ReorgEvery > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(s.cfg.ReorgEvery)
			defer t.Stop()
			k := 0
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					a := s.cfg.Algos[k%len(s.cfg.Algos)]
					k++
					select {
					case s.reorgCh[a] <- struct{}{}:
					default:
					}
				}
			}
		}()
	}
	for _, a := range s.cfg.Algos {
		wg.Add(1)
		go func(a int) {
			defer wg.Done()
			s.worker(ctx, a, cancel)
		}(a)
	}
	wg.Wait()
	return nil
}

// Prepare resolves the payout addresses (getnewaddress on each submit node unless Config.Address is set).
// Run calls it; call it yourself before using Mine / SimulateParentReorg directly.
func (s *Sim) Prepare(ctx context.Context) error {
	for _, a := range s.cfg.Algos {
		if s.addr[a] != "" {
			continue
		}
		n, _ := s.node(a)
		addr := s.cfg.Address
		if addr == "" {
			var err error
			if addr, err = n.GetNewAddress(ctx); err != nil {
				return fmt.Errorf("getnewaddress: %w", err)
			}
		}
		s.addr[a] = addr
	}
	return nil
}

func (s *Sim) watchTips(ctx context.Context) {
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for {
		for i, n := range s.cfg.Nodes {
			c, cc := context.WithTimeout(ctx, 2*time.Second)
			if h, err := n.GetBestBlockHash(c); err == nil {
				s.tips[i].Store(h)
			}
			cc()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Sim) tip(i int) string {
	v, _ := s.tips[i].Load().(string)
	return v
}

func (s *Sim) logf(format string, args ...interface{}) { s.cfg.Logf(format, args...) }

func (s *Sim) addStat(a int, f func(st *AlgoStats)) {
	s.mu.Lock()
	f(s.stats[a])
	s.mu.Unlock()
}

func reasonOf(err error) string {
	if err == nil {
		return "false"
	}
	msg := err.Error()
	if i := strings.Index(msg, ": "); i >= 0 && strings.HasPrefix(msg, "rpc error") {
		msg = msg[i+2:]
	}
	if len(msg) > 80 {
		msg = msg[:80]
	}
	return msg
}

// Mine performs one full pool round for algo on parent p: createauxblock, build, grind, submit.
// parentHeight/prev override the parent position when forkOverride is set (reorg simulation).
func (s *Sim) Mine(ctx context.Context, algo int, p *mm.ParentChain, fork *forkPos) (Event, error) {
	n, ni := s.node(algo)
	ev := Event{Algo: algo, ParentTag: p.Name, JobCreated: time.Now(), Reorg: fork != nil}
	ab, err := n.CreateAuxBlock(ctx, s.addr[algo], algo)
	if err != nil {
		s.addStat(algo, func(st *AlgoStats) { st.CreateErrors++; st.Reasons["create: "+reasonOf(err)]++ })
		return ev, fmt.Errorf("createauxblock: %w", err)
	}
	s.addStat(algo, func(st *AlgoStats) { st.Jobs++ })
	vh, err := types.HashFromString(ab.Hash)
	if err != nil {
		return ev, fmt.Errorf("createauxblock: bad hash %q", ab.Hash)
	}
	target := mm.CompactToBig(ab.Bits)
	if target.Sign() == 0 {
		return ev, fmt.Errorf("createauxblock: bad bits %08x", ab.Bits)
	}
	job := &mm.Job{Algo: algo, VeinHash: vh, Bits: ab.Bits, Target: target, Height: ab.Height}
	if s.cfg.DummyAux {
		job.Others = []mm.AuxChain{{ChainID: DummyChainID, BlockHash: types.DoubleSHA256([]byte("dummy-aux-" + ab.Hash))}}
	}
	ph, prev := p.Next()
	if fork != nil {
		ph, prev = fork.height, fork.prev
	}
	ev.Hash, ev.Height, ev.ParentHt, ev.CoinbaseV = ab.Hash, ab.Height, ph, ab.CoinbaseValue
	extra := mm.RandomExtraNonce(8)
	if fork != nil {
		copy(extra, "FORK")
	}
	w, err := mm.BuildWork(job, mm.WorkParams{ParentHeight: ph, ParentPrev: prev, ParentTag: p.Tag, ParentBits: p.Bits,
		Time: uint32(time.Now().Unix()), ExtraNonce: extra, ExtraTxs: s.cfg.ExtraParentTxs,
		PoolTag: "/vein-mergesim/", MerkleNonce: mm.RandomNonce()})
	if err != nil {
		return ev, err
	}
	found, hashes, err := s.grind(ctx, w, target, ni, ab.PrevHash, algo)
	ev.Hashes = hashes
	s.addStat(algo, func(st *AlgoStats) { st.Hashes += hashes })
	if err != nil {
		return ev, err
	}
	if !found {
		s.addStat(algo, func(st *AlgoStats) { st.StaleJobs++ })
		return ev, errStale
	}
	s.addStat(algo, func(st *AlgoStats) { st.Found++ })
	ap, err := w.AuxPow()
	if err != nil {
		return ev, err
	}
	if err := mm.VerifyAuxPow(ap, vh, algo, target); err != nil {
		return ev, fmt.Errorf("self-check failed (simulator bug): %w", err)
	}
	ev.ParentHash, ev.ParentPrev = w.HeaderHash(), prev
	ev.SubmitAt = time.Now()
	ok, err := n.SubmitAuxBlock(ctx, ab.Hash, ap)
	ev.Latency = time.Since(ev.SubmitAt)
	ev.Accepted, ev.Err = ok && err == nil, err
	s.addStat(algo, func(st *AlgoStats) {
		st.SubmitLatency = append(st.SubmitLatency, ev.Latency)
		switch {
		case err != nil && !rpc.IsRPCError(err):
			st.SubmitErrors++
			st.Reasons["submit transport: "+reasonOf(err)]++
		case ev.Accepted:
			st.Accepted++
		default:
			st.Rejected++
			st.Reasons[reasonOf(err)]++
		}
	})
	if ev.Accepted {
		s.total.Add(1)
		s.perAlgo[algo].Add(1)
		if s.cfg.AdvanceParentOnBlock || fork != nil {
			p.Advance(ph, prev, w.HeaderHash())
		}
	}
	if s.cfg.OnSubmit != nil {
		s.cfg.OnSubmit(ev)
	}
	return ev, nil
}

var errStale = errors.New("stale job")

type forkPos struct {
	height int64
	prev   types.Hash
}

// grind grinds with the configured hashrate, aborting when the node's tip moves away from prevHash.
func (s *Sim) grind(ctx context.Context, w *mm.Work, target *big.Int, ni int, prevHash string, algo int) (bool, uint64, error) {
	rate := s.cfg.Rates[algo]
	chunk := uint64(4096)
	if algo == types.AlgoScrypt {
		chunk = 256
	}
	if types.AlgoParentFormat(algo) == types.ParentKawPow {
		chunk = 4
	}
	if rate > 0 {
		c := uint64(rate / 10)
		if c < 1 {
			c = 1
		}
		if c < chunk {
			chunk = c
		}
	}
	var total uint64
	nonce := uint64(mm.RandomNonce())
	if types.AlgoParentFormat(algo) != types.ParentKawPow {
		nonce &= 0x7fffffff
	}
	start := time.Now()
	tip0 := s.tip(ni) // the watcher may lag behind the template: only a CHANGE of the watched tip means stale
	for {
		if ctx.Err() != nil {
			return false, total, ctx.Err()
		}
		if t := s.tip(ni); t != "" && prevHash != "" && t != prevHash && t != tip0 {
			return false, total, nil
		}
		ok, n, _, err := w.Grind(ctx, target, nonce, chunk)
		total += n
		nonce += n
		if err != nil {
			return false, total, err
		}
		if ok {
			return true, total, nil
		}
		if n < chunk { // nonce32 exhausted: give up the job (caller rebuilds with a new extranonce)
			return false, total, nil
		}
		if rate > 0 {
			want := time.Duration(float64(total) / rate * float64(time.Second))
			if d := want - time.Since(start); d > 0 {
				select {
				case <-ctx.Done():
					return false, total, ctx.Err()
				case <-time.After(d):
				}
			}
		}
	}
}

func (s *Sim) capReached(a int) bool {
	if c := s.cfg.MaxBlocksAlgo[a]; c > 0 && s.perAlgo[a].Load() >= int64(c) {
		return true
	}
	return false
}

func (s *Sim) worker(ctx context.Context, a int, cancelAll context.CancelFunc) {
	k := 0
	for ctx.Err() == nil {
		if s.capReached(a) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		select {
		case <-s.reorgCh[a]:
			r := s.SimulateParentReorg(ctx, a, s.cfg.ReorgDepth)
			s.logf("reorg %s: %+v", types.AlgoName(a), r)
			continue
		default:
		}
		p := s.parents[a][k%len(s.parents[a])]
		k++
		ev, err := s.Mine(ctx, a, p, nil)
		if err != nil {
			if errors.Is(err, errStale) || ctx.Err() != nil {
				continue
			}
			s.logf("%s: %v", types.AlgoName(a), err)
			sleepCtx(ctx, s.cfg.RejectBackoff)
			continue
		}
		if !ev.Accepted {
			s.logf("%s: block %s at %d rejected: %v", types.AlgoName(a), short(ev.Hash), ev.Height, ev.Err)
			sleepCtx(ctx, s.cfg.RejectBackoff)
			continue
		}
		if s.cfg.MaxBlocks > 0 && s.total.Load() >= int64(s.cfg.MaxBlocks) {
			cancelAll()
			return
		}
	}
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func sleepCtx(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// SimulateParentReorg makes the first parent chain of algo produce `depth` Veinium blocks in a row, then forks it
// `depth` blocks back and re-mines `depth` Veinium blocks on the competing parent branch: the registry then holds two
// different parent headers for each of those (tag, parent height) — a parent reorg of depth `depth`.
func (s *Sim) SimulateParentReorg(ctx context.Context, algo, depth int) ReorgResult {
	p := s.parents[algo][0]
	res := ReorgResult{Tag: p.Name, Algo: algo, Depth: depth}
	before := s.alertCount(ctx, algo)
	// 1. original branch: depth consecutive Veinium-recorded parent blocks.
	got := 0
	for tries := 0; got < depth && tries < depth*40 && ctx.Err() == nil; tries++ {
		ev, err := s.Mine(ctx, algo, p, nil)
		if err == nil && ev.Accepted {
			if !s.cfg.AdvanceParentOnBlock {
				p.Advance(ev.ParentHt, ev.ParentPrev, ev.ParentHash) // reorg needs one Veinium block per parent height
			}
			got++
			continue
		}
		sleepCtx(ctx, s.cfg.RejectBackoff)
	}
	if got < depth {
		res.Detail = fmt.Sprintf("could only mine %d/%d blocks on the original parent branch", got, depth)
		return res
	}
	fork, err := p.Rewind(int64(depth))
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	res.ForkHeight = fork
	// 2. competing branch at the same parent heights.
	for i := 1; i <= depth && ctx.Err() == nil; i++ {
		ok := false
		for tries := 0; tries < 40 && ctx.Err() == nil; tries++ {
			ph, prev := p.Next()
			ev, err := s.Mine(ctx, algo, p, &forkPos{height: ph, prev: prev})
			if err == nil && ev.Err == nil {
				res.Submitted++
			}
			if err == nil && ev.Accepted {
				res.Accepted++
				ok = true
				break
			}
			sleepCtx(ctx, s.cfg.RejectBackoff)
		}
		if !ok {
			res.Detail = fmt.Sprintf("fork block %d/%d not accepted", i, depth)
			break
		}
	}
	// 3. the registry alert must show up.
	for i := 0; i < 20 && ctx.Err() == nil; i++ {
		after := s.alertCount(ctx, algo)
		if after > before {
			res.AlertSeen, res.AlertCount = true, after
			break
		}
		sleepCtx(ctx, 250*time.Millisecond)
	}
	s.mu.Lock()
	s.reorgs = append(s.reorgs, res)
	s.mu.Unlock()
	return res
}

func (s *Sim) alertCount(ctx context.Context, algo int) int {
	n, _ := s.node(algo)
	v, err := n.Any(ctx, "getparentalerts")
	if err != nil {
		return -1
	}
	switch t := v.(type) {
	case []interface{}:
		return len(t)
	case map[string]interface{}:
		if a, ok := t["alerts"].([]interface{}); ok {
			return len(a)
		}
		if c, ok := t["count"].(float64); ok {
			return int(c)
		}
	}
	return 0
}

// Stats returns a snapshot of the per-algo stats and reorg results.
func (s *Sim) Stats() (map[int]AlgoStats, []ReorgResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[int]AlgoStats{}
	for a, st := range s.stats {
		c := *st
		c.Reasons = map[string]int{}
		for k, v := range st.Reasons {
			c.Reasons[k] = v
		}
		c.SubmitLatency = append([]time.Duration(nil), st.SubmitLatency...)
		out[a] = c
	}
	return out, append([]ReorgResult(nil), s.reorgs...)
}

// Summary renders a human-readable summary.
func (s *Sim) Summary(elapsed time.Duration) string {
	st, reorgs := s.Stats()
	var b strings.Builder
	fmt.Fprintf(&b, "mergesim summary over %s\n", elapsed.Round(time.Second))
	algos := append([]int(nil), s.cfg.Algos...)
	sort.Ints(algos)
	for _, a := range algos {
		x := st[a]
		fmt.Fprintf(&b, "  %-8s jobs=%d stale=%d hashes=%d found=%d accepted=%d rejected=%d createErr=%d submitErr=%d p50submit=%s\n",
			types.AlgoName(a), x.Jobs, x.StaleJobs, x.Hashes, x.Found, x.Accepted, x.Rejected, x.CreateErrors, x.SubmitErrors,
			Percentile(x.SubmitLatency, 50))
		for r, c := range x.Reasons {
			fmt.Fprintf(&b, "           reason %q x%d\n", r, c)
		}
	}
	for _, r := range reorgs {
		fmt.Fprintf(&b, "  parent reorg %s fork@%d depth=%d accepted=%d/%d alert=%v %s\n", r.Tag, r.ForkHeight, r.Depth,
			r.Accepted, r.Depth, r.AlertSeen, r.Detail)
	}
	return b.String()
}

// Percentile of durations (p in 0..100).
func Percentile(d []time.Duration, p float64) time.Duration {
	if len(d) == 0 {
		return 0
	}
	c := append([]time.Duration(nil), d...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	i := int(p / 100 * float64(len(c)-1))
	return c[i]
}
