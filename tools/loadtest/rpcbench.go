package loadtest

import (
	"context"
	"math/rand/v2"
	"sort"
	"sync"
	"time"

	"github.com/Veinium/veinium/tools/rpc"
)

// MethodStat aggregates one RPC method.
type MethodStat struct {
	Method  string
	Calls   int
	Errors  int
	Lat     []time.Duration
	LastErr string
}

// RPCBenchResult is the outcome of the concurrency benchmark.
type RPCBenchResult struct {
	Clients  int
	Duration time.Duration
	Calls    int
	Errors   int
	Lat      []time.Duration
	Methods  []*MethodStat
}

// RPCBench runs `clients` concurrent callers (spread over nodes, each with its own connection) issuing a mix of
// read-only methods for d.
func RPCBench(ctx context.Context, urls []string, user, pass string, clients int, d time.Duration) *RPCBenchResult {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	// one shared transport per node sized for its share of the clients
	cl := make([]*rpc.Client, len(urls))
	for i, u := range urls {
		cl[i] = rpc.New(u, user, pass, clients/len(urls)+2)
	}
	tip, _ := cl[0].GetBlockCount(ctx)
	type call func(c *rpc.Client, r *rand.Rand) error
	methods := []struct {
		name string
		f    call
	}{
		{"getblockcount", func(c *rpc.Client, r *rand.Rand) error { _, err := c.GetBlockCount(ctx); return err }},
		{"getbestblockhash", func(c *rpc.Client, r *rand.Rand) error { _, err := c.GetBestBlockHash(ctx); return err }},
		{"getblockchaininfo", func(c *rpc.Client, r *rand.Rand) error { _, err := c.Map(ctx, "getblockchaininfo"); return err }},
		{"getblockhash", func(c *rpc.Client, r *rand.Rand) error { _, err := c.GetBlockHash(ctx, r.Int64N(tip+1)); return err }},
		{"getblock", func(c *rpc.Client, r *rand.Rand) error {
			h, err := c.GetBlockHash(ctx, r.Int64N(tip+1))
			if err != nil {
				return err
			}
			_, err = c.Raw(ctx, "getblock", h, false)
			return err
		}},
		{"getmininginfo", func(c *rpc.Client, r *rand.Rand) error { _, err := c.Map(ctx, "getmininginfo"); return err }},
		{"getmempoolinfo", func(c *rpc.Client, r *rand.Rand) error { _, err := c.Map(ctx, "getmempoolinfo"); return err }},
		{"getdifficulty", func(c *rpc.Client, r *rand.Rand) error { _, err := c.Raw(ctx, "getdifficulty"); return err }},
		{"getfinality", func(c *rpc.Client, r *rand.Rand) error { _, err := c.Raw(ctx, "getfinality"); return err }},
		{"getpeerinfo", func(c *rpc.Client, r *rand.Rand) error { _, err := c.Raw(ctx, "getpeerinfo"); return err }},
	}
	res := &RPCBenchResult{Clients: clients}
	stats := map[string]*MethodStat{}
	for _, m := range methods {
		stats[m.name] = &MethodStat{Method: m.name}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := rand.New(rand.NewPCG(uint64(i), 99))
			c := cl[i%len(cl)]
			var local []struct {
				m   string
				lat time.Duration
				err error
			}
			for ctx.Err() == nil {
				m := methods[r.IntN(len(methods))]
				t0 := time.Now()
				err := m.f(c, r)
				if ctx.Err() != nil {
					break // do not count calls cut by the end of the run
				}
				local = append(local, struct {
					m   string
					lat time.Duration
					err error
				}{m.name, time.Since(t0), err})
			}
			mu.Lock()
			for _, x := range local {
				s := stats[x.m]
				s.Calls++
				res.Calls++
				if x.err != nil {
					s.Errors++
					res.Errors++
					s.LastErr = x.err.Error()
				} else {
					s.Lat = append(s.Lat, x.lat)
					res.Lat = append(res.Lat, x.lat)
				}
			}
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	res.Duration = time.Since(start)
	for _, s := range stats {
		res.Methods = append(res.Methods, s)
	}
	sort.Slice(res.Methods, func(i, j int) bool { return res.Methods[i].Method < res.Methods[j].Method })
	return res
}
