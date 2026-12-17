package explorer

import (
	"context"
	"math"
	"sort"
	"sync"
	"time"
)

// Algos are the Veinium PoW algorithms in registry id order (SPEC §1). A network enables a subset
// (getmininginfo lists only the algos enabled for the next block).
var Algos = []string{"sha256d", "scrypt", "kawpow", "x11", "groestl", "equihash200", "equihash144", "randomx",
	"sha512256d", "skein", "qubit", "odocrypt", "firopow"}

// LaunchAlgos is the mainnet set at launch, shown while the node's enabled set is unknown.
var LaunchAlgos = []string{"sha256d", "scrypt", "kawpow", "x11", "groestl"}

// EnabledAlgos returns the algos the node reports (registry order), or LaunchAlgos if it reported none.
func (l *Live) EnabledAlgos() []string {
	var out []string
	for _, a := range Algos {
		if _, ok := l.Algos[a]; ok {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return LaunchAlgos
	}
	return out
}

// Chain constants (SPEC §4, §6, §7).
const (
	CoinUnit        = 100_000_000
	MaxSupplySat    = 21_024_000 * CoinUnit
	BaseSubsidySat  = 10 * CoinUnit
	HalvingInterval = 1_051_200
	TargetSpacing   = 60
	BalanceWindow   = 360 // auto-balancing window
)

// BaseSubsidy is the un-balanced block subsidy at height h.
func BaseSubsidy(h int64) int64 {
	n := h / HalvingInterval
	if n >= 63 {
		return 0
	}
	return BaseSubsidySat >> uint(n)
}

// AlgoInfo is one entry of getmininginfo.algos.
type AlgoInfo struct {
	Difficulty float64 `json:"difficulty"`
	Bits       string  `json:"bits"`
	Reward     float64 `json:"reward"`
	RewardSat  int64   `json:"rewardsat"`
	Family     string  `json:"family"`
	Direct     bool    `json:"direct"`
}

// FinalRef is a {hash,height} pair.
type FinalRef struct {
	Hash   string `json:"hash"`
	Height int64  `json:"height"`
}

// RegistryEntry is one parent-registry entry.
type RegistryEntry struct {
	Tag          string `json:"tag"`
	ParentHash   string `json:"parenthash"`
	ParentPrev   string `json:"parentprev"`
	ParentHeight int64  `json:"parentheight"`
	VeinHeight   int64  `json:"veinheight"`
	VeinHash     string `json:"veinhash"`
}

// ParentAlert is one getparentalerts entry.
type ParentAlert struct {
	Tag          string        `json:"tag"`
	ParentHeight int64         `json:"parentheight"`
	Depth        int64         `json:"depth"`
	Deep         bool          `json:"deep"`
	Old          RegistryEntry `json:"old"`
	New          RegistryEntry `json:"new"`
}

// Live is a cached snapshot of node state.
type Live struct {
	Chain        string              `json:"chain"`
	Blocks       int64               `json:"blocks"`
	Headers      int64               `json:"headers"`
	BestHash     string              `json:"bestblockhash"`
	IBD          bool                `json:"initialblockdownload"`
	MedianTime   int64               `json:"mediantime"`
	Algos        map[string]AlgoInfo `json:"algos"`
	LastFinal    *FinalRef           `json:"lastfinal"`
	FinalDepth   int64               `json:"finalitydepth"`
	FinalPerFam  int64               `json:"finalityperfamily"`
	FinalFams    int64               `json:"finalityfamilies"`
	Alerts       []ParentAlert       `json:"alerts"`
	Registry     map[string]int      `json:"registry"`
	Connections  int                 `json:"connections"`
	ConnIn       int                 `json:"connections_in"`
	ConnOut      int                 `json:"connections_out"`
	SubVersion   string              `json:"subversion"`
	MempoolSize  int64               `json:"mempoolsize"`
	MempoolBytes int64               `json:"mempoolbytes"`
	FetchedAt    time.Time           `json:"fetchedat"`
	Errors       []string            `json:"errors,omitempty"`
}

// DeepAlerts counts deep parent-reorg alerts.
func (l *Live) DeepAlerts() int {
	n := 0
	for _, a := range l.Alerts {
		if a.Deep {
			n++
		}
	}
	return n
}

// AlertTags returns the set of tags that have at least one alert (value: deep?).
func (l *Live) AlertTags() map[string]bool {
	m := map[string]bool{}
	for _, a := range l.Alerts {
		m[a.Tag] = m[a.Tag] || a.Deep
	}
	return m
}

// SortedTags returns registry tags sorted by entry count (desc).
func (l *Live) SortedTags() []string {
	var t []string
	for k := range l.Registry {
		t = append(t, k)
	}
	sort.Slice(t, func(i, j int) bool {
		if l.Registry[t[i]] != l.Registry[t[j]] {
			return l.Registry[t[i]] > l.Registry[t[j]]
		}
		return t[i] < t[j]
	})
	return t
}

// AlgoSpacing is the per-algo target spacing with n enabled algos (T * n).
func AlgoSpacing(n int) float64 { return float64(TargetSpacing * max(n, 1)) }

// HashrateEstimate is the hashrate implied by a difficulty at the per-algo target spacing with n enabled algos
// (diff1 = 2^32 hashes).
func HashrateEstimate(diff float64, n int) float64 {
	if diff <= 0 || math.IsNaN(diff) || math.IsInf(diff, 0) {
		return 0
	}
	return diff * 4294967296 / AlgoSpacing(n)
}

// LiveCache fetches node state at most once per TTL.
type LiveCache struct {
	RPC     Caller
	TTL     time.Duration
	Timeout time.Duration
	mu      sync.Mutex
	cur     *Live
	fetchMu sync.Mutex
}

// Get returns a snapshot (possibly stale by up to TTL; on node failure the previous snapshot with Errors).
func (c *LiveCache) Get(ctx context.Context) *Live {
	ttl := c.TTL
	if ttl <= 0 {
		ttl = 5 * time.Second
	}
	c.mu.Lock()
	cur := c.cur
	c.mu.Unlock()
	if cur != nil && time.Since(cur.FetchedAt) < ttl {
		return cur
	}
	c.fetchMu.Lock()
	defer c.fetchMu.Unlock()
	c.mu.Lock()
	cur = c.cur
	c.mu.Unlock()
	if cur != nil && time.Since(cur.FetchedAt) < ttl {
		return cur
	}
	to := c.Timeout
	if to <= 0 {
		to = 8 * time.Second
	}
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), to)
	defer cancel()
	l := c.fetch(fctx, cur)
	c.mu.Lock()
	c.cur = l
	c.mu.Unlock()
	return l
}

func (c *LiveCache) fetch(ctx context.Context, prev *Live) *Live {
	l := &Live{Algos: map[string]AlgoInfo{}, Registry: map[string]int{}, Alerts: []ParentAlert{}, FetchedAt: time.Now()}
	if prev != nil { // keep last known values when a call fails
		*l = *prev
		l.FetchedAt = time.Now()
		l.Errors = nil
	}
	fail := func(m string, err error) { l.Errors = append(l.Errors, m+": "+err.Error()) }

	var bci struct {
		Chain      string    `json:"chain"`
		Blocks     int64     `json:"blocks"`
		Headers    int64     `json:"headers"`
		Best       string    `json:"bestblockhash"`
		IBD        bool      `json:"initialblockdownload"`
		MedianTime int64     `json:"mediantime"`
		LastFinal  *FinalRef `json:"lastfinal"`
	}
	if err := c.RPC.Call(ctx, "getblockchaininfo", nil, &bci); err != nil {
		fail("getblockchaininfo", err)
		return l
	}
	l.Chain, l.Blocks, l.Headers, l.BestHash, l.IBD, l.MedianTime, l.LastFinal =
		bci.Chain, bci.Blocks, bci.Headers, bci.Best, bci.IBD, bci.MedianTime, bci.LastFinal

	var mi struct {
		Algos map[string]AlgoInfo `json:"algos"`
	}
	if err := c.RPC.Call(ctx, "getmininginfo", nil, &mi); err != nil {
		fail("getmininginfo", err)
	} else if mi.Algos != nil {
		l.Algos = mi.Algos
	}
	var fin struct {
		Depth     int64     `json:"finalitydepth"`
		PerFamily int64     `json:"finalityperfamily"`
		Families  int64     `json:"finalityfamilies"`
		LastFinal *FinalRef `json:"lastfinal"`
	}
	if err := c.RPC.Call(ctx, "getfinality", nil, &fin); err != nil {
		fail("getfinality", err)
	} else {
		l.FinalDepth, l.FinalPerFam, l.FinalFams = fin.Depth, fin.PerFamily, fin.Families
		if fin.LastFinal != nil {
			l.LastFinal = fin.LastFinal
		}
	}
	var alerts []ParentAlert
	if err := c.RPC.Call(ctx, "getparentalerts", nil, &alerts); err != nil {
		fail("getparentalerts", err)
	} else {
		if alerts == nil {
			alerts = []ParentAlert{}
		}
		l.Alerts = alerts
	}
	var reg map[string]int
	if err := c.RPC.Call(ctx, "getparentregistry", nil, &reg); err != nil {
		fail("getparentregistry", err)
	} else {
		if reg == nil {
			reg = map[string]int{}
		}
		l.Registry = reg
	}
	var ni struct {
		Connections int    `json:"connections"`
		In          int    `json:"connections_in"`
		Out         int    `json:"connections_out"`
		SubVersion  string `json:"subversion"`
	}
	if err := c.RPC.Call(ctx, "getnetworkinfo", nil, &ni); err != nil {
		fail("getnetworkinfo", err)
	} else {
		l.Connections, l.ConnIn, l.ConnOut, l.SubVersion = ni.Connections, ni.In, ni.Out, ni.SubVersion
	}
	var mp struct {
		Size  int64 `json:"size"`
		Bytes int64 `json:"bytes"`
	}
	if err := c.RPC.Call(ctx, "getmempoolinfo", nil, &mp); err != nil {
		fail("getmempoolinfo", err)
	} else {
		l.MempoolSize, l.MempoolBytes = mp.Size, mp.Bytes
	}
	return l
}
