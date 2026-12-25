package loadtest

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"time"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/tools/mergesim"
	"github.com/Veinium/veinium/tools/mm"
	"github.com/Veinium/veinium/tools/rpc"
)

// BlockInfo is the analysis view of one main-chain block.
type BlockInfo struct {
	Height   int64
	Hash     string
	Algo     int
	Time     uint32
	Bits     uint32
	Aux      bool
	NTx      int
	Coinbase int64
	CbOuts   []types.TxOut // coinbase outputs (development fund check)
	TxIDs    []types.Hash
}

// ScanChain fetches main-chain blocks [from, to] (raw hex, decoded with the shared types).
func ScanChain(ctx context.Context, c *rpc.Client, from, to int64) ([]BlockInfo, error) {
	var out []BlockInfo
	for h := from; h <= to; h++ {
		hash, err := c.GetBlockHash(ctx, h)
		if err != nil {
			return out, fmt.Errorf("getblockhash %d: %w", h, err)
		}
		b, err := c.GetBlock(ctx, hash)
		if err != nil {
			return out, fmt.Errorf("getblock %d: %w", h, err)
		}
		bi := BlockInfo{Height: h, Hash: hash, Algo: b.Header.Algo(), Time: b.Header.Time, Bits: b.Header.Bits,
			Aux: b.Header.IsAuxPow(), NTx: len(b.Txs)}
		if len(b.Txs) > 0 {
			for _, o := range b.Txs[0].Outputs {
				bi.Coinbase += o.Value
			}
			bi.CbOuts = b.Txs[0].Outputs
		}
		for _, t := range b.Txs {
			bi.TxIDs = append(bi.TxIDs, t.TxID())
		}
		out = append(out, bi)
	}
	return out, nil
}

// RewardParams are the SPEC §6 parameters needed to recompute rewards.
type RewardParams struct {
	Base            int64
	HalvingInterval int64
	Window          int
	MaxMoney        int64
	// Algos is the enabled algo set from genesis; balancing uses k = (enabled set at the height).Count().
	Algos types.AlgoMask
	// LateAlgos are enabled from LateHeight on (activation height; 0 values = none).
	LateAlgos  types.AlgoMask
	LateHeight int64
	// DevFundScript must receive floor(subsidy*3/100) in every coinbase from DevFundHeight on (SPEC §6.1).
	DevFundScript []byte
	DevFundHeight int64
}

// DevFund is the development fund a block at height with subsidy s must pay (independent SPEC §6.1 recomputation).
func (rp RewardParams) DevFund(height, s int64) int64 {
	if len(rp.DevFundScript) == 0 || rp.DevFundHeight < 1 || height < rp.DevFundHeight || s <= 0 {
		return 0
	}
	return s * 3 / 100
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// AlgosAt is the enabled algo set at height.
func (rp RewardParams) AlgosAt(height int64) types.AlgoMask {
	if rp.LateAlgos != 0 && height >= rp.LateHeight {
		return rp.Algos | rp.LateAlgos
	}
	return rp.Algos
}

// testnet3 launch set (ids 0..7) and the 2026-12-16 algos (ids 8..12, activated at testnet3 height 3000).
var (
	testnet3Algos = types.MaskOf(0, 1, 2, 3, 4, 5, 6, 7)
	newAlgos2026  = types.MaskOf(types.AlgoSHA512256D, types.AlgoSkein, types.AlgoQubit, types.AlgoOdocrypt, types.AlgoFiroPow)
)

// RegTestRewardParams mirrors consensus.RegTestParams (halving 150, cap 2*base*150, every algo from genesis).
var RegTestRewardParams = RewardParams{Base: 10e8, HalvingInterval: 150, Window: 360, MaxMoney: 2 * 10e8 * 150,
	Algos: types.AllAlgos, DevFundHeight: 1,
	DevFundScript: mustHex("76a91470867b1f3fcd794d790a75d254d8011985ed795888ac")} // tHBaqBBSjdVN1rSnBFdJ5J4BVjoRuABoRC

// TestNetRewardParams mirrors consensus.TestNetParams.
var TestNetRewardParams = RewardParams{Base: 10e8, HalvingInterval: 1051200, Window: 360, MaxMoney: 21024000e8,
	Algos: testnet3Algos, LateAlgos: newAlgos2026, LateHeight: 3000, DevFundHeight: 3000,
	DevFundScript: mustHex("76a914efb749a4b641a72c035aeef9ad42eb3d70c19a3188ac")} // tUn77gwVyCzeTWNZCkFhL7Z7HpKRXKNsrP

// ExpectedReward recomputes SPEC §6 independently: over the k enabled algos, obs_a=(c_a+1)/(n+k),
// m_a=clamp((1/k)/obs_a,0.5,2), reward=floor(base*m_algo/sum(obs_b*m_b)); 0 for a disabled algo. counts are over
// the `Window` blocks before the block (incl. genesis).
func ExpectedReward(rp RewardParams, height int64, algo int, counts [types.NumAlgos]int64, n int64) int64 {
	base := rp.Base
	if rp.HalvingInterval > 0 {
		hv := height / rp.HalvingInterval
		if hv >= 63 {
			return 0
		}
		base >>= uint(hv)
	}
	if base == 0 {
		return 0
	}
	en := rp.AlgosAt(height)
	if !en.Has(algo) {
		return 0
	}
	k := int64(en.Count())
	den := n + k
	half, two := big.NewRat(1, 2), big.NewRat(2, 1)
	var m, obs [types.NumAlgos]*big.Rat
	for a := 0; a < types.NumAlgos; a++ {
		if !en.Has(a) {
			m[a], obs[a] = new(big.Rat), new(big.Rat)
			continue
		}
		obs[a] = big.NewRat(counts[a]+1, den)
		r := big.NewRat(den, k*(counts[a]+1))
		if r.Cmp(half) < 0 {
			r = half
		} else if r.Cmp(two) > 0 {
			r = two
		}
		m[a] = r
	}
	s := new(big.Rat)
	for b := 0; b < types.NumAlgos; b++ {
		s.Add(s, new(big.Rat).Mul(obs[b], m[b]))
	}
	r := new(big.Rat).Mul(big.NewRat(base, 1), m[algo])
	r.Quo(r, s)
	return new(big.Int).Quo(r.Num(), r.Denom()).Int64()
}

// RewardCheck compares coinbase values with the independently recomputed SPEC §6 reward. Requires the
// chain from genesis (blocks[i].Height == i). Only coinbase-only blocks are compared exactly (fees unknown). The
// development fund output (SPEC §6.1) is checked on every block from fromHeight on.
type RewardCheck struct {
	Checked, Exact, Mismatch int
	FirstMismatch            string
	FundChecked, FundMissing int   // blocks that owe a fund output / blocks without a valid one
	FundTotal                int64 // sat paid to the fund script by the checked blocks
	FirstFundMissing         string
	PerAlgoMean              [types.NumAlgos]float64 // mean coinbase (VNM) per algo over checked blocks in range
	PerAlgoN                 [types.NumAlgos]int
}

func CheckRewards(blocks []BlockInfo, rp RewardParams, fromHeight int64) RewardCheck {
	var rc RewardCheck
	var supply int64
	var sum [types.NumAlgos]float64
	for i := 1; i < len(blocks); i++ {
		var counts [types.NumAlgos]int64
		var n int64
		for j := i - 1; j >= 0 && n < int64(rp.Window); j-- {
			counts[blocks[j].Algo]++
			n++
		}
		exp := ExpectedReward(rp, blocks[i].Height, blocks[i].Algo, counts, n)
		if room := rp.MaxMoney - supply; exp > room {
			exp = max(room, 0)
		}
		supply += exp
		if blocks[i].Height >= fromHeight {
			rc.checkFund(blocks[i], rp, exp)
		}
		if blocks[i].Height < fromHeight || blocks[i].NTx != 1 {
			continue
		}
		rc.Checked++
		a := blocks[i].Algo
		sum[a] += float64(blocks[i].Coinbase) / 1e8
		rc.PerAlgoN[a]++
		if blocks[i].Coinbase == exp {
			rc.Exact++
		} else {
			rc.Mismatch++
			if rc.FirstMismatch == "" {
				rc.FirstMismatch = fmt.Sprintf("height %d algo %s coinbase %d expected %d", blocks[i].Height,
					types.AlgoName(a), blocks[i].Coinbase, exp)
			}
		}
	}
	for a := 0; a < types.NumAlgos; a++ {
		if rc.PerAlgoN[a] > 0 {
			rc.PerAlgoMean[a] = sum[a] / float64(rc.PerAlgoN[a])
		}
	}
	return rc
}

func (rc *RewardCheck) checkFund(b BlockInfo, rp RewardParams, subsidy int64) {
	for _, o := range b.CbOuts {
		if bytes.Equal(o.ScriptPubKey, rp.DevFundScript) {
			rc.FundTotal += o.Value
		}
	}
	f := rp.DevFund(b.Height, subsidy)
	if f == 0 {
		return
	}
	rc.FundChecked++
	for _, o := range b.CbOuts {
		if o.Value >= f && bytes.Equal(o.ScriptPubKey, rp.DevFundScript) {
			return
		}
	}
	rc.FundMissing++
	if rc.FirstFundMissing == "" {
		rc.FirstFundMissing = fmt.Sprintf("height %d: no coinbase output of %d sat to the development fund", b.Height, f)
	}
}

// AlgoShare counts algos over blocks.
func AlgoShare(blocks []BlockInfo) (counts [types.NumAlgos]int, total int) {
	for _, b := range blocks {
		if b.Height == 0 {
			continue
		}
		counts[b.Algo]++
		total++
	}
	return
}

// MaxRun returns the longest run of consecutive same-algo blocks (genesis excluded).
func MaxRun(blocks []BlockInfo) (int, int) {
	best, bestAlgo, run, last := 0, -1, 0, -1
	for _, b := range blocks {
		if b.Height == 0 {
			continue
		}
		if b.Algo == last {
			run++
		} else {
			run, last = 1, b.Algo
		}
		if run > best {
			best, bestAlgo = run, b.Algo
		}
	}
	return best, bestAlgo
}

// LWMAStat summarizes difficulty behaviour of one algo.
type LWMAStat struct {
	Algo              int
	Blocks            int
	FirstBits         uint32
	LastBits          uint32
	DiffGrowth        float64 // target(first)/target(last)
	MeanSolveLast     float64 // seconds, mean solvetime of the last min(45, n-1) same-algo intervals
	Active            bool    // >= window+1 blocks of this algo exist (LWMA in effect)
	TargetSpacingAlgo float64
}

// LWMAStats computes per-algo difficulty statistics. window is the LWMA N; ta = per-algo target spacing.
func LWMAStats(blocks []BlockInfo, window int, ta float64) []LWMAStat {
	var out []LWMAStat
	for a := 0; a < types.NumAlgos; a++ {
		var bs []BlockInfo
		for _, b := range blocks {
			if b.Algo == a && b.Height > 0 {
				bs = append(bs, b)
			}
		}
		st := LWMAStat{Algo: a, Blocks: len(bs), TargetSpacingAlgo: ta, Active: len(bs) >= window+1}
		if len(bs) > 0 {
			st.FirstBits, st.LastBits = bs[0].Bits, bs[len(bs)-1].Bits
			ft, lt := mm.CompactToBig(st.FirstBits), mm.CompactToBig(st.LastBits)
			if lt.Sign() > 0 {
				st.DiffGrowth, _ = new(big.Rat).SetFrac(ft, lt).Float64()
			}
		}
		if len(bs) >= 2 {
			k := min(window, len(bs)-1)
			span := float64(int64(bs[len(bs)-1].Time) - int64(bs[len(bs)-1-k].Time))
			st.MeanSolveLast = span / float64(k)
		}
		out = append(out, st)
	}
	return out
}

// Percentiles of a duration sample.
func Percentiles(d []time.Duration) (p50, p95, p99, mx time.Duration) {
	if len(d) == 0 {
		return
	}
	c := append([]time.Duration(nil), d...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	at := func(p float64) time.Duration { return c[int(p*float64(len(c)-1))] }
	return at(0.50), at(0.95), at(0.99), c[len(c)-1]
}

// ClassifyRejections classifies rejected submissions of aux blocks at height h: a max-consecutive hit if the 6
// main-chain blocks h-6..h-1 all share the block's algo; stale if the main chain at h-1 is not the block's parent
// (approximated: a block at height h already exists and no 6-run applies); other otherwise.
func ClassifyRejections(blocks []BlockInfo, rej []mergesim.Event) (cons, stale, other int) {
	for _, e := range rej {
		h := e.Height
		if h-6 < 1 || h-1 >= int64(len(blocks)) {
			other++
			continue
		}
		run := true
		for x := h - 6; x <= h-1; x++ {
			if blocks[x].Algo != e.Algo {
				run = false
				break
			}
		}
		switch {
		case run:
			cons++
		case e.Err == nil && h < int64(len(blocks)):
			stale++
		default:
			other++
		}
	}
	return
}
