package main

import (
	"fmt"
	"math"
	"math/big"
	"math/rand"
	"strconv"
	"strings"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
)

// Config is one launch simulation.
type Config struct {
	Network   string                  // mainnet (default) | testnet | regtest
	Rates     [types.NumAlgos]float64 // H/s per algo
	Algos     *types.AlgoMask         // nil = the network's enabled set; else activated at height 0
	Hours     float64
	Seed      int64
	FastStart bool
	Envelope  bool
}

// Mark is the state at a report time.
type Mark struct {
	Seconds float64
	Blocks  int
	Coins   float64 // total subsidy (miners + development fund)
	Fund    float64 // development fund part of Coins (SPEC §6.1)
}

// Result of a simulation.
type Result struct {
	Blocks  int
	Coins   float64 // total subsidy (miners + development fund)
	Fund    float64 // development fund part of Coins
	PerAlgo [types.NumAlgos]int
	Enabled types.AlgoMask
	Names   [types.NumAlgos]string
	Marks   []Mark
}

// ParseRates parses "name=H/s,..." with registry algo names.
func ParseRates(s string) ([types.NumAlgos]float64, error) {
	var r [types.NumAlgos]float64
	for _, kv := range strings.Split(s, ",") {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		a, known := types.AlgoFromName(strings.ToLower(strings.TrimSpace(k)))
		if !ok || !known {
			return r, fmt.Errorf("bad rate %q (algos: %s)", kv, strings.Join(types.AllAlgos.Names(), ", "))
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || f < 0 {
			return r, fmt.Errorf("bad hashrate in %q", kv)
		}
		r[a] = f
	}
	return r, nil
}

// ParseAlgos parses "" (network default), "all" or a comma list of algo names.
func ParseAlgos(s string) (*types.AlgoMask, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if s == "all" {
		m := types.AllAlgos
		return &m, nil
	}
	var m types.AlgoMask
	for _, n := range strings.Split(s, ",") {
		a, ok := types.AlgoFromName(strings.ToLower(strings.TrimSpace(n)))
		if !ok {
			return nil, fmt.Errorf("unknown algo %q", n)
		}
		m |= types.MaskOf(a)
	}
	return &m, nil
}

func networkParams(name string) (*consensus.Params, error) {
	switch name {
	case "", "mainnet", "main":
		return consensus.MainNetParams(), nil
	case "testnet", "test":
		return consensus.TestNetParams(), nil
	case "regtest":
		return consensus.RegTestParams(), nil
	}
	return nil, fmt.Errorf("unknown network %q", name)
}

// Run simulates the launch: each enabled algo with a hashrate draws an exponential time to its next block at
// the current consensus difficulty; the earliest wins.
func Run(cfg Config) (*Result, error) {
	p, err := networkParams(cfg.Network)
	if err != nil {
		return nil, err
	}
	p.FastStartLWMA = cfg.FastStart
	if cfg.Algos != nil {
		for a := 0; a < types.NumAlgos; a++ {
			p.AlgoActivation[a] = consensus.AlgoNever
			if cfg.Algos.Has(a) {
				p.AlgoActivation[a] = 0
			}
		}
	}
	res := &Result{Enabled: p.EnabledAlgos(1)}
	for a := 0; a < types.NumAlgos; a++ {
		res.Names[a] = types.AlgoName(a)
		if cfg.Rates[a] > 0 && !res.Enabled.Has(a) {
			return nil, fmt.Errorf("hashrate given for %s, which is not enabled on %s (use -algos)", res.Names[a], p.Name)
		}
	}
	rng := rand.New(rand.NewSource(cfg.Seed))
	tip := consensus.NewBlockIndex(p.Genesis.Header, nil)
	start := float64(p.Genesis.Header.Time) + 1
	p.LaunchTime = 0
	p.LaunchAnchorMaxTarget = nil // the simulator models difficulty and emission, not block 1's Bitcoin anchor
	if cfg.Envelope {
		p.LaunchTime = int64(start)
	}
	now, end := start, start+cfg.Hours*3600
	two256 := new(big.Float).SetInt(new(big.Int).Lsh(big.NewInt(1), 256))
	marks := []float64{600, 3600, 6 * 3600, 24 * 3600}
	mi := 0
	for now < end {
		best, bestAlgo := math.Inf(1), -1
		for _, a := range p.EnabledAlgos(tip.Height + 1).List() {
			if cfg.Rates[a] <= 0 || consecutiveBlocked(tip, a, p) {
				continue
			}
			bits := consensus.NextBits(tip, a, p)
			target, _ := new(big.Float).SetInt(consensus.CompactToBig(bits)).Float64()
			hashes, _ := new(big.Float).Quo(two256, big.NewFloat(target)).Float64()
			if dt := rng.ExpFloat64() * hashes / cfg.Rates[a]; dt < best {
				best, bestAlgo = dt, a
			}
		}
		if bestAlgo < 0 {
			break
		}
		now += best
		for mi < len(marks) && now-start > marks[mi] {
			res.Marks = append(res.Marks, Mark{marks[mi], res.Blocks, res.Coins, res.Fund})
			mi++
		}
		ts := int64(now)
		if mtp := tip.MedianTimePast(); ts <= mtp {
			ts = mtp + 1
		}
		var h types.Header
		h.PrevBlock = tip.Hash
		h.Time = uint32(ts)
		h.SetAlgo(bestAlgo)
		h.Bits = consensus.NextBits(tip, bestAlgo, p)
		r := consensus.BlockReward(tip, bestAlgo, p)
		res.Coins += float64(r) / 1e8
		res.Fund += float64(consensus.DevFundAt(tip.Height+1, r, p)) / 1e8
		supply := tip.Supply + r
		tip = consensus.NewBlockIndex(h, tip)
		tip.Supply = supply
		res.Blocks++
		res.PerAlgo[bestAlgo]++
	}
	for ; mi < len(marks) && marks[mi] <= cfg.Hours*3600; mi++ {
		res.Marks = append(res.Marks, Mark{marks[mi], res.Blocks, res.Coins, res.Fund})
	}
	return res, nil
}

// consecutiveBlocked mirrors the MaxConsecutive rule (only enforced while at least two algos are enabled).
func consecutiveBlocked(tip *consensus.BlockIndex, algo int, p *consensus.Params) bool {
	if p.NumEnabled(tip.Height+1) < 2 {
		return false
	}
	n := 0
	for x := tip; x != nil && n < p.MaxConsecutive && x.Algo == algo; x = x.Parent {
		n++
	}
	return n >= p.MaxConsecutive
}
