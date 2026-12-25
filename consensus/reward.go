package consensus

import (
	"math/big"

	"github.com/Veinium/veinium/core/types"
)

// BaseSubsidyAt returns the halved base subsidy for a block at height (SPEC §6).
func BaseSubsidyAt(height int64, p *Params) int64 {
	if height < 0 || p.HalvingInterval <= 0 {
		return 0
	}
	h := height / p.HalvingInterval
	if h >= 63 {
		return 0
	}
	return p.BaseSubsidy >> uint(h)
}

// AlgoCounts counts the algos of the last `window` blocks ending at prev (inclusive); n is the number counted
// (less than window near genesis).
func AlgoCounts(prev *BlockIndex, window int) (counts [types.NumAlgos]int64, n int64) {
	for x := prev; x != nil && n < int64(window); x = x.Parent {
		if x.Algo >= 0 && x.Algo < types.NumAlgos {
			counts[x.Algo]++
		}
		n++
	}
	return
}

var (
	ratHalf = big.NewRat(1, 2)
	ratTwo  = big.NewRat(2, 1)
)

// BalanceMultipliers returns, for every algo a of the enabled set E (k = |E|), m_a = clamp(t_a/obs_a, 0.5, 2) with
// t_a = 1/k and obs_a = (count_a+1)/(n+k), as exact rationals. Algos outside E get m = obs = 0.
func BalanceMultipliers(counts [types.NumAlgos]int64, n int64, enabled types.AlgoMask) (m, obs [types.NumAlgos]*big.Rat) {
	k := int64(enabled.Count())
	den := n + k
	for a := 0; a < types.NumAlgos; a++ {
		if !enabled.Has(a) || den <= 0 {
			m[a], obs[a] = new(big.Rat), new(big.Rat)
			continue
		}
		obs[a] = big.NewRat(counts[a]+1, den)
		// t_a / obs_a = (1/k) / ((c+1)/den) = den / (k*(c+1))
		r := big.NewRat(den, k*(counts[a]+1))
		if r.Cmp(ratHalf) < 0 {
			r = new(big.Rat).Set(ratHalf)
		} else if r.Cmp(ratTwo) > 0 {
			r = new(big.Rat).Set(ratTwo)
		}
		m[a] = r
	}
	return
}

// BalancedReward computes floor(base * m_algo / sum_{b in E}(obs_b * m_b)) exactly (SPEC §6); 0 if algo is not in
// the enabled set E.
func BalancedReward(base int64, algo int, counts [types.NumAlgos]int64, n int64, enabled types.AlgoMask) int64 {
	if base <= 0 || !enabled.Has(algo) {
		return 0
	}
	m, obs := BalanceMultipliers(counts, n, enabled)
	s := new(big.Rat)
	for b := 0; b < types.NumAlgos; b++ {
		s.Add(s, new(big.Rat).Mul(obs[b], m[b]))
	}
	r := new(big.Rat).Mul(big.NewRat(base, 1), m[algo])
	r.Quo(r, s)
	q := new(big.Int).Quo(r.Num(), r.Denom())
	return q.Int64()
}

// BlockReward is the subsidy for a block of algo at height prev.Height+1: halving + auto-balancing over the
// BalanceWindow previous blocks, clamped so the cumulative subsidy never exceeds p.MaxMoney (prev.Supply tracks it).
// Genesis (prev == nil) creates no coins.
func BlockReward(prev *BlockIndex, algo int, p *Params) int64 {
	if prev == nil {
		return 0
	}
	base := BaseSubsidyAt(prev.Height+1, p)
	if base == 0 {
		return 0
	}
	counts, n := AlgoCounts(prev, p.BalanceWindow)
	r := BalancedReward(base, algo, counts, n, p.EnabledAlgos(prev.Height+1))
	if room := p.MaxMoney - prev.Supply; r > room {
		r = max(room, 0)
	}
	if env := EmissionEnvelope(int64(prev.Header.Time), p); env >= 0 {
		if room := env - prev.Supply; r > room {
			r = max(room, 0)
		}
	}
	return r
}

// EmissionEnvelope returns the maximum cumulative subsidy allowed after a parent block dated t (see
// EnvelopeSlackBlocks), or -1 when the network has no launch envelope (LaunchTime == 0).
func EmissionEnvelope(t int64, p *Params) int64 {
	if p.LaunchTime <= 0 || p.TargetSpacing <= 0 {
		return -1
	}
	elapsed := max(t-p.LaunchTime, 0)
	blocks := EnvelopeSlackBlocks + elapsed*EnvelopeNum/(p.TargetSpacing*EnvelopeDen)
	if blocks > p.MaxMoney/max(p.BaseSubsidy, 1) {
		return p.MaxMoney
	}
	return p.BaseSubsidy * blocks
}
