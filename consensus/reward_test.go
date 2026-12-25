package consensus

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

func TestBaseSubsidyHalving(t *testing.T) {
	p := MainNetParams()
	I := p.HalvingInterval
	tests := []struct {
		h    int64
		want int64
	}{
		{0, 10 * CoinUnit}, {1, 10 * CoinUnit}, {I - 1, 10 * CoinUnit}, {I, 5 * CoinUnit}, {I + 1, 5 * CoinUnit},
		{2*I - 1, 5 * CoinUnit}, {2 * I, 250_000_000}, {3 * I, 125_000_000}, {29 * I, 1}, {30 * I, 0},
		{63 * I, 0}, {64 * I, 0}, {1 << 62, 0}, {-1, 0},
	}
	for _, tc := range tests {
		if got := BaseSubsidyAt(tc.h, p); got != tc.want {
			t.Errorf("height %d: %d want %d", tc.h, got, tc.want)
		}
	}
	// The whole base series stays under the cap.
	var total int64
	for k := int64(0); k < 64; k++ {
		total += BaseSubsidyAt(k*I, p) * I
	}
	if total > p.MaxMoney || total < p.MaxMoney-I*64 {
		t.Fatalf("series %d vs cap %d", total, p.MaxMoney)
	}
}

func TestBalanceMultipliersClamp(t *testing.T) {
	tests := []struct {
		counts [types.NumAlgos]int64
		n      int64
		m      [3]*big.Rat
	}{
		{c3(0, 0, 0), 0, [3]*big.Rat{big.NewRat(1, 1), big.NewRat(1, 1), big.NewRat(1, 1)}},
		{c3(120, 120, 120), 360, [3]*big.Rat{big.NewRat(1, 1), big.NewRat(1, 1), big.NewRat(1, 1)}},
		{c3(360, 0, 0), 360, [3]*big.Rat{big.NewRat(1, 2), big.NewRat(2, 1), big.NewRat(2, 1)}},
		// obs = 181/363, 121/363, 61/363 -> t/obs = 363/543 (0.668), 1, 363/183 (1.98)
		{c3(180, 120, 60), 360, [3]*big.Rat{big.NewRat(363, 543), big.NewRat(1, 1), big.NewRat(363, 183)}},
		// obs_c = 21/363 -> 5.76 clamps to 2; obs_a = 240/363 -> 0.504
		{c3(239, 101, 20), 360, [3]*big.Rat{big.NewRat(363, 720), big.NewRat(363, 306), big.NewRat(2, 1)}},
	}
	for _, tc := range tests {
		m, _ := BalanceMultipliers(tc.counts, tc.n, mask3)
		for a := 3; a < types.NumAlgos; a++ {
			if m[a].Sign() != 0 {
				t.Errorf("disabled algo %d has a multiplier", a)
			}
		}
		for a := 0; a < 3; a++ {
			if m[a].Cmp(tc.m[a]) != 0 {
				t.Errorf("%v algo %d: m=%v want %v", tc.counts, a, m[a], tc.m[a])
			}
			if m[a].Cmp(ratHalf) < 0 || m[a].Cmp(ratTwo) > 0 {
				t.Errorf("m out of [0.5,2]")
			}
		}
	}
}

func TestBalancedRewardEmissionPreserved(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	base := int64(10 * CoinUnit)
	for i := 0; i < 2000; i++ {
		n := int64(r.Intn(361))
		var c [types.NumAlgos]int64
		rem := n
		c[0] = int64(r.Intn(int(rem + 1)))
		rem -= c[0]
		c[1] = int64(r.Intn(int(rem + 1)))
		c[2] = rem - c[1]
		_, obs := BalanceMultipliers(c, n, mask3)
		sum := new(big.Rat)
		for a := 0; a < 3; a++ {
			rw := BalancedReward(base, a, c, n, mask3)
			if rw < base/4 || rw > base*4 {
				t.Fatalf("reward %d out of the possible [base/4, 4*base] range", rw)
			}
			sum.Add(sum, new(big.Rat).Mul(obs[a], big.NewRat(rw, 1)))
		}
		// Expected emission = sum obs_a * reward_a = base, minus < 1 sat of flooring.
		lo := big.NewRat(base-1, 1)
		if sum.Cmp(big.NewRat(base, 1)) > 0 || sum.Cmp(lo) <= 0 {
			f, _ := sum.Float64()
			t.Fatalf("counts %v: expected emission %f vs base %d", c, f, base)
		}
	}
	if BalancedReward(base, 0, c3(120, 120, 120), 360, mask3) != base {
		t.Fatal("balanced window must pay exactly base")
	}
	// Dominated algo: all sha256d -> sha gets 0.5/S, others 2/S, ratio 4.
	c := c3(360, 0, 0)
	rs, ro := BalancedReward(base, 0, c, 360, mask3), BalancedReward(base, 1, c, 360, mask3)
	if ro/rs != 4 && (ro+3)/rs != 4 {
		t.Fatalf("ratio %d/%d", ro, rs)
	}
	if BalancedReward(0, 0, c, 360, mask3) != 0 || BalancedReward(base, 3, c, 360, mask3) != 0 ||
		BalancedReward(base, types.AlgoRandomX, c, 360, types.AllAlgos) == 0 {
		t.Fatal("edge")
	}
}

func TestBlockRewardContext(t *testing.T) {
	p := RegTestParams()
	p.setActivation(types.MaskOf(firstN(8)...)) // 360 = 45 x 8: an even round robin
	p.BalanceWindow = 0                         // isolate halving: n=0 -> m=1
	var specs []synthBlock
	en := p.EnabledAlgos(1).List()
	for i := 0; i < 400; i++ {
		specs = append(specs, synthBlock{algo: en[i%len(en)], dt: 60})
	}
	ch := synthChain(p, specs)
	I := p.HalvingInterval
	for _, tc := range []struct {
		height int64
		want   int64
	}{{1, 10 * CoinUnit}, {I - 1, 10 * CoinUnit}, {I, 5 * CoinUnit}, {2*I - 1, 5 * CoinUnit}, {2 * I, 250_000_000}} {
		if got := BlockReward(ch[tc.height-1], 0, p); got != tc.want {
			t.Errorf("height %d: %d want %d", tc.height, got, tc.want)
		}
	}
	if BlockReward(nil, 0, p) != 0 {
		t.Fatal("genesis must create no coins")
	}
	// Window counting over a real chain: 360 round robin -> exactly base.
	p2 := RegTestParams()
	p2.setActivation(types.MaskOf(firstN(8)...))
	p2.HalvingInterval = 1 << 40
	if got := BlockReward(ch[360], 1, p2); got != 10*CoinUnit {
		t.Fatalf("round robin %d", got)
	}
	counts, n := AlgoCounts(ch[360], 360)
	var want [types.NumAlgos]int64
	for _, a := range en {
		want[a] = 360 / int64(len(en))
	}
	if n != 360 || counts != want {
		t.Fatalf("counts %v n %d", counts, n)
	}
	if _, n := AlgoCounts(ch[10], 360); n != 11 {
		t.Fatalf("short window n=%d", n)
	}
}

func TestBlockRewardCap(t *testing.T) {
	p := RegTestParams()
	p.BalanceWindow = 0
	ch := synthChain(p, []synthBlock{{algo: 1, dt: 60}})
	prev := ch[1]
	for _, tc := range []struct{ supply, want int64 }{
		{0, 10 * CoinUnit},
		{p.MaxMoney - 10*CoinUnit, 10 * CoinUnit},
		{p.MaxMoney - 5, 5},
		{p.MaxMoney, 0},
		{p.MaxMoney + 1, 0},
	} {
		prev.Supply = tc.supply
		if got := BlockReward(prev, 0, p); got != tc.want {
			t.Errorf("supply %d: %d want %d", tc.supply, got, tc.want)
		}
	}
}

func TestSupplyTrackedByChain(t *testing.T) {
	m := newTestMiner(t)
	idxs := m.extend(m.c.Tip(), rr(9, 1)...)
	var sum int64
	for _, x := range idxs {
		sum += BlockReward(x.Parent, x.Algo, m.p)
	}
	if idxs[len(idxs)-1].Supply != sum || m.c.Genesis().Supply != 0 {
		t.Fatalf("supply %d want %d", idxs[len(idxs)-1].Supply, sum)
	}
	_ = types.NumAlgos
}

var mask3 = types.MaskOf(types.AlgoSHA256D, types.AlgoScrypt, types.AlgoKawPow)

// c3 returns per-algo counts for the three original algos (the others 0).
func c3(s, c, k int64) (out [types.NumAlgos]int64) {
	out[0], out[1], out[2] = s, c, k
	return
}
