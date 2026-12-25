package loadtest

import (
	"bytes"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
)

func TestCrossRewardWithConsensus(t *testing.T) {
	p := consensus.RegTestParams()
	rp := RegTestRewardParams
	if rp.Base != p.BaseSubsidy || rp.HalvingInterval != p.HalvingInterval || rp.Window != p.BalanceWindow || rp.MaxMoney != p.MaxMoney ||
		rp.Algos != p.EnabledAlgos(1) {
		t.Fatalf("regtest reward params drifted from consensus: %+v", rp)
	}
	tp := consensus.TestNetParams()
	if TestNetRewardParams.HalvingInterval != tp.HalvingInterval || TestNetRewardParams.MaxMoney != tp.MaxMoney {
		t.Fatal("testnet reward params drifted")
	}
	for _, h := range []int64{1, consensus.TestNetNewAlgosHeight - 1, consensus.TestNetNewAlgosHeight, 1 << 30} {
		if TestNetRewardParams.AlgosAt(h) != tp.EnabledAlgos(h) {
			t.Fatalf("testnet enabled set at %d drifted", h)
		}
	}
	// Development fund (SPEC §6.1): same script, activation and amount as consensus.
	for _, x := range []struct {
		rp RewardParams
		p  *consensus.Params
	}{{rp, p}, {TestNetRewardParams, tp}} {
		if !bytes.Equal(x.rp.DevFundScript, x.p.DevFundScript) || x.rp.DevFundHeight != x.p.DevFundHeight {
			t.Fatalf("%s development fund params drifted", x.p.Name)
		}
		for _, h := range []int64{0, 1, 2999, 3000, 3001} {
			for _, s := range []int64{0, 33, 34, 10e8, 5e8 + 7, 38_726_790_45} {
				if got, want := x.rp.DevFund(h, s), consensus.DevFundAt(h, s, x.p); got != want {
					t.Fatalf("%s fund(h=%d, s=%d) = %d, consensus %d", x.p.Name, h, s, got, want)
				}
			}
		}
	}
	for _, c := range [][types.NumAlgos]int64{{0, 0, 0}, {120, 120, 120}, {250, 80, 30}, {360, 0, 0}, {1, 2, 3},
		{100, 200, 60}, {72, 72, 72, 72, 72}, {10, 20, 30, 200, 100}} {
		var n int64
		for _, x := range c {
			n += x
		}
		for a := 0; a < types.NumAlgos; a++ {
			want := consensus.BalancedReward(p.BaseSubsidy, a, c, n, p.EnabledAlgos(1))
			if got := ExpectedReward(rp, 1, a, c, n); got != want {
				t.Fatalf("counts %v algo %d: ours %d consensus %d", c, a, got, want)
			}
		}
	}
}
