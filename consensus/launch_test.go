package consensus

import (
	"testing"

	"github.com/Veinium/veinium/core/types"
)

func TestEmissionEnvelope(t *testing.T) {
	p := MainNetParams()
	if EmissionEnvelope(p.LaunchTime-1000, p) != p.BaseSubsidy*EnvelopeSlackBlocks {
		t.Fatal("before launch: slack only")
	}
	// one hour after launch: 20 + 60*5/4 = 95 blocks of base subsidy
	if got := EmissionEnvelope(p.LaunchTime+3600, p); got != p.BaseSubsidy*95 {
		t.Fatalf("1h envelope = %d", got)
	}
	if EmissionEnvelope(p.LaunchTime+1<<40, p) != p.MaxMoney {
		t.Fatal("envelope must saturate at MaxMoney")
	}
	if EmissionEnvelope(p.LaunchTime, TestNetParams()) != -1 || EmissionEnvelope(0, RegTestParams()) != -1 {
		t.Fatal("no envelope without LaunchTime")
	}
}

// chainAt builds a chain of n sha256d/scrypt alternating blocks, all dated t, with Supply tracked like Chain does.
func chainAt(p *Params, n int, t uint32) *BlockIndex {
	tip := NewBlockIndex(p.Genesis.Header, nil)
	for i := 0; i < n; i++ {
		var h types.Header
		h.PrevBlock = tip.Hash
		h.Time = t
		h.SetAlgo(i % 2)
		h.Bits = NextBits(tip, i%2, p)
		r := BlockReward(tip, i%2, p)
		s := tip.Supply + r
		tip = NewBlockIndex(h, tip)
		tip.Supply = s
	}
	return tip
}

func TestBlockRewardEnvelopeBindsOnInstamine(t *testing.T) {
	p := MainNetParams()
	launch := uint32(p.LaunchTime)
	// 200 blocks all dated the launch second: only the 20-block slack can be paid.
	tip := chainAt(p, 200, launch)
	if tip.Supply > p.BaseSubsidy*EnvelopeSlackBlocks {
		t.Fatalf("instamine supply %d exceeds the envelope %d", tip.Supply, p.BaseSubsidy*EnvelopeSlackBlocks)
	}
	if r := BlockReward(tip, types.AlgoKawPow, p); r != 0 {
		t.Fatalf("reward past the envelope = %d, want 0", r)
	}
	// Same chain on regtest-like params without LaunchTime: full rewards.
	q := MainNetParams()
	q.LaunchTime = 0
	if tip2 := chainAt(q, 30, launch); tip2.Supply < 30*q.BaseSubsidy/2 {
		t.Fatalf("no envelope: supply %d too low", tip2.Supply)
	}
}

func TestBlockRewardEnvelopeIdleOnSchedule(t *testing.T) {
	p := MainNetParams()
	tip := NewBlockIndex(p.Genesis.Header, nil)
	// 600 blocks exactly on schedule (60 s): the envelope must never cut a reward.
	for i := 0; i < 600; i++ {
		var h types.Header
		h.PrevBlock = tip.Hash
		h.Time = uint32(p.LaunchTime + int64(i)*60)
		en := p.EnabledAlgos(1).List()
		a := en[i%len(en)]
		h.SetAlgo(a)
		h.Bits = NextBits(tip, a, p)
		counts, n := AlgoCounts(tip, p.BalanceWindow)
		want := BalancedReward(BaseSubsidyAt(tip.Height+1, p), a, counts, n, p.EnabledAlgos(tip.Height+1))
		if i > 0 {
			if got := BlockReward(tip, a, p); got != want {
				t.Fatalf("block %d: envelope cut the reward: %d < %d", i, got, want)
			}
		}
		s := tip.Supply + BlockReward(tip, a, p)
		tip = NewBlockIndex(h, tip)
		tip.Supply = s
	}
}

func TestFastStartLWMA(t *testing.T) {
	p := MainNetParams()
	q := MainNetParams()
	q.FastStartLWMA = false
	// 10 sha256d/scrypt blocks dated the same second: fast start raises difficulty, the classic rule does not.
	tipP, tipQ := chainAt(p, 10, uint32(p.LaunchTime)), chainAt(q, 10, uint32(q.LaunchTime))
	if NextBits(tipQ, types.AlgoSHA256D, q) != q.PowLimitBits[types.AlgoSHA256D] {
		t.Fatal("classic LWMA must stay at the floor before N+1 blocks")
	}
	if CompactToBig(NextBits(tipP, types.AlgoSHA256D, p)).Cmp(p.PowLimit[types.AlgoSHA256D]) >= 0 {
		t.Fatal("fast start must raise difficulty above the floor")
	}
	if !MainNetParams().FastStartLWMA || TestNetParams().FastStartLWMA || RegTestParams().FastStartLWMA {
		t.Fatal("fast start is a mainnet rule only")
	}
}
