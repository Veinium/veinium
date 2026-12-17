package consensus

import (
	"errors"
	"fmt"
	"math/big"
	"testing"

	"vein/core/types"
)

// Adversarial scenarios at the chain level (no network). Numbers are logged with t.Logf; run with -v to see them
// (they are quoted in reports/security-review-20261216.md).

// advChain builds block indexes without PoW (weights and contextual rules only).
type advChain struct {
	t    *testing.T
	p    *Params
	salt uint32
}

// forced appends a block with explicit bits (honest history with a chosen difficulty; not contextually checked).
func (a *advChain) forced(prev *BlockIndex, algo int, ts uint32, bits uint32) *BlockIndex {
	a.salt++
	h := types.Header{Version: 1, PrevBlock: prev.Hash, Time: ts, Bits: bits, Nonce: a.salt}
	h.SetAlgo(algo)
	idx := NewBlockIndex(h, prev)
	idx.OwnWeight = BlockWeight(prev, &h, a.p)
	idx.Weight = new(big.Int).Add(prev.Weight, idx.OwnWeight)
	return idx
}

// valid appends a block at the required bits after CheckHeaderContextual (bits, MTP, future, launch, MaxConsecutive).
func (a *advChain) valid(prev *BlockIndex, algo int, ts uint32, now int64) (*BlockIndex, error) {
	a.salt++
	h := types.Header{Version: 1, PrevBlock: prev.Hash, Time: ts, Bits: NextBits(prev, algo, a.p), Nonce: a.salt}
	h.SetAlgo(algo)
	if err := CheckHeaderContextual(&h, prev, a.p, now); err != nil {
		return nil, err
	}
	idx := NewBlockIndex(h, prev)
	idx.OwnWeight = BlockWeight(prev, &h, a.p)
	idx.Weight = new(big.Int).Add(prev.Weight, idx.OwnWeight)
	return idx, nil
}

func (a *advChain) genesis() *BlockIndex {
	g := NewBlockIndex(a.p.Genesis.Header, nil)
	g.OwnWeight = BlockWeight(nil, &g.Header, a.p)
	g.Weight = new(big.Int).Set(g.OwnWeight)
	return g
}

func log2(x *big.Int) float64 {
	f, _ := new(big.Float).SetInt(x).Float64()
	if f <= 0 {
		return 0
	}
	e := 0
	for f >= 2 {
		f /= 2
		e++
	}
	return float64(e) + (f - 1) // linear interpolation of log2 between powers of two (report only)
}

func ratio(a, b *big.Int) float64 {
	r, _ := new(big.Rat).SetFrac(a, b).Float64()
	return r
}

// idleAlgoAttack: honest miners keep every enabled algo but `idle` busy at 2^diffBits times its floor; the attacker
// owns hardware for `idle` only and mines it on a fork, as fast as the timestamp rules allow. It returns the deepest
// honest suffix the attacker's longest legal run outweighs, the run length, and the work comparison.
func idleAlgoAttack(t *testing.T, p *Params, idle int, diffBits uint) (depth, run int, attWork, honestWork *big.Int) {
	a := &advChain{t: t, p: p}
	enabled := p.EnabledAlgos(1)
	var honest []int
	for x := 0; x < types.NumAlgos; x++ {
		if enabled.Has(x) && x != idle {
			honest = append(honest, x)
		}
	}
	n := int64(p.NumEnabled(1))
	Ta := p.TargetSpacing * n
	step := uint32(Ta / int64(len(honest))) // honest algos each at their target spacing Ta
	tip := a.genesis()
	ts := uint32(max(p.LaunchTime, int64(GenesisTime)) + 600)
	for i := 0; i < 60*len(honest); i++ { // > N+1 blocks per honest algo
		x := honest[i%len(honest)]
		ts += step
		tip = a.forced(tip, x, ts, BigToCompact(new(big.Int).Rsh(p.PowLimit[x], diffBits)))
	}
	// Steady state: LWMA keeps the honest difficulty; continue with required bits for 40 blocks.
	var chain []*BlockIndex
	for i := 0; i < 40; i++ {
		ts += step
		var err error
		if tip, err = a.valid(tip, honest[i%len(honest)], ts, int64(ts)); err != nil {
			t.Fatal(err)
		}
		chain = append(chain, tip)
	}
	now := int64(tip.Header.Time)
	if NextBits(tip, idle, p) != p.PowLimitBits[idle] {
		t.Fatal("setup: idle algo should be at its floor")
	}
	// Per-block weight is independent of the algo: the attacker's first floor block weighs exactly as much as the
	// honest block it replaces.
	for depth = 1; depth <= 12; depth++ {
		fork := chain[len(chain)-1-depth]
		honestSum := new(big.Int).Sub(tip.Weight, fork.Weight)
		x, ats := fork, fork.Header.Time
		attSum, work := new(big.Int), new(big.Int)
		r := 0
		for {
			ats++
			nx, err := a.valid(x, idle, ats, now)
			if errors.Is(err, ErrMaxConsecutive) {
				break
			}
			if err != nil {
				t.Fatalf("attacker block: %v", err)
			}
			if r == 0 && nx.OwnWeight.Cmp(chain[len(chain)-depth].OwnWeight) != 0 {
				t.Fatalf("floor block weight %v != honest block weight %v", nx.OwnWeight, chain[len(chain)-depth].OwnWeight)
			}
			attSum.Add(attSum, nx.OwnWeight)
			work.Add(work, Work(nx.Header.Bits))
			x = nx
			r++
		}
		if attSum.Cmp(honestSum) <= 0 { // cannot outweigh this deep: the previous depth was the maximum
			return depth - 1, run, attWork, honestWork
		}
		run, attWork = r, work
		honestWork = new(big.Int)
		for _, b := range chain[len(chain)-depth:] {
			honestWork.Add(honestWork, Work(b.Header.Bits))
		}
	}
	t.Fatal("idle-algo attacker outweighs more than 12 blocks")
	return
}

// An attacker mining a single idle algo at floor difficulty against an honest multi-algo chain: every valid block
// weighs the same whatever its algo (geometric weight with NextBits for the others), MaxConsecutive caps the
// attacker's run at 6 blocks, so the deepest reorg he can buy is bounded by 6 and stays above the finality depth,
// whatever the honest difficulty. The work ratio shows why an enabled algo nobody mines is the weak spot
// (WHITEPAPER §5 "An enabled algo nobody mines is cheap").
func TestIdleAlgoAttackWeightRule(t *testing.T) {
	five := MainNetParams()
	eight := MainNetParams()
	eight.setActivation(types.AllAlgos)
	for _, tc := range []struct {
		name string
		p    *Params
		idle int
	}{
		{"5 algos (mainnet), idle groestl", five, types.AlgoGroestl},
		{"5 algos (mainnet), idle kawpow", five, types.AlgoKawPow},
		{"8 algos, idle randomx", eight, types.AlgoRandomX},
		{"8 algos, idle equihash144", eight, types.AlgoEquihash144},
	} {
		for _, diff := range []uint{8, 20, 32} {
			depth, run, aw, hw := idleAlgoAttack(t, tc.p, tc.idle, diff)
			t.Logf("%s, honest at 2^%d x floor: attacker run %d blocks outweighs %d honest blocks; "+
				"attacker work 2^%.1f vs honest work replaced 2^%.1f (ratio 2^-%.1f)",
				tc.name, diff, run, depth, log2(aw), log2(hw), log2(hw)-log2(aw))
			// The run is capped by MaxConsecutive; the last blocks of the run weigh a little more (fast-start LWMA
			// raises the attacker's own difficulty, at most 10x per block), so 6 floor blocks outweigh up to 7 honest
			// blocks. That is the deepest idle-algo reorg, below FinalityDepth (10): final blocks stay safe.
			if run > tc.p.MaxConsecutive || depth > tc.p.MaxConsecutive+1 || depth >= tc.p.FinalityDepth {
				t.Fatalf("%s: run %d, depth %d", tc.name, run, depth)
			}
		}
	}
}

// Deep reorg attempts against finality: heavier attacker branches forking below the last final block are refused,
// however much heavier; forking at the final block itself is allowed (normal reorg).
func TestDeepReorgRefusedByFinality(t *testing.T) {
	m := newTestMiner(t)
	m.extend(m.c.Tip(), rr(40, 1)...)
	tip, lf := m.c.Tip(), m.c.LastFinal()
	if lf == nil {
		t.Fatal("no final block")
	}
	t.Logf("honest chain height %d, last final %d", tip.Height, lf.Height)
	for _, forkH := range []int64{0, lf.Height / 2, lf.Height - 1} {
		att := &testMiner{t: t, p: m.p, c: m.c, salt: fmt.Sprintf("deep-%d", forkH)}
		prev := m.c.AtHeight(forkH)
		refused := 0
		n := int(tip.Height-forkH) + 30 // 30 blocks longer than the honest suffix
		for _, a := range rr(n, 2) {
			x, d, c, err := att.add(att.nextBlock(prev, a, false))
			switch {
			case errors.Is(err, ErrReorgBelowFinal):
				refused++
			case err != nil:
				t.Fatal(err)
			}
			if len(d) != 0 || len(c) != 0 {
				t.Fatalf("fork at %d: reorg reported", forkH)
			}
			prev = x
		}
		hw := new(big.Int).Sub(tip.Weight, m.c.AtHeight(forkH).Weight)
		aw := new(big.Int).Sub(prev.Weight, m.c.AtHeight(forkH).Weight)
		t.Logf("fork at %d (%d below final): attacker %d blocks, %.2fx the honest weight: %d activation attempts refused, tip kept",
			forkH, lf.Height-forkH, n, ratio(aw, hw), refused)
		if m.c.Tip() != tip || refused == 0 || m.c.LastFinal() != lf {
			t.Fatalf("fork at %d: tip moved or final changed", forkH)
		}
	}
}

// Timestamp manipulation: MTP, future limit, launch gate, and a greedy time-warp that picks, block after block,
// the legal timestamp that lowers the next difficulty most.
func TestTimestampManipulation(t *testing.T) {
	p := MainNetParams()
	a := &advChain{t: t, p: p}
	g := a.genesis()
	L := uint32(p.LaunchTime)
	S, C := types.AlgoSHA256D, types.AlgoScrypt

	// Launch gate.
	if _, err := a.valid(g, S, L-1, int64(L)); !errors.Is(err, ErrBeforeLaunch) {
		t.Fatalf("before launch: %v", err)
	}
	if _, err := a.valid(g, S, L, int64(L)-p.MaxFutureTime-1); !errors.Is(err, ErrTimeTooNew) {
		t.Fatalf("launch block mined too early: %v", err)
	}
	tip, err := a.valid(g, S, L, int64(L))
	if err != nil {
		t.Fatal(err)
	}
	// MTP and future limit.
	ts := L
	for i := 0; i < 12; i++ {
		ts += 60
		if tip, err = a.valid(tip, []int{C, S}[i%2], ts, int64(ts)); err != nil {
			t.Fatal(err)
		}
	}
	mtp := uint32(tip.MedianTimePast())
	if _, err := a.valid(tip, C, mtp, int64(ts)); !errors.Is(err, ErrTimeTooOld) {
		t.Fatalf("time == MTP: %v", err)
	}
	if _, err := a.valid(tip, C, mtp+1, int64(ts)); err != nil {
		t.Fatalf("time == MTP+1: %v", err)
	}
	if _, err := a.valid(tip, C, ts+uint32(p.MaxFutureTime), int64(ts)); err != nil {
		t.Fatalf("now+120: %v", err)
	}
	if _, err := a.valid(tip, C, ts+uint32(p.MaxFutureTime)+1, int64(ts)); !errors.Is(err, ErrTimeTooNew) {
		t.Fatalf("now+121: %v", err)
	}

	// Time warp: a miner producing sha256d/scrypt blocks 5x faster than target (60 s per block of each algo vs Ta =
	// 300 s), real time advancing accordingly. Honest timestamps vs greedy manipulation within MTP / future limit.
	run := func(greedy bool) *big.Int {
		x, now := tip, int64(ts)
		for i := 0; i < 400; i++ {
			now += 30
			algo := []int{S, C}[i%2]
			cands := []uint32{uint32(now)}
			if greedy {
				cands = []uint32{uint32(x.MedianTimePast() + 1), uint32(now + p.MaxFutureTime), uint32(now)}
			}
			var best *BlockIndex
			for _, c := range cands {
				nx, err := a.valid(x, algo, c, now)
				if err != nil {
					continue
				}
				if best == nil || Work(NextBits(nx, S, p)).Cmp(Work(NextBits(best, S, p))) < 0 {
					best = nx
				}
			}
			if best == nil {
				t.Fatal("no legal timestamp")
			}
			x = best
		}
		return Work(NextBits(x, S, p))
	}
	honest, warped := run(false), run(true)
	floor := Work(p.PowLimitBits[S])
	t.Logf("sha256d difficulty after 400 blocks mined 5x too fast: honest timestamps %.2fx floor, greedy time warp %.2fx floor (warp keeps %.0f%%)",
		ratio(honest, floor), ratio(warped, floor), 100*ratio(warped, honest))
	if warped.Cmp(new(big.Int).Div(honest, big.NewInt(2))) < 0 {
		t.Fatal("time warp more than halves the difficulty")
	}
}

// MaxConsecutive edge cases with 5 and 8 enabled algos: six blocks of one algo in a row are fine, the seventh is
// not, for every algo; the rule is off with a single enabled algo; it counts across an activation height.
func TestMaxConsecutiveFiveAndEightAlgos(t *testing.T) {
	five := RegTestParams()
	five.setActivation(MainNetParams().EnabledAlgos(1))
	eight := RegTestParams()
	for _, p := range []*Params{five, eight} {
		en := p.EnabledAlgos(1)
		for algo := 0; algo < types.NumAlgos; algo++ {
			a := &advChain{t: t, p: p}
			tip := a.genesis()
			ts := GenesisTime
			other := types.AlgoScrypt
			if algo == other {
				other = types.AlgoSHA256D
			}
			ts += 60
			tip, err := a.valid(tip, other, ts, farFuture)
			if err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= 7; i++ {
				ts += 60
				nx, err := a.valid(tip, algo, ts, farFuture)
				switch {
				case !en.Has(algo):
					if !errors.Is(err, ErrAlgoDisabled) {
						t.Fatalf("%d algos: disabled %s accepted: %v", en.Count(), types.AlgoName(algo), err)
					}
				case i <= 6 && err != nil:
					t.Fatalf("%d algos, %s #%d: %v", en.Count(), types.AlgoName(algo), i, err)
				case i == 7 && !errors.Is(err, ErrMaxConsecutive):
					t.Fatalf("%d algos, %s #7: %v", en.Count(), types.AlgoName(algo), err)
				}
				if err != nil {
					break
				}
				tip = nx
			}
		}
	}
	// One enabled algo: no limit.
	one := RegTestParams()
	one.setActivation(types.MaskOf(types.AlgoSHA256D))
	a := &advChain{t: t, p: one}
	tip := a.genesis()
	for i := 1; i <= 20; i++ {
		var err error
		if tip, err = a.valid(tip, types.AlgoSHA256D, GenesisTime+uint32(60*i), farFuture); err != nil {
			t.Fatalf("single algo block %d: %v", i, err)
		}
	}
	// Activation height: scrypt joins at height 21; the sha256d run before it counts, so block 21 must be scrypt.
	one.AlgoActivation[types.AlgoScrypt] = 21
	if _, err := a.valid(tip, types.AlgoSHA256D, GenesisTime+60*21, farFuture); !errors.Is(err, ErrMaxConsecutive) {
		t.Fatalf("activation boundary: %v", err)
	}
	if _, err := a.valid(tip, types.AlgoScrypt, GenesisTime+60*21, farFuture); err != nil {
		t.Fatalf("new algo at activation: %v", err)
	}
}

// Cheap rules run before any parent PoW: a randomx header with wrong bits or a seed epoch outside the branch
// window is refused without a single RandomX hash (fake backend counts hashes).
func TestCheapRulesBeforeParentPow(t *testing.T) {
	var hashes int
	restore := SetRandomXBackendForTesting(countingRX{&hashes})
	defer restore()
	m := newTestMiner(t)
	tip := m.extend(m.c.Tip(), rr(6, 1)...)[5]
	h := types.Header{Version: 1 | types.VersionAuxPow, PrevBlock: tip.Hash, Time: tip.Header.Time + 60, Bits: 0x2000ffff}
	h.SetAlgo(types.AlgoRandomX)
	aux := BuildMoneroAuxPow(h.Hash(), h32("seed"), 3_000_000, uint64(h.Time), 0, "XMR")
	if _, err := m.c.AcceptHeader(h, aux, farFuture); !errors.Is(err, ErrBadBits) || hashes != 0 {
		t.Fatalf("wrong bits: %v, %d RandomX hashes", err, hashes)
	}
	h.Bits = NextBits(tip, types.AlgoRandomX, m.p)
	aux = BuildMoneroAuxPow(h.Hash(), h32("seed"), 3_000_000, uint64(h.Time)+3*3600, 0, "XMR") // parent 3 h away
	if _, err := m.c.AcceptHeader(h, aux, farFuture); !errors.Is(err, ErrAuxParentTime) || hashes != 0 {
		t.Fatalf("parent time: %v, %d RandomX hashes", err, hashes)
	}
	aux = BuildMoneroAuxPow(h.Hash(), h32("seed"), 3_000_000, uint64(h.Time), 0, "XMR")
	if err := CheckAuxPowLink(&h, aux, m.p); err != nil || hashes != 0 {
		t.Fatalf("CheckAuxPowLink: %v, %d hashes", err, hashes)
	}
	aux.ChainIndex = 7
	if err := CheckAuxPowLink(&h, aux, m.p); !errors.Is(err, ErrAuxChainIndex) {
		t.Fatalf("CheckAuxPowLink bad slot: %v", err)
	}
}

type countingRX struct{ n *int }

func (c countingRX) Hash(key, input []byte) [32]byte {
	*c.n++
	return types.DoubleSHA256(append(append([]byte{}, key...), input...))
}
func (countingRX) HasCache([]byte) bool { return false }
func (countingRX) CacheBuilds() int64   { return 0 }
