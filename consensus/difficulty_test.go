package consensus

import (
	"math/big"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

// lwmaParams: mainnet-like LWMA with a loose limit so retargets are visible.
func lwmaParams() *Params {
	p := RegTestParams()
	p.LWMAWindow = 45
	return p
}

const B = 0x1d00ffff

// algoRun builds n blocks of algo interleaved with the two other algos (round robin, 60 s apart) so each algo
// sees solvetimes of Ta = 180 s; dts overrides individual per-algo solvetimes (index = block of that algo).
func algoRun(p *Params, n int, dts map[int]int64) []*BlockIndex {
	var specs []synthBlock
	k := 0
	en := p.EnabledAlgos(1).List() // round robin over the enabled algos only
	for i := 0; i < n*len(en); i++ {
		a := en[(i+1)%len(en)] // scrypt, kawpow, sha256d, ...
		dt := int64(60)
		if a == 0 {
			if v, ok := dts[k]; ok {
				dt = v - int64(len(en)-1)*60
			}
			k++
		}
		specs = append(specs, synthBlock{algo: a, dt: dt, bits: B})
	}
	return synthChain(p, specs)
}

func lwmaRef(p *Params, solve []int64, bits uint32) uint32 {
	N := int64(p.LWMAWindow)
	T := p.TargetSpacingAlgo(1)
	var t int64
	for i, st := range solve {
		st = max(-6*T, min(6*T, st))
		t += int64(i+1) * st
	}
	k := N * (N + 1) / 2 * T
	if t < k/10 {
		t = k / 10
	}
	next := new(big.Int).Mul(CompactToBig(bits), big.NewInt(N))
	next.Mul(next, big.NewInt(t))
	next.Div(next, new(big.Int).Mul(big.NewInt(N), big.NewInt(k)))
	if next.Cmp(p.PowLimit[0]) > 0 {
		return p.PowLimitBits[0]
	}
	return BigToCompact(next)
}

func TestNextBitsLWMA(t *testing.T) {
	p := lwmaParams()
	N := p.LWMAWindow
	T := p.TargetSpacingAlgo(1)
	steady := func(last int64) []int64 {
		s := make([]int64, N)
		for i := range s {
			s[i] = T
		}
		s[N-1] = last
		return s
	}
	tests := []struct {
		name string
		dts  map[int]int64 // per sha256d block index (0 = first sha256d after genesis)
		ref  []int64
	}{
		{"steady state keeps target", nil, steady(T)},
		{"last solvetime huge clamps at 6T", map[int]int64{N - 1: 100 * T}, steady(6 * T)},
		{"last solvetime negative clamps at -6T", map[int]int64{N - 1: -100 * T}, steady(-6 * T)},
		{"last solvetime 0", map[int]int64{N - 1: 0}, steady(0)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// sha256d needs N+1 blocks after genesis(sha256d): genesis + N more => N+1 blocks.
			ch := algoRun(p, N, tc.dts)
			tip := ch[len(ch)-1]
			got := NextBits(tip, types.AlgoSHA256D, p)
			want := lwmaRef(p, tc.ref, B)
			if tc.name == "steady state keeps target" && got != B {
				t.Fatalf("steady: %08x", got)
			}
			if got != want {
				t.Fatalf("got %08x want %08x", got, want)
			}
		})
	}
}

func TestNextBitsBehaviour(t *testing.T) {
	p := lwmaParams()
	N := p.LWMAWindow
	T := p.TargetSpacingAlgo(1)
	uniform := func(st int64, n int) *BlockIndex {
		var specs []synthBlock
		for i := 0; i < n; i++ {
			specs = append(specs, synthBlock{algo: types.AlgoScrypt, dt: st, bits: B})
		}
		ch := synthChain(p, specs)
		return ch[len(ch)-1]
	}
	target := CompactToBig(B)
	ratio := func(bits uint32) float64 {
		f, _ := new(big.Rat).SetFrac(CompactToBig(bits), target).Float64()
		return f
	}
	// Not enough scrypt blocks yet: powLimit.
	if got := NextBits(uniform(T, N), types.AlgoScrypt, p); got != p.PowLimitBits[1] {
		t.Fatalf("N blocks: %08x", got)
	}
	// N+1 blocks at T: same target.
	if got := NextBits(uniform(T, N+1), types.AlgoScrypt, p); got != B {
		t.Fatalf("steady %08x", got)
	}
	// Twice as fast: target halves (difficulty doubles).
	if r := ratio(NextBits(uniform(T/2, N+1), types.AlgoScrypt, p)); r < 0.49 || r > 0.51 {
		t.Fatalf("fast ratio %f", r)
	}
	// Twice as slow: target doubles.
	if r := ratio(NextBits(uniform(2*T, N+1), types.AlgoScrypt, p)); r < 1.99 || r > 2.01 {
		t.Fatalf("slow ratio %f", r)
	}
	// All solvetimes <= 0: floored at k/10 -> target / 10.
	if r := ratio(NextBits(uniform(0, N+1), types.AlgoScrypt, p)); r < 0.099 || r > 0.101 {
		t.Fatalf("floor ratio %f", r)
	}
	// Other algos are independent: sha256d (only genesis) and kawpow (none) stay at their limits.
	tip := uniform(T/4, N+1)
	if NextBits(tip, types.AlgoSHA256D, p) != p.PowLimitBits[0] || NextBits(tip, types.AlgoKawPow, p) != p.PowLimitBits[2] {
		t.Fatal("per-algo independence")
	}
	// Easier than powLimit: clamped.
	var specs []synthBlock
	for i := 0; i < N+1; i++ {
		specs = append(specs, synthBlock{algo: types.AlgoScrypt, dt: 6 * T})
	}
	ch := synthChain(p, specs)
	if got := NextBits(ch[len(ch)-1], types.AlgoScrypt, p); got != p.PowLimitBits[1] {
		t.Fatalf("clamp %08x", got)
	}
	// Edge cases.
	if NextBits(nil, 0, p) != p.PowLimitBits[0] || NextBits(tip, types.NumAlgos, p) != 0 || NextBits(tip, types.AlgoRandomX, p) != p.PowLimitBits[types.AlgoRandomX] || NextBits(tip, -1, p) != 0 {
		t.Fatal("edge cases")
	}
}
