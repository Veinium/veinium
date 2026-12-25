package consensus

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

// ---- weight

func TestIntRoot(t *testing.T) {
	for _, tc := range []struct{ x, n, want int64 }{
		{0, 3, 0}, {1, 3, 1}, {7, 3, 1}, {8, 3, 2}, {26, 3, 2}, {27, 3, 3}, {1000, 3, 10}, {999, 3, 9},
		{15, 2, 3}, {16, 2, 4}, {5, 1, 5},
	} {
		if got := IntRoot(big.NewInt(tc.x), int(tc.n)); got.Int64() != tc.want {
			t.Errorf("root%d(%d)=%v want %d", tc.n, tc.x, got, tc.want)
		}
	}
	r := rand.New(rand.NewSource(5))
	for i := 0; i < 300; i++ {
		b := make([]byte, 1+r.Intn(96))
		r.Read(b)
		x := new(big.Int).SetBytes(b)
		root := IntRoot(x, 3)
		lo := new(big.Int).Exp(root, big.NewInt(3), nil)
		hi := new(big.Int).Exp(new(big.Int).Add(root, bigOne), big.NewInt(3), nil)
		if lo.Cmp(x) > 0 || hi.Cmp(x) <= 0 {
			t.Fatalf("cbrt(%x)=%x", x, root)
		}
	}
}

func TestBlockWeight(t *testing.T) {
	p := RegTestParams()
	g := NewBlockIndex(p.Genesis.Header, nil)
	h := types.Header{Bits: p.PowLimitBits[1]}
	h.SetAlgo(types.AlgoScrypt)
	if w := BlockWeight(g, &h, p); w.Int64() != 2 {
		t.Fatalf("regtest weight %v", w)
	}
	// A block 8x harder than the other algos' current difficulty only gets 8^(1/3) = 2x the weight with 3 algos.
	mp := RegTestParams()
	mp.setPowLimits(sameBits(0x1d00ffff))
	mp.setActivation(mask3)
	easy := types.Header{Bits: 0x1d00ffff}
	hard := types.Header{Bits: BigToCompact(new(big.Int).Rsh(CompactToBig(0x1d00ffff), 3))}
	we, wh := BlockWeight(nil, &easy, mp), BlockWeight(nil, &hard, mp)
	if we.Cmp(Work(0x1d00ffff)) != 0 {
		t.Fatalf("equal difficulties: weight %v != work %v", we, Work(0x1d00ffff))
	}
	ratio, _ := new(big.Rat).SetFrac(wh, we).Float64()
	if ratio < 1.99 || ratio > 2.01 {
		t.Fatalf("8x work -> %f weight", ratio)
	}
	// Exact geometric mean.
	want := IntRoot(new(big.Int).Mul(new(big.Int).Mul(Work(hard.Bits), Work(0x1d00ffff)), Work(0x1d00ffff)), 3)
	if wh.Cmp(want) != 0 {
		t.Fatal("geometric mean")
	}
	// Invalid bits: zero weight.
	bad := types.Header{Bits: 0}
	if BlockWeight(nil, &bad, mp).Sign() != 0 {
		t.Fatal("invalid bits")
	}
}

// ---- finality

// bruteFinal is the literal SPEC §7 definition.
func bruteFinal(idx, tip *BlockIndex, p *Params) bool {
	if tip.Ancestor(idx.Height) != idx || tip.Height-idx.Height < int64(p.FinalityDepth) {
		return false
	}
	var fam [numFamilies]int
	for x := tip; x != idx; x = x.Parent {
		fam[types.AlgoFamily(x.Algo)]++
	}
	n := 0
	for _, c := range fam {
		if c >= p.FinalityPerFamily {
			n++
		}
	}
	return n >= p.FinalityFamilies
}

func algoSpecs(algos ...int) []synthBlock {
	var s []synthBlock
	for _, a := range algos {
		s = append(s, synthBlock{algo: a, dt: 60})
	}
	return s
}

func TestFinalityCases(t *testing.T) {
	p := RegTestParams()
	S, C, K := types.AlgoSHA256D, types.AlgoScrypt, types.AlgoKawPow
	tests := []struct {
		name  string
		algos []int
		at    int64 // height checked
		final bool
	}{
		{"asic only never final", []int{S, C, S, C, S, C, S, C, S, C, S, C, S, C}, 1, false},
		{"depth 10, 2 ASIC + 2 GPU", []int{S, K, S, K, C, C, C, S, C, S}, 0, true},
		{"depth 9 not final", []int{S, K, S, K, C, C, C, S, C}, 0, false},
		{"one GPU block only", []int{S, K, S, C, C, C, S, C, S, C, S}, 0, false},
		{"GPU blocks below idx do not count", []int{K, K, S, S, C, C, S, C, S, C, S, C}, 2, false},
		{"exactly 2 GPU above", []int{K, K, S, S, C, C, S, C, S, C, S, C}, 0, true},
		{"gpu only is one family", []int{K, K, K, K, K, K, K, K, K, K, K}, 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ch := synthChain(p, algoSpecs(tc.algos...))
			tip := ch[len(ch)-1]
			if got := IsFinal(ch[tc.at], tip, p); got != tc.final {
				t.Fatalf("IsFinal=%v want %v", got, tc.final)
			}
			if bruteFinal(ch[tc.at], tip, p) != tc.final {
				t.Fatal("test case disagrees with the literal definition")
			}
		})
	}
	// Not an ancestor -> false.
	a := synthChain(p, algoSpecs(S, K, S, K, C, C, C, S, C, S, S))
	b := synthChain(p, algoSpecs(C, C))
	if IsFinal(b[2], a[len(a)-1], p) || IsFinal(nil, a[1], p) || LastFinal(nil, p) != nil {
		t.Fatal("non-ancestor / nil")
	}
}

func TestFinalityMatchesDefinitionRandom(t *testing.T) {
	r := rand.New(rand.NewSource(11))
	variants := []func(*Params){
		func(p *Params) {},
		func(p *Params) { p.FinalityDepth, p.FinalityPerFamily, p.FinalityFamilies = 3, 1, 1 },
		func(p *Params) { p.FinalityDepth, p.FinalityPerFamily, p.FinalityFamilies = 5, 3, 2 },
		func(p *Params) { p.FinalityDepth, p.FinalityPerFamily, p.FinalityFamilies = 0, 0, 0 },
	}
	for vi, v := range variants {
		p := RegTestParams()
		v(p)
		for trial := 0; trial < 60; trial++ {
			n := 1 + r.Intn(50)
			algos := make([]int, n)
			for i := range algos {
				// bias towards ASIC to make finality non-trivial
				if r.Intn(5) == 0 {
					algos[i] = types.AlgoKawPow
				} else {
					algos[i] = r.Intn(2)
				}
			}
			ch := synthChain(p, algoSpecs(algos...))
			tip := ch[len(ch)-1]
			var wantLF *BlockIndex
			for _, x := range ch {
				got := IsFinal(x, tip, p)
				if want := bruteFinal(x, tip, p); got != want {
					t.Fatalf("variant %d trial %d height %d: IsFinal=%v brute=%v", vi, trial, x.Height, got, want)
				}
				if got {
					wantLF = x
				}
			}
			if LastFinal(tip, p) != wantLF {
				t.Fatalf("variant %d: LastFinal mismatch", vi)
			}
		}
	}
}

func TestAncestorSkipList(t *testing.T) {
	p := RegTestParams()
	var specs []synthBlock
	for i := 0; i < 1000; i++ {
		specs = append(specs, synthBlock{algo: i % 3, dt: 60})
	}
	ch := synthChain(p, specs)
	tip := ch[len(ch)-1]
	for _, h := range []int64{0, 1, 2, 3, 255, 256, 511, 512, 513, 999, 1000} {
		if tip.Ancestor(h) != ch[h] {
			t.Fatalf("ancestor %d", h)
		}
	}
	if tip.Ancestor(1001) != nil || tip.Ancestor(-1) != nil {
		t.Fatal("out of range")
	}
	if findFork(ch[500], ch[800]) != ch[500] {
		t.Fatal("findFork")
	}
	// MTP of 11 increasing times = 6th newest.
	if ch[20].MedianTimePast() != int64(ch[15].Header.Time) {
		t.Fatal("MTP")
	}
	// Per-algo shortcut equals a linear walk.
	for _, x := range []*BlockIndex{ch[0], ch[1], ch[2], ch[500]} {
		for a := 0; a < 3; a++ {
			var want *BlockIndex
			for y := x; y != nil; y = y.Parent {
				if y.Algo == a {
					want = y
					break
				}
			}
			if x.LastOfAlgo(a) != want {
				t.Fatal("LastOfAlgo")
			}
		}
	}
}

func sameBits(b uint32) (out [types.NumAlgos]uint32) {
	for i := range out {
		out[i] = b
	}
	return
}
