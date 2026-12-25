package consensus

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

// TestNextBitsLWMAProperty: for random solvetimes (fast, slow, zero, negative, extreme) NextBits always matches the
// reference LWMA formula, never returns an easier target than powLimit, never returns 0, and moves the target by a
// bounded factor (at most 6x easier because solvetimes clamp at 6T; at most 10x harder because the sum floors at k/10).
func TestNextBitsLWMAProperty(t *testing.T) {
	p := lwmaParams()
	N := p.LWMAWindow
	T := p.TargetSpacingAlgo(1)
	r := rand.New(rand.NewSource(5000))
	base := CompactToBig(B)
	for trial := 0; trial < 400; trial++ {
		dts := map[int]int64{}
		ref := make([]int64, N)
		mode := trial % 4
		for i := 0; i < N; i++ {
			var v int64
			switch mode {
			case 0: // random around T
				v = 1 + r.Int63n(3*T)
			case 1: // hashrate spike: very fast blocks
				v = r.Int63n(T/4 + 1)
			case 2: // hashrate drop: very slow blocks, some past the clamp
				v = T + r.Int63n(10*T)
			default: // timestamp noise incl. negative solvetimes
				v = r.Int63n(16*T) - 7*T
			}
			dts[i] = v
			ref[i] = v
		}
		ch := algoRun(p, N, dts)
		got := NextBits(ch[len(ch)-1], types.AlgoSHA256D, p)
		if got == 0 {
			t.Fatalf("trial %d: zero bits", trial)
		}
		if want := lwmaRef(p, ref, B); got != want {
			t.Fatalf("trial %d mode %d: got %08x want %08x", trial, mode, got, want)
		}
		tg := CompactToBig(got)
		if tg.Cmp(p.PowLimit[0]) > 0 {
			t.Fatalf("trial %d: target above powLimit", trial)
		}
		hi := new(big.Int).Mul(base, big.NewInt(6))
		lo := new(big.Int).Div(base, big.NewInt(11))
		if tg.Cmp(hi) > 0 || tg.Cmp(lo) < 0 {
			t.Fatalf("trial %d mode %d: target moved out of [base/10, 6*base]: %08x", trial, mode, got)
		}
	}
}
