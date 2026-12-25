package consensus

import (
	"math/big"

	"github.com/Veinium/veinium/core/types"
)

// NextBits returns the required bits for a block of algo on top of prev (SPEC §4): LWMA-1 (zawy12) over the last
// N blocks of that algo, using the timestamps of the last N+1 blocks of that algo. Solvetimes are clamped to
// [-6*Ta, 6*Ta] with Ta = TargetSpacingAlgo(height) = TargetSpacing * NumEnabled(height) for the candidate height;
// the weighted solvetime sum is floored at k/10 (zawy's guard against a non-positive sum). Until the algo has N+1
// blocks, and whenever the result is easier, powLimit applies. An algo that is not enabled at the candidate height
// gets its powLimit bits (its blocks are rejected by CheckHeaderContextual anyway).
func NextBits(prev *BlockIndex, algo int, p *Params) uint32 {
	if !types.ValidAlgo(algo) {
		return 0
	}
	height := int64(0)
	if prev != nil {
		height = prev.Height + 1
	}
	limitBits := p.PowLimitBits[algo]
	N := p.LWMAWindow
	if prev == nil || N <= 0 || !p.AlgoEnabled(algo, height) {
		return limitBits
	}
	blocks := make([]*BlockIndex, 0, N+1) // newest first
	for x := prev.LastOfAlgo(algo); x != nil && len(blocks) < N+1; x = x.prevSameAlgo() {
		blocks = append(blocks, x)
	}
	if len(blocks) < N+1 {
		// Fast start: with FastStartLWMA the window grows with the chain (at least FastStartMinBlocks blocks of
		// the algo), so difficulty leaves the floor after a few blocks instead of 45.
		if !p.FastStartLWMA || len(blocks) < FastStartMinBlocks+1 {
			return limitBits
		}
		N = len(blocks) - 1
	}
	T := p.TargetSpacingAlgo(height)
	var t int64
	sumTarget := new(big.Int)
	for i := 1; i <= N; i++ { // i = 1 oldest solvetime, weight i
		cur, prv := blocks[N-i], blocks[N-i+1]
		st := int64(cur.Header.Time) - int64(prv.Header.Time)
		st = max(-6*T, min(6*T, st))
		t += int64(i) * st
		sumTarget.Add(sumTarget, CompactToBig(cur.Header.Bits))
	}
	k := int64(N) * int64(N+1) / 2 * T
	if t < k/10 {
		t = k / 10
	}
	// next = avgTarget * t / k = sumTarget * t / (N * k)
	next := new(big.Int).Mul(sumTarget, big.NewInt(t))
	next.Div(next, new(big.Int).Mul(big.NewInt(int64(N)), big.NewInt(k)))
	if next.Sign() <= 0 || next.Cmp(p.PowLimit[algo]) > 0 {
		return limitBits
	}
	return BigToCompact(next)
}
