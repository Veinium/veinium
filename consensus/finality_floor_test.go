package consensus

import (
	"math/big"
	"testing"
)

// A chain below the start height or below the minimum weight has no final block, so a heavier chain can still
// replace it from genesis; once the floor is passed finality works as before.
func TestFinalityFloor(t *testing.T) {
	t.Run("start height", func(t *testing.T) {
		m := newTestMiner(t)
		m.p.FinalityStartHeight = 20
		m.extend(m.c.Tip(), rr(15, 1)...)
		if lf := m.c.LastFinal(); lf != nil {
			t.Fatalf("final block at height %d below the start height", lf.Height)
		}
		// A branch from genesis is accepted (no ErrForkBelowFinal) and wins once it is heavier.
		side := &testMiner{t: t, p: m.p, c: m.c, salt: "side"}
		prev := m.c.Genesis()
		for _, a := range rr(17, 0) {
			x, _, _, err := side.add(side.nextBlock(prev, a, false))
			if err != nil {
				t.Fatalf("side branch refused below the floor: %v", err)
			}
			prev = x
		}
		if m.c.Tip() != prev {
			t.Fatalf("the heavier branch did not win below the floor (tip height %d)", m.c.Tip().Height)
		}
		ext := side.extend(prev, rr(5, 1)...) // heights 18..22: the tip passes the start height
		lf := m.c.LastFinal()
		if lf == nil || lf.Height < 1 || m.c.Tip() != ext[len(ext)-1] {
			t.Fatalf("no final block above the start height: %v", lf)
		}
	})
	t.Run("minimum weight", func(t *testing.T) {
		m := newTestMiner(t)
		m.p.FinalityMinWeight = new(big.Int).Lsh(big.NewInt(1), 250) // unreachable
		main := m.extend(m.c.Tip(), rr(15, 1)...)
		if lf := m.c.LastFinal(); lf != nil {
			t.Fatalf("final block at height %d on a chain lighter than the minimum weight", lf.Height)
		}
		m.p.FinalityMinWeight = new(big.Int).Set(main[len(main)-1].Weight) // exactly reached
		if lf := LastFinal(m.c.Tip(), m.p); lf == nil || lf.Height != 5 {
			t.Fatalf("at the minimum weight: last final %v, want height 5", lf)
		}
	})
}
