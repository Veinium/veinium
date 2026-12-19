package consensus

import (
	"errors"
	"math/big"
	"testing"
	"vein/pow"

	"vein/core/types"
)

func TestChainBasics(t *testing.T) {
	m := newTestMiner(t)
	g := m.c.Tip()
	if g.Hash != m.p.GenesisHash || m.c.Height() != 0 || !g.HaveData() {
		t.Fatal("genesis")
	}
	idx := m.extend(g, rr(12, 1)...)
	tip := m.c.Tip()
	if tip != idx[11] || m.c.Height() != 12 || m.c.BestHeader() != tip {
		t.Fatal("tip")
	}
	sum := new(big.Int).Set(g.Weight)
	for h := int64(1); h <= 12; h++ {
		x := m.c.AtHeight(h)
		if x != idx[h-1] || m.c.Get(x.Hash) != x || !m.c.Contains(x) || x.Height != h {
			t.Fatalf("height %d", h)
		}
		if x.OwnWeight.Cmp(BlockWeight(x.Parent, &x.Header, m.p)) != 0 {
			t.Fatal("own weight")
		}
		sum.Add(sum, x.OwnWeight)
		if x.Algo == types.AlgoKawPow && (!x.HasAuxPow || x.ParentHeight != 1000+h || x.ParentTag != tag("Pkawpow")) {
			t.Fatalf("aux info %d %v", x.ParentHeight, x.ParentTag)
		}
	}
	if tip.Weight.Cmp(sum) != 0 {
		t.Fatal("cumulative weight")
	}
	if m.c.AtHeight(13) != nil || m.c.AtHeight(-1) != nil || m.c.Get(h32("nope")) != nil {
		t.Fatal("lookups")
	}
	// Duplicate header returns the same index.
	again, err := m.c.AcceptHeader(tip.Header, nil, farFuture)
	if err != nil || again != tip {
		t.Fatal("duplicate")
	}
	// Locator.
	loc := m.c.Locator()
	if loc[0] != tip.Hash || loc[len(loc)-1] != g.Hash {
		t.Fatal("locator ends")
	}
	if m.c.FindLocatorFork([]types.Hash{h32("x"), idx[4].Hash}) != idx[4] || m.c.FindLocatorFork(nil) != g {
		t.Fatal("locator fork")
	}
}

func TestChainReorg(t *testing.T) {
	m := newTestMiner(t)
	main := m.extend(m.c.Tip(), rr(8, 1)...)
	oldTip := main[7]
	fork := main[3] // height 4
	side := &testMiner{t: t, p: m.p, c: m.c, salt: "side"}

	// Same length branch: equal weight, no switch (first seen wins).
	var sideIdx []*BlockIndex
	prev := fork
	for i, a := range rr(4, 2) { // heights 5..8
		b := side.nextBlock(prev, a, false)
		x, d, c, err := side.add(b)
		if err != nil || len(d) != 0 || len(c) != 0 {
			t.Fatalf("side %d: %v %d %d", i, err, len(d), len(c))
		}
		sideIdx = append(sideIdx, x)
		prev = x
	}
	if m.c.Tip() != oldTip || sideIdx[3].Weight.Cmp(oldTip.Weight) != 0 {
		t.Fatal("equal weight must not reorg")
	}
	// One more block: heavier -> reorg.
	b := side.nextBlock(prev, (rr(5, 2))[4], false)
	x, disc, conn, err := side.add(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.c.Tip() != x || m.c.Height() != 9 {
		t.Fatal("tip after reorg")
	}
	if len(disc) != 4 || disc[0] != oldTip || disc[3] != main[4] {
		t.Fatalf("disconnected %v", heights(disc))
	}
	if len(conn) != 5 || conn[0] != sideIdx[0] || conn[4] != x {
		t.Fatalf("connected %v", heights(conn))
	}
	for h := int64(5); h <= 9; h++ {
		if m.c.AtHeight(h) != conn[h-5] {
			t.Fatal("main chain array")
		}
	}
	if m.c.Contains(oldTip) || !m.c.Contains(fork) {
		t.Fatal("contains")
	}
}

func heights(xs []*BlockIndex) []int64 {
	var out []int64
	for _, x := range xs {
		out = append(out, x.Height)
	}
	return out
}

func TestChainRefusesReorgBelowFinal(t *testing.T) {
	m := newTestMiner(t)
	main := m.extend(m.c.Tip(), rr(15, 1)...)
	tip := m.c.Tip()
	lf := m.c.LastFinal()
	// heights 1..15 = scrypt,kawpow,sha256d,...: final height = min(11-1, 15-10) = 5.
	if lf == nil || lf.Height != 5 || !m.c.IsFinal(main[4]) || m.c.IsFinal(main[5]) {
		t.Fatalf("last final %v", lf)
	}
	if LastFinal(tip, m.p) != lf || !IsFinal(main[0], tip, m.p) {
		t.Fatal("LastFinal function")
	}

	// A heavier branch forking at genesis would disconnect final blocks: refused.
	side := &testMiner{t: t, p: m.p, c: m.c, salt: "attacker"}
	prev := m.c.Genesis()
	refused := false
	for _, a := range rr(20, 1) {
		x, d, c, err := side.add(side.nextBlock(prev, a, false))
		if errors.Is(err, ErrReorgBelowFinal) {
			refused = true
		} else if err != nil {
			t.Fatal(err)
		}
		if len(d) != 0 || len(c) != 0 {
			t.Fatal("must not report a reorg")
		}
		prev = x
	}
	if !refused || m.c.Tip() != tip {
		t.Fatalf("reorg below final not refused (tip %d)", m.c.Tip().Height)
	}
	if prev.Weight.Cmp(tip.Weight) <= 0 {
		t.Fatal("attacker branch should be heavier")
	}
	// Forking exactly AT the final block keeps it: allowed when heavier.
	honest := &testMiner{t: t, p: m.p, c: m.c, salt: "honest"}
	prev = lf
	var lastD, lastC []*BlockIndex
	for _, a := range rr(11, 0) { // heights 6..16
		x, d, c, err := honest.add(honest.nextBlock(prev, a, false))
		if err != nil {
			t.Fatal(err)
		}
		if len(c) > 0 {
			lastD, lastC = d, c
		}
		prev = x
	}
	if m.c.Tip() != prev || len(lastD) != 10 || lastD[9] != main[5] || lastC[0].Height != 6 {
		t.Fatalf("reorg at the final block: tip %d disc %v conn %v", m.c.Tip().Height, heights(lastD), heights(lastC))
	}
}

func TestChainOrphansAndOutOfOrderData(t *testing.T) {
	m := newTestMiner(t)
	g := m.c.Genesis()
	b1 := m.nextBlock(g, types.AlgoScrypt, false)
	i1tmp := NewBlockIndex(b1.Header, g)
	i1tmp.Weight, i1tmp.Supply = big.NewInt(0), 0
	b2 := m.nextBlock(i1tmp, types.AlgoKawPow, false)
	if _, err := m.c.AcceptHeader(b2.Header, b2.AuxPow, farFuture); !errors.Is(err, ErrOrphan) {
		t.Fatalf("orphan: %v", err)
	}
	if m.c.OrphanCount() != 1 {
		t.Fatal("orphan count")
	}
	i1, err := m.c.AcceptHeader(b1.Header, nil, farFuture)
	if err != nil {
		t.Fatal(err)
	}
	i2 := m.c.Get(b2.Hash())
	if i2 == nil || i2.Parent != i1 || m.c.OrphanCount() != 0 || m.c.BestHeader() != i2 {
		t.Fatal("orphan not connected after parent")
	}
	// Data for the child first: nothing happens.
	if d, c, err := m.c.Connect(i2); err != nil || len(d)+len(c) != 0 || m.c.Tip() != g {
		t.Fatal("child data before parent")
	}
	d, c, err := m.c.Connect(i1)
	if err != nil || len(d) != 0 || len(c) != 2 || c[0] != i1 || c[1] != i2 || m.c.Tip() != i2 {
		t.Fatalf("out of order connect: %v %v", heights(c), err)
	}
	if _, _, err := m.c.Connect(&BlockIndex{}); !errors.Is(err, ErrUnknownBlock) {
		t.Fatal("unknown")
	}
	// Orphan pool bound.
	for i := 0; i < MaxOrphanHeaders+10; i++ {
		h := types.Header{PrevBlock: h32("missing"), Nonce: uint32(i)}
		m.c.AcceptHeader(h, nil, farFuture)
	}
	if m.c.OrphanCount() != MaxOrphanHeaders {
		t.Fatalf("orphan pool %d", m.c.OrphanCount())
	}
}

func TestChainRejectsBadHeaders(t *testing.T) {
	m := newTestMiner(t)
	tip := m.extend(m.c.Tip(), types.AlgoScrypt, types.AlgoKawPow)[1]
	// Bad pow.
	b := m.nextBlock(tip, types.AlgoSHA256D, false)
	h := b.Header
	for CheckHeaderPow(&h, nil, m.p) == nil {
		h.Nonce++
	}
	if _, err := m.c.AcceptHeader(h, nil, farFuture); !errors.Is(err, ErrHighHash) {
		t.Fatalf("bad pow: %v", err)
	}
	// Future time.
	if _, err := m.c.AcceptHeader(b.Header, nil, int64(b.Header.Time)-121); !errors.Is(err, ErrTimeTooNew) {
		t.Fatalf("future: %v", err)
	}
	// Kawpow parent epoch above pow.KawPowMaxEpoch (the multi-parent rule accepts far epochs of other KawPow coins,
	// see TestKawPowMultiParentEpochs, but never an epoch above the bound).
	far := &testMiner{t: t, p: m.p, c: m.c, salt: "far", auxOpt: func(s *auxSpec) { s.parentHeight = uint32(pow.KawPowMaxEpoch+1) * KawPowEpochLength }}
	kb := far.nextBlock(m.c.Tip(), types.AlgoKawPow, false)
	if _, err := m.c.AcceptHeader(kb.Header, kb.AuxPow, farFuture); !errors.Is(err, ErrAuxKawPowEpoch) {
		t.Fatalf("epoch window: %v", err)
	}
	if _, _, _, err := far.add(kb); !errors.Is(err, ErrAuxKawPowEpoch) {
		t.Fatalf("CheckContextual epoch window: %v", err)
	}
	// Bad aux on an aux header.
	ab := m.nextBlock(m.c.Tip(), types.AlgoScrypt, true)
	ab.AuxPow.CoinbaseBranch[0][0] ^= 1
	if _, err := m.c.AcceptHeader(ab.Header, ab.AuxPow, farFuture); !errors.Is(err, ErrAuxParentMerkle) {
		t.Fatalf("bad aux: %v", err)
	}
	if m.c.Tip() != tip {
		t.Fatal("tip moved")
	}
}

func TestChainInvalidate(t *testing.T) {
	m := newTestMiner(t)
	main := m.extend(m.c.Tip(), rr(6, 1)...)
	side := &testMiner{t: t, p: m.p, c: m.c, salt: "alt"}
	alt := side.extend(main[1], rr(3, 0)...) // heights 3..5, lighter than main (6)
	if m.c.Tip() != main[5] {
		t.Fatal("setup")
	}
	// Node finds main[3] (height 4) invalid: tip rewinds to height 3, then the alt branch (height 5) wins.
	d, c, err := m.c.Invalidate(main[3])
	if err != nil {
		t.Fatal(err)
	}
	if m.c.Tip() != alt[2] {
		t.Fatalf("tip %d", m.c.Tip().Height)
	}
	if got := heights(d); len(got) != 4 || got[0] != 6 || d[2] != main[3] || d[3] != main[2] {
		t.Fatalf("disconnected %v", got)
	}
	if len(c) != 3 || c[0] != alt[0] {
		t.Fatalf("connected %v", heights(c))
	}
	if !main[5].IsInvalid() || !main[3].IsInvalid() || main[2].IsInvalid() {
		t.Fatal("invalid flags")
	}
	if _, err := m.c.AcceptHeader(m.nextBlock(main[5], 0, false).Header, nil, farFuture); !errors.Is(err, ErrInvalidBlock) {
		t.Fatalf("child of invalid: %v", err)
	}
	if _, _, err := m.c.Connect(main[4]); !errors.Is(err, ErrInvalidBlock) {
		t.Fatal("connect invalid")
	}
	if _, _, err := m.c.Invalidate(m.c.Genesis()); !errors.Is(err, ErrReorgBelowFinal) {
		t.Fatal("genesis")
	}
	if m.c.BestHeader().IsInvalid() {
		t.Fatal("best header invalid")
	}
}

func TestChainInvalidateFinalRefusedAndSticky(t *testing.T) {
	m := newTestMiner(t)
	main := m.extend(m.c.Tip(), rr(15, 1)...)
	lf := m.c.LastFinal()
	if _, _, err := m.c.Invalidate(main[lf.Height-1]); !errors.Is(err, ErrReorgBelowFinal) {
		t.Fatal("invalidate final")
	}
	// Invalidate the top blocks: the tip rewinds, finality computed on the shorter chain would be lower, but the
	// sticky final point stays.
	if _, _, err := m.c.Invalidate(main[7]); err != nil {
		t.Fatal(err)
	}
	if m.c.Tip() != main[6] || m.c.LastFinal() != lf || LastFinal(main[6], m.p) == lf {
		t.Fatalf("sticky finality: %v", m.c.LastFinal().Height)
	}
	side := &testMiner{t: t, p: m.p, c: m.c, salt: "s2"}
	prev := main[lf.Height-2]
	refused := false
	for _, a := range rr(14, 0) {
		x, _, _, err := side.add(side.nextBlock(prev, a, false))
		if errors.Is(err, ErrReorgBelowFinal) {
			refused = true
		}
		prev = x
	}
	if !refused || m.c.Tip() != main[6] {
		t.Fatal("reorg below sticky final")
	}
}

func TestAcceptStoredHeaderRebuild(t *testing.T) {
	m := newTestMiner(t)
	m.extend(m.c.Tip(), rr(10, 1)...)
	c2 := NewChain(m.p)
	for h := int64(1); h <= m.c.Height(); h++ {
		x := m.c.AtHeight(h)
		var aux *types.AuxPow
		idx, err := c2.AcceptStoredHeader(x.Header, aux)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := c2.Connect(idx); err != nil {
			t.Fatal(err)
		}
	}
	if c2.Tip().Hash != m.c.Tip().Hash || c2.Tip().Weight.Cmp(m.c.Tip().Weight) != 0 || c2.Tip().Supply != m.c.Tip().Supply {
		t.Fatal("rebuild mismatch")
	}
}
