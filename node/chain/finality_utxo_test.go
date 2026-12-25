package chain_test

// Regression test for the finality-before-UTXO report (Mehmet, 2026-12-21): a side branch activated in bulk made
// its first block final before the node had validated it against the UTXO set. That block (a coinbase overpay that
// passes sanity and contextual checks) then failed, could not be invalidated (ErrReorgBelowFinal), and honest blocks
// were refused (ErrForkBelowFinal) until a restart. Finality now follows the node's applied tip.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/mining"
)

func algoForHeight(h int64) int {
	if h%2 == 0 {
		return types.AlgoSHA256D
	}
	return types.AlgoGroestl
}

func buildOn(t *testing.T, p *consensus.Params, prev *consensus.BlockIndex, tag string, overpay int64) (*types.Block, *consensus.BlockIndex) {
	t.Helper()
	h := prev.Height + 1
	algo := algoForHeight(h)
	reward := consensus.BlockReward(prev, algo, p)
	cb := consensus.CreateCoinbaseWithDevFund(h, reward, 0, testutil.OpScript,
		consensus.PushData([]byte(fmt.Sprintf("%s-%d", tag, h))), p)
	cb.Outputs[0].Value += overpay
	b := &types.Block{Txs: []*types.Tx{cb}}
	b.Header.Version = mining.BlockVersionBase
	b.Header.SetAlgo(algo)
	b.Header.PrevBlock = prev.Hash
	b.Header.Time = uint32(int64(p.Genesis.Header.Time) + 100000 + h*90)
	b.Header.Bits = consensus.NextBits(prev, algo, p)
	b.Header.MerkleRoot = b.TxMerkleRoot()
	if err := mining.SolveDirect(b, 1<<24); err != nil {
		t.Fatalf("solve h=%d: %v", h, err)
	}
	idx := consensus.NewBlockIndex(b.Header, prev)
	idx.Supply = prev.Supply + reward
	return b, idx
}

func TestFinalityWaitsForUTXOValidation(t *testing.T) {
	p := consensus.RegTestParams()
	clk := testutil.NewClock()
	clk.Set(int64(p.Genesis.Header.Time) + 200000)

	dir := t.TempDir()
	victim := testutil.OpenChain(t, dir, clk)
	var common, honest []*types.Block
	for h := int64(1); h <= 20; h++ {
		b, _ := buildOn(t, p, victim.Tip(), "common", 0)
		if err := victim.ProcessBlock(b); err != nil {
			t.Fatalf("common h=%d: %v", h, err)
		}
		common = append(common, b)
	}
	fork := victim.Tip()
	for h := int64(21); h <= 30; h++ {
		b, _ := buildOn(t, p, victim.Tip(), "honest", 0)
		if err := victim.ProcessBlock(b); err != nil {
			t.Fatalf("honest h=%d: %v", h, err)
		}
		honest = append(honest, b)
	}
	honestTip := victim.Tip()
	lf := victim.LastFinal()
	t.Logf("victim before attack: applied height=%d lastFinal height=%d fork height=%d", victim.Height(), lf.Height, fork.Height)
	if lf.Hash != fork.Hash {
		t.Fatalf("setup: lastFinal h=%d, want fork h=%d", lf.Height, fork.Height)
	}
	h31, _ := buildOn(t, p, honestTip, "honest", 0)

	var attack []*types.Block
	prev := fork
	for h := int64(21); h <= 31; h++ {
		var overpay int64
		if h == 21 {
			overpay = consensus.CoinUnit
		}
		b, idx := buildOn(t, p, prev, "attack", overpay)
		attack = append(attack, b)
		prev = idx
	}
	a1 := attack[0]
	if err := consensus.CheckBlockSanity(a1, p); err != nil {
		t.Fatalf("A1 sanity: %v", err)
	}
	if err := consensus.CheckContextual(a1, fork, p, clk.Now()); err != nil {
		t.Fatalf("A1 contextual: %v", err)
	}
	for i := 0; i < 10; i++ {
		if err := victim.ProcessBlock(attack[i]); err != nil {
			t.Fatalf("side-branch A%d: %v", i+1, err)
		}
	}
	if victim.Height() != 30 {
		t.Fatalf("applied height %d, want 30", victim.Height())
	}
	err := victim.ProcessBlock(attack[10])
	if err == nil || !strings.Contains(err.Error(), "coinbase pays more") {
		t.Fatalf("A11: want the coinbase-value failure, got %v", err)
	}
	lf = victim.LastFinal()
	if lf.Height != 20 || lf.Hash == a1.Hash() {
		t.Fatalf("last final block is h=%d (A1: %v), want the fork h=20", lf.Height, lf.Hash == a1.Hash())
	}
	if !victim.Get(a1.Hash()).IsInvalid() {
		t.Fatal("A1 not invalidated")
	}
	if victim.Tip().Hash != honestTip.Hash {
		t.Fatalf("applied tip h=%d is not the honest tip", victim.Height())
	}
	if victim.BestHeader().Hash != honestTip.Hash {
		t.Fatalf("best header h=%d still on the invalid branch", victim.BestHeader().Height)
	}
	if err := victim.ProcessBlock(h31); err != nil {
		t.Fatalf("honest H31 refused after the attack: %v", err)
	}
	if victim.Height() != 31 {
		t.Fatalf("applied height %d, want 31", victim.Height())
	}

	// Consensus level with applied-tip tracking: connecting the whole attack branch while the applied tip stays at
	// the fork keeps A1 non-final, so Invalidate(A1) succeeds and the honest branch becomes active again.
	cc := consensus.NewTrackedChain(p)
	now := clk.Now()
	connect := func(b *types.Block, applied bool) *consensus.BlockIndex {
		idx, err := cc.AcceptHeader(b.Header, nil, now)
		if err != nil {
			t.Fatalf("consensus accept: %v", err)
		}
		if _, _, err := cc.Connect(idx); err != nil {
			t.Fatalf("consensus connect h=%d: %v", idx.Height, err)
		}
		if applied {
			cc.SetApplied(idx)
		}
		return idx
	}
	var forkIdx, hTip *consensus.BlockIndex
	for _, b := range common {
		forkIdx = connect(b, true)
	}
	for _, b := range honest {
		hTip = connect(b, true)
	}
	var a1Idx *consensus.BlockIndex
	var attackIdx []*consensus.BlockIndex
	for i, b := range attack {
		idx := connect(b, false)
		attackIdx = append(attackIdx, idx)
		if i == 0 {
			a1Idx = idx
		}
	}
	// A valid prefix of a branch whose last block is still unchecked never moves finality: only the applied tip
	// that is also the consensus tip does.
	for _, idx := range attackIdx[:len(attackIdx)-1] {
		cc.SetApplied(idx)
		if lf := cc.LastFinal(); lf == nil || lf.Height != 20 {
			t.Fatalf("tracked consensus: applying the prefix up to h=%d moved the last final block to %v", idx.Height, lf)
		}
	}
	cc.SetApplied(forkIdx) // the node disconnected the honest blocks and failed on A1
	if lf := cc.LastFinal(); lf == nil || lf.Height != 20 {
		t.Fatalf("tracked consensus: last final %v, want h=20", lf)
	}
	if _, _, err := cc.Invalidate(a1Idx); err != nil {
		t.Fatalf("tracked consensus: Invalidate(A1): %v", err)
	}
	if cc.Tip() != hTip {
		t.Fatalf("tracked consensus: tip h=%d is not the honest tip", cc.Tip().Height)
	}
	if _, err := cc.AcceptHeader(h31.Header, nil, now); err != nil {
		t.Fatalf("tracked consensus: AcceptHeader(H31): %v", err)
	}

	// Restart keeps the honest chain.
	if err := victim.Close(); err != nil {
		t.Fatal(err)
	}
	victim = testutil.OpenChain(t, dir, clk)
	defer victim.Close()
	if victim.Height() != 31 || victim.LastFinal().Height < 20 {
		t.Fatalf("after restart: height %d, last final %d", victim.Height(), victim.LastFinal().Height)
	}
}
