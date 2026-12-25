package chain_test

import (
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/internal/testutil"
)

// Regression test for Mehmet's report of 2026-12-23: after a bulk-connected branch loses its invalid last block,
// finality must settle on the applied tip, exactly as on a node that only ever saw the valid blocks.

func mutated(b *types.Block) *types.Block {
	cb := *b.Txs[0]
	cb.Outputs = append([]types.TxOut(nil), b.Txs[0].Outputs...)
	cb.Outputs[0].Value++
	return &types.Block{Header: b.Header, Txs: []*types.Tx{&cb}}
}

func TestFinalitySettlesAfterInvalidate(t *testing.T) {
	p := consensus.RegTestParams()
	clk := testutil.NewClock()
	clk.Set(int64(p.Genesis.Header.Time) + 200000)
	victim := testutil.OpenChain(t, t.TempDir(), clk)
	defer victim.Close()
	control := testutil.OpenChain(t, t.TempDir(), clk)
	defer control.Close()

	for h := int64(1); h <= 20; h++ {
		b, _ := buildOn(t, p, victim.Tip(), "common", 0)
		if err := victim.ProcessBlock(b); err != nil {
			t.Fatal(err)
		}
		if err := control.ProcessBlock(b); err != nil {
			t.Fatal(err)
		}
	}
	fork := victim.Tip()
	for h := int64(21); h <= 30; h++ {
		b, _ := buildOn(t, p, victim.Tip(), "honest", 0)
		if err := victim.ProcessBlock(b); err != nil {
			t.Fatal(err)
		}
	}
	var pblocks []*types.Block
	prev := fork
	for h := int64(21); h <= 32; h++ {
		var over int64
		if h == 32 {
			over = consensus.CoinUnit
		}
		b, idx := buildOn(t, p, prev, "pbranch", over)
		pblocks = append(pblocks, b)
		prev = idx
	}
	for _, b := range pblocks[:11] {
		if err := control.ProcessBlock(b); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("control: tip=%d lastFinal=%d", control.Height(), control.LastFinal().Height)

	for _, b := range pblocks[:11] {
		if err := victim.ProcessBlock(mutated(b)); err == nil {
			t.Fatal("mutated body accepted")
		}
	}
	if err := victim.ProcessBlock(pblocks[11]); err != nil {
		t.Fatalf("invalid tip store: %v", err)
	}
	if victim.Height() != 30 {
		t.Fatalf("victim height %d before prefix bodies, want 30", victim.Height())
	}
	var lastErr error
	for _, b := range pblocks[:11] {
		lastErr = victim.ProcessBlock(b)
	}
	t.Logf("victim after bulk activation: tip=%d lastFinal=%d err=%v",
		victim.Height(), victim.LastFinal().Height, lastErr)
	if victim.Height() != 31 || victim.Tip().Hash != pblocks[10].Hash() {
		t.Fatalf("victim tip %d, want P31", victim.Height())
	}
	if victim.LastFinal().Height != 21 || victim.LastFinal().Hash != pblocks[0].Hash() {
		t.Fatalf("victim lastFinal=%d after the invalid tip was dropped, want P21 like the control node", victim.LastFinal().Height)
	}
	if control.LastFinal().Height != 21 || control.LastFinal().Hash != pblocks[0].Hash() {
		t.Fatalf("control lastFinal=%d, want P21", control.LastFinal().Height)
	}

	var rblocks []*types.Block
	prev = fork
	for h := int64(21); h <= 32; h++ {
		b, idx := buildOn(t, p, prev, "rbranch", 0)
		rblocks = append(rblocks, b)
		prev = idx
	}
	if err := control.ProcessBlock(rblocks[0]); err == nil {
		t.Fatal("control accepted fork below final")
	} else {
		t.Logf("control rejects R21: %v", err)
	}
	if err := victim.ProcessBlock(rblocks[0]); err == nil {
		t.Fatal("victim accepted a fork below its final block P21")
	}
	if victim.Tip().Hash != pblocks[10].Hash() {
		t.Fatalf("victim left P31: tip=%d", victim.Height())
	}
}
