package p2p_test

import (
	"testing"
	"time"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/p2p"
)

// A peer offering a second unknown RandomX seed key within an hour gets +50 and its unknown-key blocks are ignored
// (no RandomX work) for an hour; a cached key still goes through.
func TestRandomXUnknownKeysPerPeer(t *testing.T) {
	fake := testutil.InstallFakeRandomX(t)
	clk := testutil.NewClock()
	a := newNode(t, clk)
	mine(t, a, clk, 10, testutil.OpScript)
	p := a.Params
	fork := a.Chain.AtHeight(9) // side branch competing with the tip
	key := func(s string) types.Hash { return types.DoubleSHA256([]byte("p2p-rx-" + s)) }
	blk := func(k string, off uint32) *types.Block {
		return testutil.RandomXBlock(t, p, fork, testutil.RandomXSpec{Seed: key(k), MoneroHeight: 3_000_000, TimeOffset: off})
	}
	b1, b2, b3, b1bis := blk("A", 0), blk("B", 1), blk("C", 2), blk("A", 3)

	conn := rawPeer(t, a)
	send := func(b *types.Block) {
		if err := p2p.WriteMessage(conn, p.Magic, "block", b.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	score := func() int32 {
		ps := a.P2P.Peers()
		if len(ps) != 1 {
			t.Fatalf("%d peers", len(ps))
		}
		return ps[0].Info().BanScore
	}
	send(b1)
	testutil.Eventually(t, 10*time.Second, "first unknown key processed", func() bool { return a.Chain.HaveBlock(b1.Hash()) != nil })
	if score() != 0 || fake.CacheBuilds() != 1 {
		t.Fatalf("first key: score %d builds %d", score(), fake.CacheBuilds())
	}
	send(b2)
	testutil.Eventually(t, 10*time.Second, "+50 for a second unknown key", func() bool { return score() == p2p.RandomXKeyScore })
	send(b3) // muted: ignored, no extra score
	send(b1bis)
	testutil.Eventually(t, 10*time.Second, "cached key accepted", func() bool { return a.Chain.HaveBlock(b1bis.Hash()) != nil })
	if a.Chain.Get(b2.Hash()) != nil || a.Chain.Get(b3.Hash()) != nil {
		t.Fatal("unknown-key blocks from a muted peer were processed")
	}
	if fake.CacheBuilds() != 1 || score() != p2p.RandomXKeyScore {
		t.Fatalf("builds %d score %d", fake.CacheBuilds(), score())
	}
	if st := a.Chain.RandomXStats(); st.CacheBuilds != 1 || st.SideBranchBuilds != 1 {
		t.Fatalf("stats %+v", st)
	}
}
