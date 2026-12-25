package chain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
)

// junkOrphan is a block on an unknown parent with an output script of pad bytes (no PoW: orphans are not checked).
func junkOrphan(i int, pad int) *types.Block {
	cb := consensus.CreateCoinbase(1, 0, make([]byte, pad), []byte{byte(i), byte(i >> 8), byte(i >> 16)})
	b := &types.Block{Txs: []*types.Tx{cb}}
	b.Header = types.Header{Version: 1, PrevBlock: types.DoubleSHA256([]byte{byte(i), byte(i >> 8), 0xee}),
		MerkleRoot: b.TxMerkleRoot(), Time: 1, Bits: 0x207fffff, Nonce: uint32(i)}
	return b
}

// Orphan flood: the pool stays within its count and byte bounds, parents' bookkeeping does not leak, and blocks
// larger than MaxBlockSize are refused outright.
func TestOrphanFloodBounded(t *testing.T) {
	clk := testutil.NewClock()
	c := testutil.OpenChain(t, t.TempDir(), clk)
	defer c.Close()
	testutil.MineN(t, c, nil, clk, 3, testutil.OpScript)

	start := time.Now()
	for i := 0; i < 5000; i++ {
		if err := c.ProcessBlock(junkOrphan(i, 100)); !errors.Is(err, chain.ErrOrphan) {
			t.Fatalf("orphan %d: %v", i, err)
		}
	}
	n, bytes, parents := c.OrphanStats()
	t.Logf("5000 small orphans in %v: pool %d blocks, %d bytes, %d parents", time.Since(start), n, bytes, parents)
	if n != 256 || parents != 256 {
		t.Fatalf("count bound: %d orphans, %d parents", n, parents)
	}
	// Big orphans (1 MB each): the byte bound (32 MiB) applies before the count bound.
	for i := 0; i < 60; i++ {
		c.ProcessBlock(junkOrphan(100000+i, 1<<20))
	}
	n, bytes, parents = c.OrphanStats()
	t.Logf("after 60 x 1 MB orphans: %d blocks, %d bytes, %d parents", n, bytes, parents)
	if bytes > 32<<20 || n > 256 || parents != n {
		t.Fatalf("byte bound: %d orphans, %d bytes, %d parents", n, bytes, parents)
	}
	// Oversized orphan: refused with a full ban score, not stored.
	big := junkOrphan(999999, consensus.MaxBlockSize)
	if err := c.ProcessBlock(big); chain.BanScore(err) != 100 || c.IsOrphan(big.Hash()) {
		t.Fatalf("oversized orphan: %v", err)
	}

	// Duplicate flood: a known block is refused cheaply every time.
	tipBlock, _ := c.GetBlock(c.Tip().Hash)
	start = time.Now()
	for i := 0; i < 2000; i++ {
		if err := c.ProcessBlock(tipBlock); !errors.Is(err, chain.ErrDuplicate) {
			t.Fatalf("duplicate: %v", err)
		}
	}
	d := time.Since(start)
	t.Logf("2000 duplicate blocks rejected in %v (%v each)", d, d/2000)
	if d > 5*time.Second {
		t.Fatalf("duplicate rejection too slow: %v", d)
	}
}
