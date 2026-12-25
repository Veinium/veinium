package p2p_test

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/p2p"
)

// drain keeps reading what the node sends to a raw peer, so the node never sees it as a peer that stopped reading.
func drain(conn net.Conn, magic [4]byte) {
	go func() {
		for {
			if _, err := p2p.ReadMessage(conn, magic); err != nil {
				return
			}
		}
	}()
}

func sendBlocks(t *testing.T, conn net.Conn, magic [4]byte, bs []*types.Block) {
	t.Helper()
	for _, b := range bs {
		if err := p2p.WriteMessage(conn, magic, "block", b.Bytes()); err != nil {
			t.Fatalf("send block: %v", err)
		}
	}
}

func feed(t *testing.T, c *chain.Chain, bs []*types.Block) {
	t.Helper()
	for _, b := range bs {
		if err := c.ProcessBlock(b); err != nil {
			t.Fatalf("feed: %v", err)
		}
	}
}

// Adversarial harness: four honest nodes in a line, and two miners that race at every round. The losing branch
// goes to one end of the line and the winning branch to the other at the same time, so the honest nodes reorg at
// every round. A third hostile peer sends, at every round, an invalid child of the winning tip (valid proof of
// work, coinbase pays one unit too much) and a damaged copy of the winning tip (same header, altered coinbase).
// After every round all honest nodes must agree on the winning tip; at the end their UTXO sets must be identical,
// the invalid blocks must be absent, and a block mined by an honest node must still reach everybody.
func TestReorgStormWithBogusBlocks(t *testing.T) {
	rounds := 25
	if testing.Short() {
		rounds = 6
	}
	clk := testutil.NewClock()
	a, b, c, d := newNode(t, clk), newNode(t, clk), newNode(t, clk), newNode(t, clk)
	connect(t, a, b)
	connect(t, b, c)
	connect(t, c, d)
	honest := []*node.Node{a, b, c, d}
	x, y := testutil.OpenChain(t, t.TempDir(), clk), testutil.OpenChain(t, t.TempDir(), clk)
	sx, sy := consensus.P2PKHScript([20]byte{0xaa}), consensus.P2PKHScript([20]byte{0xbb})
	magic := a.Params.Magic
	ca, cd := rawPeer(t, a), rawPeer(t, d)
	drain(ca, magic)
	drain(cd, magic)

	var bogus []types.Hash
	sure := 0
	for r := 0; r < rounds; r++ {
		lose := testutil.MineN(t, x, nil, clk, 2, sx)
		win := testutil.MineN(t, y, nil, clk, 3, sy)
		tip := y.Tip().Hash

		// Hostile peer on b (a new connection each round: the node drops it after the invalid block).
		evil, err := net.Dial("tcp", b.P2P.ListenAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		v := &p2p.VersionMsg{Version: 1, Services: 1, Nonce: uint64(1000 + r), UserAgent: "/evil/"}
		p2p.WriteMessage(evil, magic, "version", v.Encode())
		p2p.WriteMessage(evil, magic, "verack", nil)
		drain(evil, magic)
		bad := testutil.BuildBlock(t, y, nil, clk, testutil.AlgoFor(y.Height()+1), false, sy)
		bad.Txs[0].Outputs[0].Value++
		bad.Header.MerkleRoot = bad.TxMerkleRoot()
		bad.Header.Nonce = 0
		solveBlock(t, bad)
		bogus = append(bogus, bad.Hash())
		dmg, err := types.DeserializeBlock(bytes.NewReader(win[len(win)-1].Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		dmg.Txs[0].Outputs[0].Value++ // same header, so same hash: the body no longer matches the Merkle root

		sendBlocks(t, evil, magic, []*types.Block{dmg}) // may arrive before the parents: harmless either way
		sendBlocks(t, ca, magic, lose)
		if r%2 == 0 { // even rounds: everybody adopts the losing branch first, so the reorg is certain on all four
			waitTip(t, lose[len(lose)-1].Hash(), honest...)
			sure++
		}
		sendBlocks(t, cd, magic, win)
		sendBlocks(t, evil, magic, []*types.Block{bad})
		waitTip(t, tip, honest...)
		// The invalid child reached b and b refused it: known, but not a stored valid block.
		testutil.Eventually(t, 10*time.Second, "b to judge the invalid block", func() bool { return b.Chain.IsKnown(bad.Hash()) })
		if b.Chain.HaveBlock(bad.Hash()) != nil {
			t.Fatalf("round %d: b stored the invalid block as valid", r)
		}
		if b.Chain.Tip().Hash != tip {
			t.Fatalf("round %d: b left the winning tip after the invalid block", r)
		}
		evil.Close()
		feed(t, x, win) // the loser joins the winner; both race again from the same tip
		if x.Tip().Hash != tip {
			t.Fatalf("round %d: miner x did not reorg", r)
		}
	}

	ref := a.Chain.Utxo()
	for i, n := range honest {
		if n.Chain.Tip().Hash != y.Tip().Hash {
			t.Fatalf("node %d on another tip", i)
		}
		if n.Chain.Utxo().Len() != ref.Len() || n.Chain.Utxo().TotalValue() != ref.TotalValue() {
			t.Fatalf("node %d: UTXO set differs", i)
		}
		if n.Chain.Utxo().Len() != y.Utxo().Len() || n.Chain.Utxo().TotalValue() != y.Utxo().TotalValue() {
			t.Fatalf("node %d: UTXO set differs from the miner's", i)
		}
		for _, h := range bogus {
			if n.Chain.InMainChain(h) {
				t.Fatalf("node %d has an invalid block in its main chain", i)
			}
		}
	}
	// The network still works: a block mined by an honest node in the middle reaches both ends.
	mine(t, c, clk, 2, testutil.OpScript)
	waitTip(t, c.Chain.Tip().Hash, honest...)
	t.Logf("%d rounds: at least %d reorgs on each of the 4 nodes, %d invalid blocks refused by b, height %d", rounds, sure, len(bogus), c.Chain.Height())
}
