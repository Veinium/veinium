package mining_test

import (
	"encoding/hex"
	"errors"
	"io"
	"log"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/mining"
)

// Bitcoin block 982,144, header time 1798538679 (see consensus/launchanchor_test.go).
const btcHeader = "0000002e300bebd590facb0ed83367a3e54305ce67a2e45674cd000000000000000000000ccb0a84f455bbd7870180a5c13378de41ddfec078ff3e96bb2191318a8a5918b785336bda3802179a1392b3"

// TestLaunchBlock walks a chain with the mainnet rules through its launch: nothing before the launch time, then
// no work for anyone until block 1 exists, a block 1 without the Bitcoin header is refused by the chain, the
// launch block is accepted, and ordinary templates follow.
func TestLaunchBlock(t *testing.T) {
	const launch = 1798538679
	anchor, _ := hex.DecodeString(btcHeader)
	p := consensus.MainNetParams()
	p.LaunchTime = launch // the vector's own second, so that it qualifies; every other parameter is mainnet's
	c, err := chain.OpenWithOptions(t.TempDir(), p, log.New(io.Discard, "", 0), chain.Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	now := int64(launch - 1)
	c.Now = func() int64 { return now }

	if _, err := mining.NewLaunchTemplate(c, payScript, anchor); !errors.Is(err, mining.ErrBeforeLaunch) {
		t.Fatalf("launch block one second early: %v", err)
	}
	now = launch
	for _, tc := range []struct {
		algo int
		aux  bool
	}{{types.AlgoSHA256D, false}, {types.AlgoScrypt, false}, {types.AlgoSHA256D, true}, {types.AlgoKawPow, true}} {
		if _, err := mining.NewTemplate(c, nil, tc.algo, tc.aux, payScript); !errors.Is(err, mining.ErrWaitingLaunchBlock) {
			t.Fatalf("%s aux=%v before block 1: %v", types.AlgoName(tc.algo), tc.aux, err)
		}
	}
	if _, err := mining.NewAuxCache().Get(c, nil, types.AlgoScrypt, payScript); !errors.Is(err, mining.ErrWaitingLaunchBlock) {
		t.Fatalf("aux cache before block 1: %v", err)
	}
	bad := append([]byte(nil), anchor...)
	bad[79] ^= 1
	if _, err := mining.NewLaunchTemplate(c, payScript, bad); !errors.Is(err, consensus.ErrLaunchAnchorPoW) {
		t.Fatalf("launch block with a wrong header: %v", err)
	}

	tpl, err := mining.NewLaunchTemplate(c, payScript, anchor)
	if err != nil {
		t.Fatal(err)
	}
	if tpl.Height != 1 || int64(tpl.Block.Header.Time) != launch || tpl.Block.Header.Algo() != types.AlgoSHA256D {
		t.Fatalf("launch template: height %d time %d algo %d", tpl.Height, tpl.Block.Header.Time, tpl.Block.Header.Algo())
	}

	// the same block without its anchor output, solved: the chain must refuse it
	plain := &types.Block{Header: tpl.Block.Header}
	cb := *tpl.Block.Txs[0]
	cb.Outputs = append([]types.TxOut(nil), cb.Outputs[:len(cb.Outputs)-1]...)
	plain.Txs = []*types.Tx{&cb}
	plain.Header.MerkleRoot = plain.TxMerkleRoot()
	if err := mining.SolveDirect(plain, 1<<32); err != nil {
		t.Fatal(err)
	}
	if err := c.ProcessBlock(plain); !errors.Is(err, consensus.ErrLaunchAnchorMissing) {
		t.Fatalf("block 1 without the Bitcoin header: %v", err)
	}
	if c.Tip().Height != 0 {
		t.Fatal("the chain moved")
	}

	if err := mining.SolveDirect(tpl.Block, 1<<32); err != nil {
		t.Fatal(err)
	}
	if err := c.ProcessBlock(tpl.Block); err != nil {
		t.Fatalf("launch block: %v", err)
	}
	if c.Tip().Height != 1 {
		t.Fatalf("height %d", c.Tip().Height)
	}
	if _, err := mining.NewLaunchTemplate(c, payScript, anchor); !errors.Is(err, mining.ErrChainStarted) {
		t.Fatalf("second launch block: %v", err)
	}
	now = launch + 30
	if tpl2, err := mining.NewTemplate(c, nil, types.AlgoScrypt, false, payScript); err != nil || tpl2.Height != 2 {
		t.Fatalf("block 2 scrypt template: %v", err)
	}
	// block 2 is solved with sha256d: at the mainnet starting difficulty a CPU needs minutes for a scrypt block
	next, err := mining.NewTemplate(c, nil, types.AlgoSHA256D, false, payScript)
	if err != nil || next.Height != 2 {
		t.Fatalf("block 2 template: %v", err)
	}
	if err := mining.SolveDirect(next.Block, 1<<32); err != nil {
		t.Fatal(err)
	}
	if err := c.ProcessBlock(next.Block); err != nil {
		t.Fatalf("block 2: %v", err)
	}
}
