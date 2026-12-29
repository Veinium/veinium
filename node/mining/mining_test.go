package mining_test

import (
	"errors"
	"io"
	"log"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/mining"
)

// Direct unit tests of the template builder (it is also exercised end to end by the chain, mempool, p2p and rpc
// tests). Regtest: trivial targets, development fund active from height 1, MaxConsecutive 6.

func openChain(t *testing.T) *chain.Chain {
	t.Helper()
	c, err := chain.OpenWithOptions(t.TempDir(), consensus.RegTestParams(), log.New(io.Discard, "", 0),
		chain.Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

var payScript = consensus.P2PKHScript([20]byte{1, 2, 3, 4, 5})

func mine(t *testing.T, c *chain.Chain, algo int) *mining.Template {
	t.Helper()
	tpl, err := mining.NewTemplate(c, nil, algo, false, payScript)
	if err != nil {
		t.Fatalf("template %s: %v", types.AlgoName(algo), err)
	}
	if err := mining.SolveDirect(tpl.Block, 1<<24); err != nil {
		t.Fatalf("solve %s: %v", types.AlgoName(algo), err)
	}
	if err := c.ProcessBlock(tpl.Block); err != nil {
		t.Fatalf("process %s: %v", types.AlgoName(algo), err)
	}
	return tpl
}

func TestNewTemplateDirect(t *testing.T) {
	c := openChain(t)
	tip := c.Tip()
	tpl, err := mining.NewTemplate(c, nil, types.AlgoSHA256D, false, payScript)
	if err != nil {
		t.Fatal(err)
	}
	h := tpl.Block.Header
	switch {
	case tpl.Height != tip.Height+1:
		t.Fatalf("height %d, tip %d", tpl.Height, tip.Height)
	case h.PrevBlock != tip.Hash:
		t.Fatal("template does not build on the tip")
	case h.Algo() != types.AlgoSHA256D || h.IsAuxPow():
		t.Fatalf("header algo %d aux %v", h.Algo(), h.IsAuxPow())
	case h.MerkleRoot != tpl.Block.TxMerkleRoot():
		t.Fatal("merkle root does not match the transactions")
	case int64(h.Time) < tpl.MinTime || tpl.MinTime != tip.MedianTimePast()+1:
		t.Fatalf("time %d, min %d", h.Time, tpl.MinTime)
	case tpl.Target == nil || tpl.Target.Sign() <= 0:
		t.Fatal("no target")
	}
	if want := consensus.DevFundAmount(tpl.Reward); tpl.DevFund != want || want <= 0 {
		t.Fatalf("dev fund %d, want %d (reward %d)", tpl.DevFund, want, tpl.Reward)
	}
	if tpl.CoinbaseValue() != tpl.Reward+tpl.Fees || tpl.MinerValue() != tpl.Reward+tpl.Fees-tpl.DevFund {
		t.Fatalf("coinbase %d miner %d (reward %d fees %d fund %d)", tpl.CoinbaseValue(), tpl.MinerValue(),
			tpl.Reward, tpl.Fees, tpl.DevFund)
	}
	var out int64
	for _, o := range tpl.Block.Txs[0].Outputs {
		out += o.Value
	}
	if out != tpl.CoinbaseValue() {
		t.Fatalf("coinbase outputs %d, template coinbase value %d", out, tpl.CoinbaseValue())
	}
	if err := mining.SolveDirect(tpl.Block, 1<<24); err != nil {
		t.Fatal(err)
	}
	if err := c.ProcessBlock(tpl.Block); err != nil {
		t.Fatalf("solved template rejected: %v", err)
	}
	if c.Height() != tpl.Height {
		t.Fatalf("tip %d after the block, want %d", c.Height(), tpl.Height)
	}
}

func TestNewTemplateRejects(t *testing.T) {
	c := openChain(t)
	for _, a := range []int{-1, types.NumAlgos} {
		if _, err := mining.NewTemplate(c, nil, a, false, payScript); err == nil {
			t.Fatalf("algo %d accepted", a)
		}
	}
	for a := 0; a < types.NumAlgos; a++ {
		if types.AlgoDirect(a) {
			continue
		}
		if _, err := mining.NewTemplate(c, nil, a, false, payScript); err == nil {
			t.Fatalf("%s: direct template for a merge-mined-only algo", types.AlgoName(a))
		}
	}
}

// TestAlgoResting: after MaxConsecutive blocks of one algo no template is handed out for it (ErrAlgoResting), while
// another algo still gets one; once that other algo has mined a block, the first algo gets work again.
func TestAlgoResting(t *testing.T) {
	c := openChain(t)
	p := c.Params()
	if p.MaxConsecutive <= 0 {
		t.Skip("MaxConsecutive disabled")
	}
	mine(t, c, types.AlgoScrypt) // the genesis block is sha256d: start the run from another algo
	for i := 0; i < p.MaxConsecutive; i++ {
		mine(t, c, types.AlgoSHA256D)
	}
	if _, err := mining.NewTemplate(c, nil, types.AlgoSHA256D, false, payScript); !errors.Is(err, mining.ErrAlgoResting) {
		t.Fatalf("after %d sha256d blocks: err %v, want ErrAlgoResting", p.MaxConsecutive, err)
	}
	mine(t, c, types.AlgoScrypt)
	if _, err := mining.NewTemplate(c, nil, types.AlgoSHA256D, false, payScript); err != nil {
		t.Fatalf("sha256d after a scrypt block: %v", err)
	}
}

func TestAuxCache(t *testing.T) {
	c := openChain(t)
	ac := mining.NewAuxCache()
	a, err := ac.Get(c, nil, types.AlgoKawPow, payScript)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Aux || !a.Block.Header.IsAuxPow() {
		t.Fatal("aux template without the AuxPoW version bit")
	}
	if b, _ := ac.Get(c, nil, types.AlgoKawPow, payScript); b != a {
		t.Fatal("same tip and script: the cached template was not reused")
	}
	if ac.Lookup(a.Block.Hash()) != a {
		t.Fatal("Lookup does not find the template by block hash")
	}
	if ac.Lookup(types.Hash{1}) != nil {
		t.Fatal("Lookup found an unknown hash")
	}
	other := consensus.P2PKHScript([20]byte{9})
	if o, _ := ac.Get(c, nil, types.AlgoKawPow, other); o == a {
		t.Fatal("different pay script shares a template")
	}
	mine(t, c, types.AlgoSHA256D)
	n, err := ac.Get(c, nil, types.AlgoKawPow, payScript)
	if err != nil {
		t.Fatal(err)
	}
	if n == a || n.Block.Header.PrevBlock != c.Tip().Hash {
		t.Fatal("new tip: the aux template was not rebuilt on it")
	}
	if ac.Lookup(a.Block.Hash()) != a {
		t.Fatal("older template dropped while still within the cache window")
	}
}

// Mainnet has an announced launch time: before it the node hands out no work at all, and from that second on the
// template's time and minimum time are never earlier than the launch (a block dated before it is invalid).
func TestNoWorkBeforeLaunch(t *testing.T) {
	p := consensus.MainNetParams()
	p.LaunchAnchorMaxTarget = nil // the launch time rule alone; TestLaunchBlock covers the anchor of block 1
	c, err := chain.OpenWithOptions(t.TempDir(), p, log.New(io.Discard, "", 0), chain.Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	now := p.LaunchTime - 1
	c.Now = func() int64 { return now }
	for _, tc := range []struct {
		algo int
		aux  bool
	}{{types.AlgoSHA256D, false}, {types.AlgoX11, false}, {types.AlgoSHA256D, true}, {types.AlgoKawPow, true}} {
		if _, err := mining.NewTemplate(c, nil, tc.algo, tc.aux, payScript); !errors.Is(err, mining.ErrBeforeLaunch) {
			t.Fatalf("%s aux=%v one second before launch: %v", types.AlgoName(tc.algo), tc.aux, err)
		}
	}
	if _, err := mining.NewAuxCache().Get(c, nil, types.AlgoScrypt, payScript); !errors.Is(err, mining.ErrBeforeLaunch) {
		t.Fatalf("aux cache before launch: %v", err)
	}
	now = p.LaunchTime
	tpl, err := mining.NewTemplate(c, nil, types.AlgoScrypt, false, payScript)
	if err != nil {
		t.Fatalf("at launch: %v", err)
	}
	if int64(tpl.Block.Header.Time) != p.LaunchTime || tpl.MinTime != p.LaunchTime || tpl.Height != 1 {
		t.Fatalf("at launch: time %d mintime %d height %d", tpl.Block.Header.Time, tpl.MinTime, tpl.Height)
	}
	if err := consensus.CheckHeaderContextual(&tpl.Block.Header, c.Tip(), p, now); err != nil {
		t.Fatalf("the launch template's header must be acceptable: %v", err)
	}
}
