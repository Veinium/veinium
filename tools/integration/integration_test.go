//go:build integration

// Multi-node regtest integration test. Run with:
//
//	go test -tags integration -v -timeout 30m ./tools/integration/
//
// It builds cmd/veiniumd, starts 3 regtest nodes on 127.0.0.1 (datadirs under <os temp dir>/veinium-itest/local-N,
// override with VEINIUM_ITEST_DIR, or the legacy VEIN_ITEST_DIR), mines across algos with the merged-mining simulator and checks the SPEC rules
// end to end. Only the processes it started are stopped (by PID). Ports: P2P 27840 / RPC 27841 and up; set
// VEINIUM_ITEST_PORT=<p2p base> (RPC = base+1) when another node already uses them.
package integration

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/tools/cluster"
	"github.com/Veinium/veinium/tools/loadtest"
	"github.com/Veinium/veinium/tools/mergesim"
	"github.com/Veinium/veinium/tools/rpc"
)

var all = []int{types.AlgoSHA256D, types.AlgoScrypt, types.AlgoKawPow}

func repoRoot(t *testing.T) string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Clean(filepath.Join(filepath.Dir(f), "..", ".."))
}

func TestIntegration(t *testing.T) {
	runtime.GOMAXPROCS(4)
	base := os.Getenv("VEINIUM_ITEST_DIR")
	if base == "" {
		base = os.Getenv("VEIN_ITEST_DIR")
	}
	if base == "" {
		base = filepath.Join(os.TempDir(), "veinium-itest")
	}
	bin, err := cluster.BuildVeiniumd(repoRoot(t), filepath.Join(base, "bin"))
	if err != nil {
		t.Fatal(err)
	}
	port := 27840
	if v, err := strconv.Atoi(os.Getenv("VEINIUM_ITEST_PORT")); err == nil && v > 0 {
		port = v
	}
	c := cluster.New(cluster.Config{Binary: bin, Network: "regtest", BaseDir: base, N: 3, BaseP2P: port, BaseRPC: port + 1,
		User: "itest", Pass: "itest-pass", Fresh: true, GoMemLimit: "300MiB", GoMaxProcs: 2})
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	defer func() {
		if err := c.StopAll(); err != nil {
			t.Log(err)
		}
	}()
	if err := c.StartAll(ctx); err != nil {
		t.Fatal(err)
	}
	A, B, C := c.Nodes[0].RPC, c.Nodes[1].RPC, c.Nodes[2].RPC
	nodes := []*rpc.Client{A, B, C}
	addrA, err := A.GetNewAddress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dumpLogs := func() {
		for _, n := range c.Nodes {
			t.Logf("---- node %d log tail:\n%s", n.Index, n.Tail(3000))
		}
	}

	ok := t.Run("chain_advances_and_3_nodes_sync", func(t *testing.T) {
		h0, _ := A.GetBlockCount(ctx)
		if _, err := Mine(ctx, A, all, 30, addrA); err != nil {
			t.Fatal(err)
		}
		h1, _ := A.GetBlockCount(ctx)
		if h1 < h0+30 {
			t.Fatalf("height %d -> %d", h0, h1)
		}
		best, err := cluster.WaitSync(ctx, nodes, 60*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("3 nodes synced at height %d best %s", h1, best)
	})
	if !ok {
		dumpLogs()
		t.FailNow()
	}

	// Every algo the regtest node reports as enabled (all thirteen) is mined end to end: the node's own solver
	// (direct header for direct algos, synthetic parent AuxPoW for every non-zcash algo) and, for the bitcoin80/kawpow
	// formats, the pool path (createauxblock -> mergesim parent -> submitauxblock); then the 3 nodes sync.
	ok = t.Run("every_enabled_algo_end_to_end", func(t *testing.T) {
		mi, err := A.Map(ctx, "getmininginfo")
		if err != nil {
			t.Fatal(err)
		}
		enabled, _ := mi["algos"].(map[string]interface{})
		if len(enabled) != types.NumAlgos {
			t.Fatalf("getmininginfo lists %d algos, registry has %d", len(enabled), types.NumAlgos)
		}
		mined := map[string]int{}
		for _, a := range types.AllAlgos.List() {
			name := types.AlgoName(a)
			if _, ok := enabled[name]; !ok {
				t.Fatalf("%s not enabled on regtest", name)
			}
			if types.AlgoParentFormat(a) == types.ParentZcash {
				// No synthetic Zcash parent exists by design (the solution must come from a real Equihash
				// parent); the zcash path is covered by the real-parent tests in consensus and node/rpc.
				t.Logf("%s: enabled, mined only from real Zcash-family parents (skipped here)", name)
				continue
			}
			modes := []bool{true}
			if types.AlgoDirect(a) {
				modes = []bool{false, true}
			}
			for _, aux := range modes {
				var hs []string
				if err := A.Call(ctx, "generatetoaddress", &hs, 1, addrA, name, aux); err != nil || len(hs) != 1 {
					t.Fatalf("generatetoaddress %s aux=%v: %v", name, aux, err)
				}
				blk, err := A.GetBlockVerbose(ctx, hs[0])
				if err != nil {
					t.Fatal(err)
				}
				if blk["algo"] != name {
					t.Fatalf("block %s algo %v, want %s", hs[0], blk["algo"], name)
				}
				mined[name]++
			}
			if f := types.AlgoParentFormat(a); f == types.ParentBitcoin80 || f == types.ParentKawPow {
				if _, err := Mine(ctx, A, []int{a}, 1, addrA); err != nil {
					t.Fatalf("pool path %s: %v", name, err)
				}
				mined[name]++
			}
		}
		if _, err := cluster.WaitSync(ctx, nodes, 90*time.Second); err != nil {
			t.Fatal(err)
		}
		t.Logf("mined per algo: %v", mined)
	})
	if !ok {
		dumpLogs()
		t.FailNow()
	}

	t.Run("seventh_consecutive_same_algo_rejected", func(t *testing.T) {
		if _, err := Mine(ctx, A, []int{types.AlgoScrypt}, 1, addrA); err != nil { // break any sha256d run
			t.Fatal(err)
		}
		sim, err := mergesim.New(mergesim.Config{Nodes: []*rpc.Client{A}, Algos: []int{types.AlgoSHA256D}, Address: addrA,
			AdvanceParentOnBlock: true, DummyAux: true})
		if err != nil {
			t.Fatal(err)
		}
		_ = sim.Prepare(ctx)
		p := sim.Parents(types.AlgoSHA256D)[0]
		for i := 1; i <= 6; i++ {
			ev, err := sim.Mine(ctx, types.AlgoSHA256D, p, nil)
			if err != nil || !ev.Accepted {
				t.Fatalf("sha256d block %d of 6 not accepted: %v %v", i, err, ev.Err)
			}
		}
		h, _ := A.GetBlockCount(ctx)
		ev, err := sim.Mine(ctx, types.AlgoSHA256D, p, nil)
		h2, _ := A.GetBlockCount(ctx)
		if (err == nil && ev.Accepted) || h2 != h {
			t.Fatalf("7th consecutive sha256d block was accepted (height %d -> %d)", h, h2)
		}
		t.Logf("7th consecutive rejected: createErr=%v submitErr=%v", err, ev.Err)
		if _, err := Mine(ctx, A, []int{types.AlgoKawPow}, 1, addrA); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("rewards_follow_auto_balancing", func(t *testing.T) {
		// starve kawpow for a while, then compare every coinbase with the independent SPEC §6 recomputation
		if _, err := Mine(ctx, A, []int{types.AlgoSHA256D, types.AlgoScrypt}, 24, addrA); err != nil {
			t.Fatal(err)
		}
		tip, _ := A.GetBlockCount(ctx)
		blocks, err := loadtest.ScanChain(ctx, A, 0, tip)
		if err != nil {
			t.Fatal(err)
		}
		rc := loadtest.CheckRewards(blocks, loadtest.RegTestRewardParams, 1)
		if rc.Checked == 0 || rc.Mismatch != 0 {
			t.Fatalf("reward check: %+v", rc)
		}
		// SPEC §6.1: every block (node solver, pool path, all algos) carries the 3 % development fund output.
		if rc.FundChecked != len(blocks)-1 || rc.FundMissing != 0 {
			t.Fatalf("development fund check: %d/%d blocks checked, %d missing (%s)", rc.FundChecked, len(blocks)-1,
				rc.FundMissing, rc.FirstFundMissing)
		}
		t.Logf("development fund: %d blocks, %.8f VNM paid", rc.FundChecked, float64(rc.FundTotal)/1e8)
		var counts [types.NumAlgos]int64
		var n int64
		for j := len(blocks) - 1; j >= 0 && n < 360; j-- {
			counts[blocks[j].Algo]++
			n++
		}
		next := map[int]int64{}
		for _, a := range all {
			next[a] = loadtest.ExpectedReward(loadtest.RegTestRewardParams, tip+1, a, counts, n)
			ab, err := A.CreateAuxBlock(ctx, addrA, a)
			if err != nil {
				t.Fatal(err)
			}
			fund := loadtest.RegTestRewardParams.DevFund(tip+1, next[a])
			if ab.CoinbaseValue+ab.DevFund != next[a] || ab.DevFund != fund {
				t.Errorf("createauxblock %s coinbasevalue %d + devfund %d, SPEC §6/§6.1 say %d + %d (counts %v)",
					types.AlgoName(a), ab.CoinbaseValue, ab.DevFund, next[a]-fund, fund, counts)
			}
		}
		if !(next[types.AlgoKawPow] > next[types.AlgoSHA256D]) {
			t.Errorf("starved kawpow must earn more: %v", next)
		}
		t.Logf("%d coinbases exact; next rewards %v with counts %v", rc.Exact, next, counts)
	})

	var finalAtSplit int64 = -1
	t.Run("finality_with_two_families", func(t *testing.T) {
		if _, err := Mine(ctx, A, all, 30, addrA); err != nil {
			t.Fatal(err)
		}
		tip, _ := A.GetBlockCount(ctx)
		blocks, err := loadtest.ScanChain(ctx, A, 0, tip)
		if err != nil {
			t.Fatal(err)
		}
		want := ExpectedLastFinal(blocks, 10, 2, 2)
		raw, err := A.Raw(ctx, "getfinality")
		if err != nil {
			t.Fatal(err)
		}
		got, ok := FinalHeight(raw)
		t.Logf("getfinality: %s (expected last final %d)", raw, want)
		if want < 0 {
			t.Fatal("test setup: chain should have a final block")
		}
		if !ok || got != want {
			t.Fatalf("getfinality last final %d (parsed=%v), SPEC §7 recomputation says %d", got, ok, want)
		}
		// an ASIC-only tail must not advance finality beyond what the GPU blocks allow
		finalAtSplit = got
	})

	t.Run("reorg_below_finality_refused", func(t *testing.T) {
		if finalAtSplit < 0 {
			t.Skip("needs finality")
		}
		if _, err := cluster.WaitSync(ctx, nodes, 60*time.Second); err != nil {
			t.Fatal(err)
		}
		forkH, _ := C.GetBlockCount(ctx)
		// partition: stop C, let A advance so that A's last final block is above the fork point
		if err := c.Stop(c.Nodes[2]); err != nil {
			t.Log(err)
		}
		if _, err := Mine(ctx, A, all, 25, addrA); err != nil {
			t.Fatal(err)
		}
		raw, _ := A.Raw(ctx, "getfinality")
		lf, _ := FinalHeight(raw)
		if lf <= forkH {
			t.Fatalf("A's last final %d not above fork point %d", lf, forkH)
		}
		aTip, _ := A.GetBlockCount(ctx)
		aBest, _ := A.GetBestBlockHash(ctx)
		aAtFork1, _ := A.GetBlockHash(ctx, forkH+1)
		// C restarts isolated and builds a longer competing chain from forkH
		c.Nodes[2].Peers = nil
		c.Nodes[2].Extra = []string{"-listen=false", "-connect", "127.0.0.1:27899"} // isolated: no inbound, no addr dialing
		c.Cfg.Fresh = false
		if err := c.Start(ctx, c.Nodes[2]); err != nil {
			t.Fatal(err)
		}
		C = c.Nodes[2].RPC
		addrC, _ := C.GetNewAddress(ctx)
		if _, err := Mine(ctx, C, all, int(aTip-forkH)+20, addrC); err != nil {
			t.Fatal(err)
		}
		cTip, _ := C.GetBlockCount(ctx)
		cBest, _ := C.GetBestBlockHash(ctx)
		t.Logf("fork at %d, A tip %d (last final %d), C tip %d", forkH, aTip, lf, cTip)
		// reconnect C to A and B
		if err := c.Stop(c.Nodes[2]); err != nil {
			t.Log(err)
		}
		c.Nodes[2].Peers = []string{c.Nodes[0].P2PAddr(), c.Nodes[1].P2PAddr()}
		c.Nodes[2].Extra = nil
		if err := c.Start(ctx, c.Nodes[2]); err != nil {
			t.Fatal(err)
		}
		C = c.Nodes[2].RPC
		time.Sleep(15 * time.Second)
		aBest2, _ := A.GetBestBlockHash(ctx)
		aAtFork1b, _ := A.GetBlockHash(ctx, forkH+1)
		if aAtFork1b != aAtFork1 {
			t.Fatalf("A reorganized below its final block (height %d changed %s -> %s)", forkH+1, aAtFork1, aAtFork1b)
		}
		if aBest2 != aBest {
			t.Logf("note: A's best changed %s -> %s (must still be on its own branch)", aBest, aBest2)
		}
		_, seenErr := A.GetBlockVerbose(ctx, cBest)
		peers, _ := A.PeerCount(ctx)
		t.Logf("A kept its chain; A peers=%d; A knows C's tip block: %v", peers, seenErr == nil)
		if peers == 0 {
			t.Errorf("A has no peers: the refusal test is vacuous")
		}
	})

	t.Run("registry_alert_on_parent_reorg", func(t *testing.T) {
		before, _ := A.Raw(ctx, "getparentalerts")
		if n := len(AlertsFor(before, "")); n != 0 {
			t.Errorf("registry false positives: %d alerts after normal mining (no parent reorg happened): %.400s", n, before)
		}
		bctx, bcancel := context.WithCancel(ctx)
		bg, _ := mergesim.New(mergesim.Config{Nodes: []*rpc.Client{A}, Algos: []int{types.AlgoSHA256D, types.AlgoKawPow},
			Address: addrA, Rates: map[int]float64{types.AlgoSHA256D: 4, types.AlgoKawPow: 4}, AdvanceParentOnBlock: true})
		done := make(chan struct{})
		go func() { _ = bg.Run(bctx); close(done) }()
		sim, _ := mergesim.New(mergesim.Config{Nodes: []*rpc.Client{A}, Algos: []int{types.AlgoScrypt}, Address: addrA,
			AdvanceParentOnBlock: true, DummyAux: true})
		_ = sim.Prepare(ctx)
		r := sim.SimulateParentReorg(ctx, types.AlgoScrypt, 3)
		bcancel()
		<-done
		after, _ := A.Raw(ctx, "getparentalerts")
		t.Logf("reorg result %+v\nalerts before: %s\nalerts after: %s", r, before, after)
		if r.Accepted != 3 {
			t.Fatalf("competing parent blocks accepted %d/3: %s", r.Accepted, r.Detail)
		}
		if !r.AlertSeen {
			t.Fatal("no new registry alert after a depth-3 parent reorg")
		}
		ltc := AlertsFor(after, `"LTC`)
		if len(ltc) == 0 {
			t.Fatal("no alert for tag LTC")
		}
		last := ltc[len(ltc)-1]
		// SPEC §8: depth = how many recorded parent blocks were replaced (3 here: fork+1..fork+3 all recorded).
		if d, _ := last["depth"].(float64); int(d) != 3 || last["deep"] != true {
			t.Errorf("alert depth %v deep %v, SPEC §8 expects depth 3 (the 3 recorded parent blocks fork+1..fork+3 were replaced) and deep=true",
				last["depth"], last["deep"])
		}
		var reg json.RawMessage
		reg, err = A.Raw(ctx, "getparentregistry", "LTC")
		t.Logf("getparentregistry LTC: err=%v %.600s", err, reg)
	})

	t.Run("wallet_send_between_nodes", func(t *testing.T) {
		// coinbase maturity is 100: make sure A has mature coins
		for i := 0; i < 10; i++ {
			bal, _ := A.GetBalance(ctx)
			if bal >= 5 {
				break
			}
			if _, err := Mine(ctx, A, all, 20, addrA); err != nil {
				t.Fatal(err)
			}
		}
		balA, _ := A.GetBalance(ctx)
		if balA < 5 {
			t.Fatalf("A balance %f after mining", balA)
		}
		addrB, err := B.GetNewAddress(ctx)
		if err != nil {
			t.Fatal(err)
		}
		balB0, _ := B.GetBalance(ctx)
		txid, err := A.SendToAddress(ctx, addrB, 2.5)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Mine(ctx, A, all, 2, addrA); err != nil {
			t.Fatal(err)
		}
		if _, err := cluster.WaitSync(ctx, []*rpc.Client{A, B}, 60*time.Second); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(20 * time.Second)
		var balB float64
		for time.Now().Before(deadline) {
			balB, _ = B.GetBalance(ctx)
			if balB-balB0 >= 2.5-1e-9 {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		if math.Abs(balB-balB0-2.5) > 1e-8 {
			t.Fatalf("B balance %f -> %f, expected +2.5 (tx %s)", balB0, balB, txid)
		}
		t.Logf("A->B 2.5 VNM ok (tx %s), B balance %f", txid, balB)
	})
}
