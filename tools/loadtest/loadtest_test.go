package loadtest

import (
	"context"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/tools/mocknode"
)

func TestExpectedRewardProperties(t *testing.T) {
	rp := RegTestRewardParams
	rp.Algos = types.MaskOf(types.AlgoSHA256D, types.AlgoScrypt, types.AlgoKawPow) // 3-algo network
	// balanced window: every algo gets the base
	c := [types.NumAlgos]int64{120, 120, 120}
	for a := 0; a < 3; a++ {
		if r := ExpectedReward(rp, 10, a, c, 360); r != rp.Base {
			t.Fatalf("balanced algo %d reward %d", a, r)
		}
	}
	// dominant algo gets less, starved algos more; emission preserved in expectation
	c = [types.NumAlgos]int64{250, 80, 30}
	r0, r1, r2 := ExpectedReward(rp, 10, 0, c, 360), ExpectedReward(rp, 10, 1, c, 360), ExpectedReward(rp, 10, 2, c, 360)
	if !(r0 < rp.Base && r1 > rp.Base && r2 > r1) {
		t.Fatalf("auto-balancing order wrong: %d %d %d", r0, r1, r2)
	}
	n := float64(360 + 3)
	exp := (float64(c[0]+1)*float64(r0) + float64(c[1]+1)*float64(r1) + float64(c[2]+1)*float64(r2)) / n
	if exp < float64(rp.Base)*0.999 || exp > float64(rp.Base)*1.001 {
		t.Fatalf("expected emission %f != base", exp)
	}
	// halving
	if ExpectedReward(rp, 150, 0, [types.NumAlgos]int64{1, 1, 1}, 3) != rp.Base/2 {
		t.Fatal("halving at 150 on regtest")
	}
	if ExpectedReward(rp, 10, types.AlgoX11, c, 360) != 0 {
		t.Fatal("disabled algo")
	}
	if false {
		t.Fatal("halving at 150 on regtest")
	}
}

// TestCheckRewardsDevFund: blocks without (or short of) the development fund output are reported.
func TestCheckRewardsDevFund(t *testing.T) {
	rp := RegTestRewardParams
	miner := []byte{0x51}
	blocks := []BlockInfo{{Height: 0, NTx: 1}}
	for h := int64(1); h <= 4; h++ {
		blocks = append(blocks, BlockInfo{Height: h, Algo: int(h % 2), NTx: 1})
	}
	for i := 1; i < len(blocks); i++ { // pay the exact reward, fund included
		var counts [types.NumAlgos]int64
		var n int64
		for j := i - 1; j >= 0; j-- {
			counts[blocks[j].Algo]++
			n++
		}
		s := ExpectedReward(rp, blocks[i].Height, blocks[i].Algo, counts, n)
		f := rp.DevFund(blocks[i].Height, s)
		blocks[i].Coinbase = s
		blocks[i].CbOuts = []types.TxOut{{Value: s - f, ScriptPubKey: miner}, {Value: f, ScriptPubKey: rp.DevFundScript}}
	}
	blocks[3].CbOuts = blocks[3].CbOuts[:1]
	blocks[3].CbOuts[0].Value = blocks[3].Coinbase // the miner took the fund
	blocks[4].CbOuts[1].Value--                    // one satoshi short
	rc := CheckRewards(blocks, rp, 1)
	if rc.Mismatch != 0 || rc.FundChecked != 4 || rc.FundMissing != 2 || !strings.Contains(rc.FirstFundMissing, "height 3") {
		t.Fatalf("%+v", rc)
	}
}

func TestRunAgainstMock(t *testing.T) {
	m := mocknode.New()
	srv := httptest.NewServer(m)
	defer srv.Close()
	dir := t.TempDir()
	rep, err := Run(context.Background(), Config{URLs: []string{srv.URL}, Network: "regtest",
		Algos: []int{types.AlgoSHA256D, types.AlgoScrypt}, BaseRate: 50, BlockPhase: 2 * time.Second,
		SkewPhase: 2 * time.Second, SkewAlgo: types.AlgoSHA256D, SkewFactor: 4, RPCPhase: time.Second, RPCClients: 16,
		ReorgDepth: 2, ReportDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(rep.Path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, want := range []string{"## (a) Block throughput — balanced", "## (c) RPC concurrency", "LWMA per algo", "Parent reorg probe", "**true**"} {
		if !strings.Contains(s, want) {
			t.Fatalf("report misses %q:\n%s", want, s)
		}
	}
}
