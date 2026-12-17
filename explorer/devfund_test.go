package explorer

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// TestDevFundExplorer: the index flags the development fund output of each coinbase, keeps its cumulative total
// through reorgs and restarts, and the block/tx/supply views expose it ("Development fund 3 %", API field devfund).
func TestDevFundExplorer(t *testing.T) {
	n, ix, s, dir := newTestEnv(t)
	fund, miner, other := testAddr(9), testAddr(1), testAddr(2)
	n.fund = fund
	for i := 0; i < 4; i++ {
		n.mine(Algos[i%3], "", miner, nil)
	}
	syncAll(t, s)
	verifyAgainstNode(t, n, ix)
	const f = 30_000_000 // 3 % of 10 VNM
	if ix.DevFund() != 4*f || balance(ix, fund) != 4*f || balance(ix, miner) != 4*(10*CoinUnit-f) {
		t.Fatalf("devfund %d, fund balance %d, miner balance %d", ix.DevFund(), balance(ix, fund), balance(ix, miner))
	}
	m, _ := ix.Meta(2)
	if m.DevFund != f || m.Miner != miner || m.Reward != 10*CoinUnit {
		t.Fatalf("meta %+v", m)
	}
	if g, _ := ix.Meta(0); g.DevFund != 0 {
		t.Fatal("genesis pays no fund")
	}

	// reorg: replace the last two blocks with three; the total follows the active chain
	n.mu.Lock()
	n.mineOn(2, "scrypt", "", other, nil, "fork")
	n.mineOn(3, "sha256d", "", other, nil, "fork")
	n.mineOn(4, "kawpow", "RVN", other, nil, "fork")
	n.mu.Unlock()
	syncAll(t, s)
	verifyAgainstNode(t, n, ix)
	if ix.DevFund() != 5*f {
		t.Fatalf("devfund after reorg %d, want %d", ix.DevFund(), 5*f)
	}
	ix.Close()
	ix2, err := OpenIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ix2.Close()
	if ix2.DevFund() != 5*f {
		t.Fatalf("devfund after restart %d", ix2.DevFund())
	}

	srv, err := NewServer(Config{RPC: n, Index: ix2})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	st := &testSite{ts: ts}
	var blk struct {
		DevFund    string `json:"devfund"`
		DevFundSat int64  `json:"devfundsat"`
		Miner      string `json:"miner"`
		Txs        []struct {
			Vout []struct {
				Address string `json:"address"`
				DevFund bool   `json:"devfund"`
			} `json:"vout"`
		} `json:"tx"`
	}
	_, body, _ := st.get(t, "/api/block/5")
	if err := json.Unmarshal([]byte(body), &blk); err != nil {
		t.Fatal(err)
	}
	if blk.DevFund != "0.30000000" || blk.DevFundSat != f || blk.Miner != other || len(blk.Txs) != 1 ||
		len(blk.Txs[0].Vout) != 2 || blk.Txs[0].Vout[0].DevFund || !blk.Txs[0].Vout[1].DevFund || blk.Txs[0].Vout[1].Address != fund {
		t.Fatalf("api block: %s", body)
	}
	var sup map[string]any
	_, body, _ = st.get(t, "/api/supply")
	if json.Unmarshal([]byte(body), &sup) != nil || sup["devfund"] != "1.50000000" || sup["devfundsat"].(float64) != 5*f {
		t.Fatalf("api supply: %s", body)
	}
	_, body, _ = st.get(t, "/api/status")
	mustContain(t, "status", body, `"devfund": "1.50000000"`)
	_, body, _ = st.get(t, "/block/5")
	mustContain(t, "block page", body, "Development fund 3 %", "0.30 VNM")
	_, body, _ = st.get(t, "/tx/"+n.chain[5].txs[0].TxID)
	mustContain(t, "tx page", body, "Development fund 3 %")
	_, body, _ = st.get(t, "/")
	mustContain(t, "home", body, "development fund (3 %): 1.50 VNM")
}
