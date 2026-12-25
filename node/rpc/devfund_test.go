package rpc_test

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/mining"
)

// coinbaseFund returns (fund output value, address) of the devfund-flagged coinbase output of a getblock(2) result.
func coinbaseFund(t *testing.T, bj map[string]any) (int64, string) {
	t.Helper()
	cb := bj["tx"].([]any)[0].(map[string]any)
	var val int64 = -1
	var addr string
	for _, o := range cb["vout"].([]any) {
		vo := o.(map[string]any)
		if vo["devfund"] == true {
			val = int64(vo["value"].(float64)*1e8 + 0.5)
			addr, _ = vo["scriptPubKey"].(map[string]any)["address"].(string)
		}
	}
	return val, addr
}

// TestDevFundRPC: every node coinbase path (generatetoaddress, createauxblock/submitauxblock, getblocktemplate
// built by a pool) pays the development fund, and submitblock rejects coinbases that do not (SPEC §6.1).
func TestDevFundRPC(t *testing.T) {
	tn := startNode(t, "u", "p")
	p := consensus.RegTestParams()
	var addr string
	tn.call(t, &addr, "getnewaddress")

	var bci map[string]any
	tn.call(t, &bci, "getblockchaininfo")
	df := bci["devfund"].(map[string]any)
	if df["address"] != consensus.RegTestDevFundAddress || df["active"] != true || df["percent"].(float64) != 3 ||
		df["activationheight"].(float64) != 1 {
		t.Fatalf("getblockchaininfo devfund %v", df)
	}

	// generatetoaddress (node solver), direct and merged.
	var hs []string
	tn.call(t, &hs, "generatetoaddress", 2, addr)
	var aux []string
	tn.call(t, &aux, "generatetoaddress", 1, addr, "kawpow")
	for _, h := range append(hs, aux...) {
		var bj map[string]any
		tn.call(t, &bj, "getblock", h, 2)
		fund, faddr := coinbaseFund(t, bj)
		sub := int64(bj["subsidy"].(float64)*1e8 + 0.5)
		want := consensus.DevFundAmount(sub)
		if fund != want || faddr != consensus.RegTestDevFundAddress || int64(bj["devfund"].(float64)*1e8+0.5) != want {
			t.Fatalf("block %s: fund output %d to %s, want %d (subsidy %d)", h, fund, faddr, want, sub)
		}
	}

	// getblocktemplate: devfund + founder fields; a pool coinbase without / short of the fund is rejected.
	var gbt map[string]any
	tn.call(t, &gbt, "getblocktemplate", map[string]any{"algo": "sha256d"})
	gdf := gbt["devfund"].(map[string]any)
	amount := int64(gdf["amount"].(float64))
	total := int64(gbt["coinbasevalue"].(float64))
	var mi map[string]any
	tn.call(t, &mi, "getmininginfo")
	sub := int64(mi["algos"].(map[string]any)["sha256d"].(map[string]any)["rewardsat"].(float64))
	if amount != consensus.DevFundAmount(sub) || amount == 0 || total != sub ||
		gdf["script"] != hex.EncodeToString(p.DevFundScript) || gdf["address"] != consensus.RegTestDevFundAddress {
		t.Fatalf("template devfund %v (subsidy %d, coinbasevalue %d)", gdf, sub, total)
	}
	fo := gbt["founder"].(map[string]any)
	if fo["payee"] != consensus.RegTestDevFundAddress || int64(fo["amount"].(float64)) != amount ||
		gbt["founder_payments_started"] != true {
		t.Fatalf("template founder %v", fo)
	}
	payout := consensus.P2PKHScript([20]byte{0x55})
	submit := func(mut func(cb *types.Tx)) any {
		b := blockFromTemplate(t, gbt, payout)
		if mut != nil {
			mut(b.Txs[0])
			b.Header.MerkleRoot = b.TxMerkleRoot()
			if err := mining.SolveDirect(b, 1<<24); err != nil {
				t.Fatal(err)
			}
		}
		var res any
		tn.call(t, &res, "submitblock", hex.EncodeToString(b.Bytes()))
		return res
	}
	if r := submit(func(cb *types.Tx) { cb.Outputs = cb.Outputs[:1]; cb.Outputs[0].Value = total }); r != "bad-cb-devfund" {
		t.Fatalf("coinbase without the fund output: %v", r)
	}
	if r := submit(func(cb *types.Tx) { cb.Outputs[1].Value--; cb.Outputs[0].Value++ }); r != "bad-cb-devfund" {
		t.Fatalf("underpaid fund: %v", r)
	}
	if r := submit(func(cb *types.Tx) { cb.Outputs[1].ScriptPubKey = payout }); r != "bad-cb-devfund" {
		t.Fatalf("fund paid to the wrong script: %v", r)
	}
	if r := submit(func(cb *types.Tx) { cb.Outputs[1].Value += 1000; cb.Outputs[0].Value -= 1000 }); r != nil {
		t.Fatalf("overpaid fund must be accepted: %v", r)
	}
	tn.call(t, &gbt, "getblocktemplate", map[string]any{"algo": "scrypt"})
	if r := submit(nil); r != nil { // exactly paid, as built from the template
		t.Fatalf("exactly paid fund: %v", r)
	}

	// createauxblock: coinbasevalue is what the address receives; the node-built coinbase carries the fund.
	for _, algo := range []string{"sha256d", "kawpow", "skein"} {
		tn.call(t, &mi, "getmininginfo")
		sub := int64(mi["algos"].(map[string]any)[algo].(map[string]any)["rewardsat"].(float64))
		var ab map[string]any
		tn.call(t, &ab, "createauxblock", addr, algo)
		adf := ab["devfund"].(map[string]any)
		if a := int64(adf["amount"].(float64)); a != consensus.DevFundAmount(sub) || int64(ab["coinbasevalue"].(float64))+a != sub {
			t.Fatalf("createauxblock %s: coinbasevalue %v devfund %v, subsidy %d", algo, ab["coinbasevalue"], adf, sub)
		}
		h, _ := types.HashFromString(ab["hash"].(string))
		a, _ := types.AlgoFromName(algo)
		target, _ := new(big.Int).SetString(ab["target"].(string), 16)
		proof, err := mining.FakeParentAuxPow(h, a, target, "TST", int64(ab["height"].(float64)), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		var ok bool
		tn.call(t, &ok, "submitauxblock", ab["hash"], hex.EncodeToString(proof.Bytes()))
		if !ok {
			t.Fatalf("submitauxblock %s", algo)
		}
		var bj map[string]any
		tn.call(t, &bj, "getblock", ab["hash"], 2)
		if fund, faddr := coinbaseFund(t, bj); fund != consensus.DevFundAmount(sub) || faddr != consensus.RegTestDevFundAddress {
			t.Fatalf("aux block %s fund %d to %s", algo, fund, faddr)
		}
	}
}
