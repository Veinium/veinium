package rpc_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Veinium/veinium/node/wallet"
)

func init() { wallet.ScryptN = 1 << 10 }

func TestWalletAndNetworkRPCs(t *testing.T) {
	tn := startNode(t, "u", "p")
	var addr string
	tn.call(t, &addr, "getnewaddress", "mining")
	var hashes []string
	tn.call(t, &hashes, "generatetoaddress", 105, addr)
	tn.call(t, &hashes, "generatetoaddress", 2, addr, "kawpow")

	// Labels.
	var labels []string
	tn.call(t, &labels, "listlabels")
	if len(labels) != 1 || labels[0] != "mining" {
		t.Fatalf("labels %v", labels)
	}
	var byLabel map[string]any
	tn.call(t, &byLabel, "getaddressesbylabel", "mining")
	if _, ok := byLabel[addr]; !ok {
		t.Fatal("getaddressesbylabel")
	}
	var va map[string]any
	tn.call(t, &va, "validateaddress", addr)
	if va["label"] != "mining" || va["ischange"] != false || va["ismine"] != true {
		t.Fatalf("validateaddress %v", va)
	}
	dest := "placeholder"
	tn.call(t, &dest, "getnewaddress")
	tn.call(t, nil, "setlabel", dest, "friend")

	// Send, history.
	var txid string
	tn.call(t, &txid, "sendtoaddress", dest, 1.5)
	var gt map[string]any
	tn.call(t, &gt, "gettransaction", txid)
	if gt["confirmations"].(float64) != 0 || gt["hex"] == nil || gt["fee"].(float64) >= 0 {
		t.Fatalf("gettransaction %v", gt)
	}
	var raw map[string]any
	tn.call(t, &raw, "getrawtransaction", txid, true)
	if raw["fee"].(float64) <= 0 {
		t.Fatalf("mempool fee missing: %v", raw)
	}
	var lt []map[string]any
	tn.call(t, &lt, "listtransactions", "*", 3)
	if len(lt) != 3 || lt[2]["txid"] != txid {
		t.Fatalf("listtransactions %v", lt)
	}
	if err := tn.try(t, nil, "gettransaction", strings.Repeat("ab", 32)); err == nil || !strings.Contains(err.Error(), "-5") {
		t.Fatalf("foreign tx: %v", err)
	}

	// Encryption.
	tn.call(t, nil, "encryptwallet", "pw")
	if err := tn.try(t, nil, "sendtoaddress", dest, 1); err == nil || !strings.Contains(err.Error(), "-13") {
		t.Fatalf("locked send: %v", err)
	}
	if err := tn.try(t, nil, "walletpassphrase", "bad", 10); err == nil || !strings.Contains(err.Error(), "-14") {
		t.Fatalf("bad passphrase: %v", err)
	}
	tn.call(t, nil, "walletpassphrase", "pw", 60)
	var wi map[string]any
	tn.call(t, &wi, "getwalletinfo")
	if wi["encrypted"] != true || wi["unlocked_until"].(float64) == 0 || wi["keypoolsize"].(float64) < 1 {
		t.Fatalf("walletinfo %v", wi)
	}
	tn.call(t, &txid, "sendtoaddress", dest, 1)
	tn.call(t, nil, "walletpassphrasechange", "pw", "pw2")
	tn.call(t, nil, "walletlock")
	if err := tn.try(t, nil, "keypoolrefill"); err == nil || !strings.Contains(err.Error(), "-13") {
		t.Fatalf("keypoolrefill while locked: %v", err)
	}
	bdir := t.TempDir()
	tn.call(t, nil, "backupwallet", filepath.Join(bdir, "w.bak"))
	if _, err := os.Stat(filepath.Join(bdir, "w.bak")); err != nil {
		t.Fatal(err)
	}

	// Mining / chain info.
	var nh float64
	tn.call(t, &nh, "getnetworkhashps", 120, -1, "sha256d")
	if nh <= 0 {
		t.Fatalf("hashps %v", nh)
	}
	tn.call(t, &nh, "getnetworkhashps", 50, "scrypt")
	if nh <= 0 {
		t.Fatalf("hashps (nblocks algo) %v", nh)
	}
	var mi map[string]any
	tn.call(t, &mi, "getmininginfo")
	if mi["algos"].(map[string]any)["kawpow"].(map[string]any)["networkhashps"] == nil {
		t.Fatal("per-algo networkhashps")
	}
	var fee map[string]any
	tn.call(t, &fee, "estimatesmartfee", 6)
	if fee["feerate"].(float64) <= 0 || fee["blocks"].(float64) != 6 {
		t.Fatalf("estimatesmartfee %v", fee)
	}
	tn.call(t, &hashes, "generatetoaddress", 1, addr) // confirms the sends
	var bs map[string]any
	tn.call(t, &bs, "getblockstats", 108)
	if bs["txs"].(float64) != 3 || bs["totalfee"].(float64) <= 0 || bs["blockhash"] != hashes[0] {
		t.Fatalf("getblockstats %v", bs)
	}
	var sel map[string]any
	tn.call(t, &sel, "getblockstats", hashes[0], []string{"totalfee", "txs"})
	if len(sel) != 2 {
		t.Fatalf("selected stats %v", sel)
	}
	var blk map[string]any
	tn.call(t, &blk, "getblock", hashes[0], 3)
	txs := blk["tx"].([]any)
	vin := txs[1].(map[string]any)["vin"].([]any)[0].(map[string]any)
	if vin["prevout"] == nil || txs[1].(map[string]any)["fee"] == nil || blk["subsidy"] == nil || blk["rewardmultiplier"] == nil {
		t.Fatalf("getblock 3: %v", txs[1])
	}
	var us map[string]any
	tn.call(t, &us, "gettxoutsetinfo")
	if us["total_amount"].(float64) <= 0 || us["height"].(float64) != 108 {
		t.Fatalf("gettxoutsetinfo %v", us)
	}
	var sum map[string]any
	tn.call(t, &sum, "getparentregistrysummary")
	if len(sum) == 0 {
		t.Fatal("registry summary empty")
	}
	var bci map[string]any
	tn.call(t, &bci, "getblockchaininfo")
	if bci["pruned"] != false || bci["txindex"] != true || bci["size_on_disk"].(float64) <= 0 {
		t.Fatalf("blockchaininfo %v", bci)
	}
	var mpi map[string]any
	tn.call(t, &mpi, "getmempoolinfo")
	if _, ok := mpi["orphans"]; !ok {
		t.Fatal("orphans count missing")
	}

	// Bans.
	tn.call(t, nil, "setban", "10.0.0.9", "add", 3600)
	if err := tn.try(t, nil, "setban", "10.0.0.9", "add"); err == nil {
		t.Fatal("double ban")
	}
	if err := tn.try(t, nil, "setban", "127.0.0.1", "add"); err == nil {
		t.Fatal("loopback banned")
	}
	var lb []map[string]any
	tn.call(t, &lb, "listbanned")
	if len(lb) != 1 || lb[0]["address"] != "10.0.0.9" {
		t.Fatalf("listbanned %v", lb)
	}
	tn.call(t, nil, "setban", "10.0.0.9", "remove")
	tn.call(t, nil, "setban", "10.0.0.8", "add")
	tn.call(t, nil, "clearbanned")
	tn.call(t, &lb, "listbanned")
	if len(lb) != 0 {
		t.Fatal("clearbanned")
	}

	// Help.
	var h string
	tn.call(t, &h, "help", "walletpassphrase")
	if !strings.HasPrefix(h, "walletpassphrase passphrase timeout") {
		t.Fatalf("help: %q", h)
	}
	tn.call(t, &h, "help")
	if !strings.Contains(h, "Veinium") || !strings.Contains(h, "getblockstats") {
		t.Fatal("help list")
	}
}
