package rpc_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node"
	"github.com/Veinium/veinium/node/internal/testutil"
	"github.com/Veinium/veinium/node/mining"
	"github.com/Veinium/veinium/pow"
)

type tnode struct {
	n    *node.Node
	url  string
	user string
	pass string
	clk  *testutil.Clock
}

func startNode(t *testing.T, user, pass string) *tnode {
	t.Helper()
	clk := testutil.NewClock()
	clk.Step = 45 // every Now() call advances: ~2 calls per mined block -> ~90 s per block
	n, err := node.New(node.Config{Network: "regtest", DataDir: t.TempDir(), Listen: true, ListenAddr: "127.0.0.1",
		Port: -1, RPCPort: -1, RPCUser: user, RPCPassword: pass, Log: testutil.Logger(t), DialInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	n.Chain.Now = clk.Now
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Stop)
	u, p := n.RPC.Credentials()
	return &tnode{n: n, url: "http://" + n.RPC.Addr().String() + "/", user: u, pass: p, clk: clk}
}

type rpcResp struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int
		Message string
	} `json:"error"`
	ID      json.RawMessage `json:"id"`
	JSONRPC string          `json:"jsonrpc"`
}

func (tn *tnode) post(t *testing.T, body string, user, pass string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest("POST", tn.url, strings.NewReader(body))
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// call invokes method and decodes the result into out (if non-nil). Fails the test on RPC errors.
func (tn *tnode) call(t *testing.T, out any, method string, params ...any) {
	t.Helper()
	if err := tn.try(t, out, method, params...); err != nil {
		t.Fatalf("%s: %v", method, err)
	}
}

func (tn *tnode) try(t *testing.T, out any, method string, params ...any) error {
	t.Helper()
	if params == nil {
		params = []any{}
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "1.0", "id": 7, "method": method, "params": params})
	_, raw := tn.post(t, string(body), tn.user, tn.pass)
	var r rpcResp
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("%s: bad response %s", method, raw)
	}
	if r.Error != nil {
		return fmt.Errorf("code %d: %s", r.Error.Code, r.Error.Message)
	}
	if out != nil {
		if err := json.Unmarshal(r.Result, out); err != nil {
			t.Fatalf("%s: decode %s: %v", method, r.Result, err)
		}
	}
	return nil
}

func TestAuthAndProtocol(t *testing.T) {
	tn := startNode(t, "alice", "s3cret")
	// No / wrong credentials.
	if st, _ := tn.post(t, `{"method":"getblockcount","params":[],"id":1}`, "", ""); st != http.StatusUnauthorized {
		t.Fatalf("no auth: status %d", st)
	}
	if st, _ := tn.post(t, `{"method":"getblockcount","params":[],"id":1}`, "alice", "wrong"); st != http.StatusUnauthorized {
		t.Fatalf("wrong pass: status %d", st)
	}
	// JSON-RPC 1.0 success.
	st, raw := tn.post(t, `{"jsonrpc":"1.0","method":"getblockcount","params":[],"id":"x"}`, "alice", "s3cret")
	if st != 200 || string(bytes.TrimSpace(raw)) != `{"result":0,"error":null,"id":"x"}` {
		t.Fatalf("1.0 success: %d %s", st, raw)
	}
	// JSON-RPC 1.0 unknown method: Bitcoin returns HTTP 404 with an error object.
	st, raw = tn.post(t, `{"method":"nope","params":[],"id":2}`, "alice", "s3cret")
	if st != 404 || !strings.Contains(string(raw), `"error":{"code":-32601,"message":"Method not found"}`) || !strings.Contains(string(raw), `"result":null`) {
		t.Fatalf("1.0 not found: %d %s", st, raw)
	}
	// Application error: HTTP 500 + code.
	st, raw = tn.post(t, `{"method":"getblockhash","params":[99],"id":3}`, "alice", "s3cret")
	if st != 500 || !strings.Contains(string(raw), `"code":-8`) {
		t.Fatalf("1.0 app error: %d %s", st, raw)
	}
	// JSON-RPC 2.0: status 200, no "error" on success, no "result" on error.
	st, raw = tn.post(t, `{"jsonrpc":"2.0","method":"getblockcount","params":[],"id":4}`, "alice", "s3cret")
	if st != 200 || string(bytes.TrimSpace(raw)) != `{"jsonrpc":"2.0","result":0,"id":4}` {
		t.Fatalf("2.0 success: %d %s", st, raw)
	}
	st, raw = tn.post(t, `{"jsonrpc":"2.0","method":"nope","id":5}`, "alice", "s3cret")
	if st != 200 || strings.Contains(string(raw), `"result"`) || !strings.Contains(string(raw), `-32601`) {
		t.Fatalf("2.0 error: %d %s", st, raw)
	}
	// Batch.
	st, raw = tn.post(t, `[{"method":"getblockcount","id":1},{"method":"getbestblockhash","id":2},{"method":"x","id":3}]`, "alice", "s3cret")
	var batch []rpcResp
	if st != 200 || json.Unmarshal(raw, &batch) != nil || len(batch) != 3 || batch[2].Error == nil || batch[0].Error != nil {
		t.Fatalf("batch: %d %s", st, raw)
	}
	// Parse error.
	st, raw = tn.post(t, `{not json`, "alice", "s3cret")
	if !strings.Contains(string(raw), `-32700`) {
		t.Fatalf("parse error: %d %s", st, raw)
	}
}

func TestCookieAuth(t *testing.T) {
	tn := startNode(t, "", "")
	raw, err := os.ReadFile(filepath.Join(tn.n.Cfg.DataDir, ".cookie"))
	if err != nil {
		t.Fatal(err)
	}
	u, p, _ := strings.Cut(string(raw), ":")
	if u != "__cookie__" || len(p) != 64 {
		t.Fatalf("cookie %q", raw)
	}
	if st, _ := tn.post(t, `{"method":"getblockcount","id":1}`, u, p); st != 200 {
		t.Fatalf("cookie auth failed: %d", st)
	}
	tn.n.Stop()
	if _, err := os.Stat(filepath.Join(tn.n.Cfg.DataDir, ".cookie")); !os.IsNotExist(err) {
		t.Fatal("cookie not removed on shutdown")
	}
}

func TestAllMethods(t *testing.T) {
	tn := startNode(t, "u", "p")
	p := tn.n.Params

	var addr string
	tn.call(t, &addr, "getnewaddress")
	var va map[string]any
	tn.call(t, &va, "validateaddress", addr)
	if va["isvalid"] != true || va["ismine"] != true {
		t.Fatalf("validateaddress %v", va)
	}
	tn.call(t, &va, "validateaddress", "Vxxxxinvalid")
	if va["isvalid"] != false {
		t.Fatal("invalid address reported valid")
	}

	var hashes []string
	tn.call(t, &hashes, "generatetoaddress", 110, addr)
	if len(hashes) != 110 {
		t.Fatalf("generated %d", len(hashes))
	}
	var count int64
	tn.call(t, &count, "getblockcount")
	if count != 110 {
		t.Fatalf("count %d", count)
	}
	var best, h5 string
	tn.call(t, &best, "getbestblockhash")
	if best != hashes[109] {
		t.Fatal("best hash mismatch")
	}
	tn.call(t, &h5, "getblockhash", 5)
	if h5 != hashes[4] {
		t.Fatal("getblockhash mismatch")
	}

	// getblock in every verbosity.
	var hexBlock string
	tn.call(t, &hexBlock, "getblock", h5, 0)
	rb, _ := hex.DecodeString(hexBlock)
	blk, err := types.DeserializeBlock(bytes.NewReader(rb))
	if err != nil || blk.Hash().String() != h5 {
		t.Fatal("getblock raw")
	}
	tn.call(t, &hexBlock, "getblock", h5, false)
	var bj map[string]any
	tn.call(t, &bj, "getblock", h5)
	if bj["height"].(float64) != 5 || bj["confirmations"].(float64) != 106 || bj["algo"] == nil {
		t.Fatalf("getblock json %v", bj)
	}
	tn.call(t, &bj, "getblock", h5, 2)
	if _, ok := bj["tx"].([]any)[0].(map[string]any); !ok {
		t.Fatal("getblock verbosity 2")
	}
	tn.call(t, &bj, "getblockheader", h5)
	if err := tn.try(t, nil, "getblock", strings.Repeat("00", 32)); err == nil || !strings.Contains(err.Error(), "-5") {
		t.Fatalf("unknown block: %v", err)
	}

	var info map[string]any
	tn.call(t, &info, "getblockchaininfo")
	if info["chain"] != "regtest" || info["blocks"].(float64) != 110 {
		t.Fatalf("getblockchaininfo %v", info)
	}
	var diff float64
	tn.call(t, &diff, "getdifficulty")
	tn.call(t, &diff, "getdifficulty", "scrypt")
	if diff <= 0 {
		t.Fatal("difficulty")
	}
	tn.call(t, &info, "getmininginfo")
	if info["algos"].(map[string]any)["kawpow"] == nil {
		t.Fatalf("getmininginfo %v", info)
	}
	tn.call(t, &info, "getnetworkinfo")
	var peers []any
	tn.call(t, &peers, "getpeerinfo")
	tn.call(t, &count, "getconnectioncount")
	if err := tn.try(t, nil, "addnode", "127.0.0.1:1"); err == nil {
		t.Fatal("addnode to a closed port succeeded")
	}

	// Wallet.
	var bal float64
	tn.call(t, &bal, "getbalance")
	if bal <= 0 {
		t.Fatalf("balance %v", bal)
	}
	var wi map[string]any
	tn.call(t, &wi, "getwalletinfo")
	var unspent []map[string]any
	tn.call(t, &unspent, "listunspent")
	if len(unspent) == 0 {
		t.Fatal("listunspent empty")
	}
	dest := consensus.EncodeAddress([20]byte{0x42}, p)
	var txid string
	tn.call(t, &txid, "sendtoaddress", dest, 1.5)
	if err := tn.try(t, nil, "sendtoaddress", dest, 1000000); err == nil || !strings.Contains(err.Error(), "-6") {
		t.Fatalf("insufficient funds error: %v", err)
	}
	if err := tn.try(t, nil, "sendtoaddress", "bogus", 1); err == nil || !strings.Contains(err.Error(), "-5") {
		t.Fatalf("bad address error: %v", err)
	}
	var mpi map[string]any
	tn.call(t, &mpi, "getmempoolinfo")
	if mpi["size"].(float64) != 1 {
		t.Fatalf("mempool %v", mpi)
	}
	var rawmp []string
	tn.call(t, &rawmp, "getrawmempool")
	if len(rawmp) != 1 || rawmp[0] != txid {
		t.Fatal("getrawmempool")
	}
	var txhex string
	tn.call(t, &txhex, "getrawtransaction", txid)
	var txj map[string]any
	tn.call(t, &txj, "getrawtransaction", txid, true)
	if txj["vout"].([]any)[0].(map[string]any)["value"].(float64) != 1.5 {
		t.Fatalf("tx json %v", txj)
	}
	// Re-sending the same raw tx is idempotent; a mangled one is rejected.
	var txid2 string
	tn.call(t, &txid2, "sendrawtransaction", txhex)
	if txid2 != txid {
		t.Fatal("sendrawtransaction id")
	}
	if err := tn.try(t, nil, "sendrawtransaction", "00"); err == nil || !strings.Contains(err.Error(), "-22") {
		t.Fatalf("decode error: %v", err)
	}
	// A fresh tx through sendrawtransaction.
	ctx, _, err := tn.n.Wallet.CreateSend(dest, 2*consensus.CoinUnit)
	if err != nil {
		t.Fatal(err)
	}
	tn.call(t, &txid2, "sendrawtransaction", hex.EncodeToString(ctx.Bytes()))

	// getblocktemplate + submitblock (pool-style: build our own coinbase from the template).
	var gbt map[string]any
	tn.call(t, &gbt, "getblocktemplate", map[string]any{"algo": "scrypt", "rules": []string{"segwit"}})
	b := blockFromTemplate(t, gbt, consensus.P2PKHScript([20]byte{0x77}))
	if len(b.Txs) != 3 {
		t.Fatalf("template txs %d", len(b.Txs))
	}
	var sres any
	tn.call(t, &sres, "submitblock", hex.EncodeToString(b.Bytes()))
	if sres != nil {
		t.Fatalf("submitblock: %v", sres)
	}
	tn.call(t, &sres, "submitblock", hex.EncodeToString(b.Bytes()))
	if sres != "duplicate" {
		t.Fatalf("resubmit: %v", sres)
	}
	tn.call(t, &txj, "getrawtransaction", txid, 1)
	if txj["confirmations"].(float64) != 1 {
		t.Fatalf("confirmed tx %v", txj)
	}
	for _, a := range []string{"kawpow", "equihash200", "equihash144", "randomx"} {
		if err := tn.try(t, nil, "getblocktemplate", map[string]any{"algo": a}); err == nil {
			t.Fatalf("%s gbt should fail (merged-mined only)", a)
		}
	}
	for _, a := range []string{"x11", "groestl"} {
		var gbt map[string]any
		tn.call(t, &gbt, "getblocktemplate", map[string]any{"algo": a})
		if gbt["algo"] != a {
			t.Fatalf("gbt %s: %v", a, gbt["algo"])
		}
	}
	var mi map[string]any
	tn.call(t, &mi, "getmininginfo")
	if algos := mi["algos"].(map[string]any); len(algos) != types.NumAlgos ||
		algos["randomx"].(map[string]any)["parentformat"] != "monero" || algos["groestl"].(map[string]any)["direct"] != true {
		t.Fatalf("getmininginfo algos: %v", mi["algos"])
	}

	// createauxblock + submitauxblock (Veinium layout), for bitcoin80 (sha256d, x11, groestl) and kawpow parents.
	for _, algo := range []string{"sha256d", "kawpow", "x11", "groestl"} {
		var ab map[string]any
		tn.call(t, &ab, "createauxblock", addr, algo)
		for _, k := range []string{"hash", "chainid", "previousblockhash", "coinbasevalue", "bits", "height", "target", "_target"} {
			if _, ok := ab[k]; !ok {
				t.Fatalf("createauxblock missing %s: %v", k, ab)
			}
		}
		if uint32(ab["chainid"].(float64)) != p.ChainID {
			t.Fatal("chainid")
		}
		var again map[string]any
		tn.call(t, &again, "createauxblock", addr, algo)
		if again["hash"] != ab["hash"] {
			t.Fatal("createauxblock not cached for the same tip")
		}
		h, _ := types.HashFromString(ab["hash"].(string))
		a, _ := types.AlgoFromName(algo)
		target, _ := new(big.Int).SetString(ab["target"].(string), 16)
		aux, err := mining.FakeParentAuxPow(h, a, target, "TST", int64(ab["height"].(float64)), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		var ok bool
		tn.call(t, &ok, "submitauxblock", ab["hash"], hex.EncodeToString(aux.Bytes()))
		if !ok {
			t.Fatalf("submitauxblock %s returned false", algo)
		}
		tn.call(t, &best, "getbestblockhash")
		if best != ab["hash"] {
			t.Fatal("aux block not tip")
		}
	}
	// Namecoin layout + explicit tag via getauxblock.
	var ab map[string]any
	tn.call(t, &ab, "getauxblock")
	h, _ := types.HashFromString(ab["hash"].(string))
	target, _ := new(big.Int).SetString(ab["target"].(string), 16)
	aux, err := mining.FakeParentAuxPow(h, types.AlgoSHA256D, target, "", int64(ab["height"].(float64)), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var ok bool
	tn.call(t, &ok, "submitauxblock", ab["hash"], namecoinHex(aux), "NMC")
	if !ok {
		t.Fatal("namecoin-layout submitauxblock failed")
	}
	// Unknown hash / bad auxpow.
	if err := tn.try(t, nil, "submitauxblock", strings.Repeat("11", 32), "00"); err == nil {
		t.Fatal("unknown aux hash accepted")
	}
	// Rejections return BIP22-style reason strings.
	var reason string
	tn.call(t, &reason, "submitauxblock", ab["hash"], namecoinHex(aux), "NMC") // same block again
	if reason != "duplicate" {
		t.Fatalf("resubmit reason %q", reason)
	}
	tn.call(t, &ab, "createauxblock", addr, "scrypt")
	tn.call(t, &reason, "submitauxblock", ab["hash"], hex.EncodeToString(aux.Bytes())) // proof for another block
	if !strings.HasPrefix(reason, "bad-auxpow") {
		t.Fatalf("wrong auxpow reason %q", reason)
	}
	tn.call(t, &reason, "submitauxblock", ab["hash"], "00")
	if !strings.HasPrefix(reason, "bad-auxpow") {
		t.Fatalf("undecodable auxpow reason %q", reason)
	}
	if err := tn.try(t, nil, "submitauxblock", ab["hash"], "zz"); err == nil || !strings.Contains(err.Error(), "-22") {
		t.Fatalf("invalid hex: %v", err)
	}
	{
		h, _ := types.HashFromString(ab["hash"].(string))
		target, _ := new(big.Int).SetString(ab["target"].(string), 16)
		weak := auxWithPrevCmp(t, h, types.AlgoScrypt, target, "LTC", 1, 9, false) // parent hash ABOVE the target
		tn.call(t, &reason, "submitauxblock", ab["hash"], hex.EncodeToString(weak.Bytes()))
		if reason != "high-hash" {
			t.Fatalf("weak parent reason %q", reason)
		}
	}

	// Registry: two scrypt-parent observations at the same parent height with different parent prev -> alert.
	for i, prevByte := range []byte{1, 2} {
		tn.call(t, &ab, "createauxblock", addr, []string{"scrypt", "sha256d"}[i])
		h, _ := types.HashFromString(ab["hash"].(string))
		target, _ := new(big.Int).SetString(ab["target"].(string), 16)
		a, _ := types.AlgoFromName(ab["algo"].(string))
		aux := auxWithPrev(t, h, a, target, "DOGE", 5000, prevByte)
		tn.call(t, &ok, "submitauxblock", ab["hash"], hex.EncodeToString(aux.Bytes()))
		if !ok {
			t.Fatal("registry aux block rejected")
		}
	}
	var reg []map[string]any
	tn.call(t, &reg, "getparentregistry", "DOGE")
	if len(reg) != 2 || reg[0]["parentheight"].(float64) != 5000 {
		t.Fatalf("registry %v", reg)
	}
	var tags map[string]any
	tn.call(t, &tags, "getparentregistry")
	if tags["TST"] == nil || tags["NMC"] == nil {
		t.Fatalf("registry tags %v", tags)
	}
	var alerts []map[string]any
	tn.call(t, &alerts, "getparentalerts")
	if len(alerts) != 1 || alerts[0]["tag"] != "DOGE" {
		t.Fatalf("alerts %v", alerts)
	}

	// Finality.
	// Finality needs 2 blocks of each of 2 families: add a second GPU (kawpow, merged-mined) block.
	var kh []string
	tn.call(t, &kh, "generatetoaddress", 1, addr, "kawpow")
	var fin map[string]any
	tn.call(t, &fin, "getfinality")
	tn.call(t, &fin, "getfinality", hashes[0])
	if fin["final"] != true {
		t.Fatalf("height-1 block should be final now: %v", fin)
	}

	// Regtest CPU mining of the new algos: x11 / groestl direct, randomx merged from a synthetic Monero parent
	// (light mode); equihash has no CPU solver.
	for _, a := range []string{"x11", "groestl", "randomx"} {
		var gh []string
		tn.call(t, &gh, "generatetoaddress", 1, addr, a)
		var bj map[string]any
		tn.call(t, &bj, "getblock", gh[0])
		if bj["algo"] != a {
			t.Fatalf("generatetoaddress %s mined %v", a, bj["algo"])
		}
	}
	if err := tn.try(t, nil, "generatetoaddress", 1, addr, "equihash200"); err == nil {
		t.Fatal("equihash generatetoaddress should fail")
	}

	var helpTxt string
	tn.call(t, &helpTxt, "help")
	if !strings.Contains(helpTxt, "submitauxblock") {
		t.Fatal("help")
	}
	var up int64
	tn.call(t, &up, "uptime")

	var msg string
	tn.call(t, &msg, "stop")
	select {
	case <-tn.n.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not shut the node down")
	}
}

func blockFromTemplate(t *testing.T, g map[string]any, payout []byte) *types.Block {
	t.Helper()
	height := int64(g["height"].(float64))
	// As a pool does: coinbasevalue is the total; the mandatory devfund output is paid out of it.
	df := g["devfund"].(map[string]any)
	fund := int64(df["amount"].(float64))
	cb := consensus.CreateCoinbase(height, int64(g["coinbasevalue"].(float64))-fund, payout, consensus.PushData([]byte("pool")))
	if fund > 0 {
		script, _ := hex.DecodeString(df["script"].(string))
		cb.Outputs = append(cb.Outputs, types.TxOut{Value: fund, ScriptPubKey: script})
	}
	b := &types.Block{Txs: []*types.Tx{cb}}
	for _, x := range g["transactions"].([]any) {
		raw, _ := hex.DecodeString(x.(map[string]any)["data"].(string))
		tx, err := types.DeserializeTx(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		b.Txs = append(b.Txs, tx)
	}
	prev, _ := types.HashFromString(g["previousblockhash"].(string))
	var bits uint32
	fmt.Sscanf(g["bits"].(string), "%08x", &bits)
	b.Header = types.Header{Version: int32(g["version"].(float64)), PrevBlock: prev, Time: uint32(g["curtime"].(float64)), Bits: bits}
	b.Header.MerkleRoot = b.TxMerkleRoot()
	if err := mining.SolveDirect(b, 1<<24); err != nil {
		t.Fatal(err)
	}
	return b
}

// namecoinHex serializes aux in the Namecoin CAuxPow layout.
func namecoinHex(a *types.AuxPow) string {
	var w bytes.Buffer
	w.Write(a.ParentCoinbase)
	w.Write(make([]byte, 32)) // hashBlock (unused)
	types.WriteVarInt(&w, uint64(len(a.CoinbaseBranch)))
	for _, h := range a.CoinbaseBranch {
		w.Write(h[:])
	}
	binary.Write(&w, binary.LittleEndian, a.CoinbaseIndex)
	types.WriteVarInt(&w, uint64(len(a.ChainBranch)))
	for _, h := range a.ChainBranch {
		w.Write(h[:])
	}
	binary.Write(&w, binary.LittleEndian, a.ChainIndex)
	w.Write(a.ParentHeader)
	return hex.EncodeToString(w.Bytes())
}

// auxWithPrev builds a sha256d/scrypt AuxPoW whose parent header has a chosen prev hash and BIP34 height.
func auxWithPrev(t *testing.T, h types.Hash, algo int, target *big.Int, tag string, parentHeight int64, prevByte byte) *types.AuxPow {
	t.Helper()
	return auxWithPrevCmp(t, h, algo, target, tag, parentHeight, prevByte, true)
}

// auxWithPrevCmp grinds the parent until its PoW is below (meet=true) or above (meet=false) the target.
func auxWithPrevCmp(t *testing.T, h types.Hash, algo int, target *big.Int, tag string, parentHeight int64, prevByte byte, meet bool) *types.AuxPow {
	t.Helper()
	ss := append(consensus.BIP34HeightScript(parentHeight), consensus.PushData(consensus.BuildAuxCommitment(h, 1, 0))...)
	cb := &types.Tx{Version: 1, Inputs: []types.TxIn{{Prev: types.OutPoint{Index: 0xffffffff}, ScriptSig: ss, Sequence: 0xffffffff}},
		Outputs: []types.TxOut{{Value: 1, ScriptPubKey: []byte{0x51}}}}
	ph := types.Header{Version: 2, MerkleRoot: cb.TxID(), Time: 1, Bits: 0x207fffff}
	ph.PrevBlock[0] = prevByte
	for i := 0; i < 1<<20; i++ {
		hh, err := pow.Hash(algo, ph.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if (pow.HashToBig(hh).Cmp(target) <= 0) == meet {
			a := &types.AuxPow{ParentCoinbase: cb.Bytes(), ChainIndex: consensus.ExpectedChainIndex(0, consensus.VeinChainID, 1), ParentHeader: ph.Bytes()}
			copy(a.ParentChainTag[:], tag)
			return a
		}
		ph.Nonce++
	}
	t.Fatal("no aux solution")
	return nil
}
