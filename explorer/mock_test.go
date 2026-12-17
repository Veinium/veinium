package explorer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
)

// fakeNode is an in-memory stand-in for veiniumd's read-only RPC surface (getblock verbosity 2 with addresses,
// registry, finality, mempool...). It lets tests build arbitrary chains, including reorgs.
type fakeNode struct {
	mu      sync.Mutex
	chain   []*fakeBlock
	side    map[string]*fakeBlock
	txs     map[string]*RPCTx // main-chain txs
	mempool map[string]*RPCTx
	alerts  []ParentAlert
	reg     map[string][]RegistryEntry
	seq     int
	calls   map[string]int
	fail    bool
	// wallet API
	broadcast  []string  // raw hex received by sendrawtransaction
	rejectNext *RPCError // returned by the next sendrawtransaction
	feeRate    float64   // estimatesmartfee answer (VNM/kB); 0 = method error
	fund       string    // development fund address: coinbases pay it 3 % of the subsidy ("" = no fund output)
}

type fakeBlock struct {
	hash, prev string
	height     int64
	algo       string
	aux        bool
	tag        string
	time       int64
	txs        []*RPCTx
}

func newFakeNode() *fakeNode {
	n := &fakeNode{side: map[string]*fakeBlock{}, txs: map[string]*RPCTx{}, mempool: map[string]*RPCTx{},
		reg: map[string][]RegistryEntry{}, calls: map[string]int{}}
	// genesis: unspendable coinbase
	n.mine("sha256d", "", testAddr(0), nil)
	return n
}

func testAddr(i byte) string {
	var h [20]byte
	h[0], h[19] = i, 0xAA
	return EncodeAddress(0x7f, h)
}

func fakeHash(parts ...any) string {
	s := sha256.Sum256([]byte(fmt.Sprint(parts...)))
	return hex.EncodeToString(s[:])
}

func out(addr string, sat int64, n uint32) RPCOut {
	var o RPCOut
	o.Value = float64(sat) / 1e8
	o.N = n
	o.ScriptPubKey.Address = addr
	o.ScriptPubKey.Type = "pubkeyhash"
	if addr == "" {
		o.ScriptPubKey.Type = "nulldata"
	}
	return o
}

// coinbase builds a coinbase paying subsidy+fees to addr, minus the 3 % development fund output (flagged like the
// node does) when n.fund is set.
func (n *fakeNode) coinbase(height int64, addr string, subsidy, fees int64) *RPCTx {
	n.seq++
	t := &RPCTx{TxID: fakeHash("cb", height, n.seq), Size: 120, Vin: []RPCVin{{Coinbase: "03abcdef"}},
		Vout: []RPCOut{out(addr, subsidy+fees, 0)}}
	if n.fund != "" && height > 0 {
		f := subsidy * 3 / 100
		t.Vout[0] = out(addr, subsidy+fees-f, 0)
		fo := out(n.fund, f, 1)
		fo.DevFund = true
		t.Vout = append(t.Vout, fo)
	}
	return t
}

// spend builds a tx spending (txid,n) into outputs.
func (n *fakeNode) spend(ins [][2]any, outs ...RPCOut) *RPCTx {
	n.seq++
	t := &RPCTx{TxID: fakeHash("tx", n.seq), Size: 225}
	for _, in := range ins {
		t.Vin = append(t.Vin, RPCVin{TxID: in[0].(string), Vout: uint32(in[1].(int))})
	}
	t.Vout = outs
	return t
}

// mine appends a block on the tip. extra txs follow the coinbase. Returns the block.
func (n *fakeNode) mine(algo, tag, miner string, extra []*RPCTx) *fakeBlock {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.mineOn(len(n.chain)-1, algo, tag, miner, extra, "")
}

// mineOn builds a block on top of height `on` (truncating anything above: reorg). salt changes the hash.
func (n *fakeNode) mineOn(on int, algo, tag, miner string, extra []*RPCTx, salt string) *fakeBlock {
	for len(n.chain) > on+1 { // reorg: drop blocks above
		b := n.chain[len(n.chain)-1]
		for _, t := range b.txs {
			delete(n.txs, t.TxID)
		}
		n.side[b.hash] = b
		n.chain = n.chain[:len(n.chain)-1]
	}
	h := int64(len(n.chain))
	prev := ""
	if h > 0 {
		prev = n.chain[h-1].hash
	}
	b := &fakeBlock{height: h, prev: prev, algo: algo, aux: tag != "", tag: tag, time: 1765000000 + h*60}
	b.hash = fakeHash("blk", h, prev, algo, tag, salt, n.seq)
	var fees int64
	for _, t := range extra {
		fees += n.feeOf(t)
	}
	b.txs = append([]*RPCTx{n.coinbase(h, miner, 10*CoinUnit, fees)}, extra...)
	for _, t := range b.txs {
		t.BlockHash = b.hash
		n.txs[t.TxID] = t
		delete(n.mempool, t.TxID)
	}
	n.chain = append(n.chain, b)
	if tag != "" {
		e := RegistryEntry{Tag: tag, ParentHash: fakeHash("parent", tag, h, salt), ParentPrev: fakeHash("pprev", tag, h),
			ParentHeight: 1000 + h, VeinHeight: h, VeinHash: b.hash}
		n.reg[tag] = append(n.reg[tag], e)
	}
	return b
}

func (n *fakeNode) feeOf(t *RPCTx) int64 {
	var in, o int64
	for _, i := range t.Vin {
		if p := n.txs[i.TxID]; p != nil && int(i.Vout) < len(p.Vout) {
			in += Sat(p.Vout[i.Vout].Value)
		}
	}
	for _, v := range t.Vout {
		o += Sat(v.Value)
	}
	return in - o
}

func (n *fakeNode) find(hash string) *fakeBlock {
	for _, b := range n.chain {
		if b.hash == hash {
			return b
		}
	}
	return n.side[hash]
}

func (n *fakeNode) blockJSON(b *fakeBlock, verbosity int) map[string]any {
	conf := int64(-1)
	if int(b.height) < len(n.chain) && n.chain[b.height] == b {
		conf = int64(len(n.chain)) - b.height
	}
	m := map[string]any{"hash": b.hash, "confirmations": conf, "height": b.height, "version": 1, "algo": b.algo,
		"auxpow": b.aux, "merkleroot": fakeHash("mr", b.hash), "time": b.time, "mediantime": b.time - 300, "nonce": 7,
		"bits": "207fffff", "difficulty": 4.6e-10, "chainwork": fmt.Sprintf("%064x", b.height+1), "final": conf > 12,
		"size": 300 + 200*len(b.txs), "nTx": len(b.txs)}
	if b.prev != "" {
		m["previousblockhash"] = b.prev
	}
	if conf > 1 {
		m["nextblockhash"] = n.chain[b.height+1].hash
	}
	if verbosity >= 2 {
		var txs []any
		for _, t := range b.txs {
			cp := *t
			cp.Confirmations = conf
			cp.Time = b.time
			txs = append(txs, cp)
		}
		m["tx"] = txs
	} else {
		var ids []string
		for _, t := range b.txs {
			ids = append(ids, t.TxID)
		}
		m["tx"] = ids
	}
	if b.aux {
		m["auxpowdata"] = map[string]any{"parentchaintag": b.tag, "parenthash": fakeHash("parent", b.tag, b.height),
			"parentprevhash": fakeHash("pprev", b.tag, b.height), "parentheight": 1000 + b.height, "chainindex": 0,
			"chainbranchlen": 0, "coinbasebranchlen": 2}
	}
	return m
}

func (n *fakeNode) Call(ctx context.Context, method string, params []any, outv any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	n.mu.Lock()
	n.calls[method]++
	if n.fail {
		n.mu.Unlock()
		return fmt.Errorf("rpc: connection refused")
	}
	res, err := n.call(method, params)
	n.mu.Unlock()
	if err != nil {
		return err
	}
	if outv == nil {
		return nil
	}
	raw, _ := json.Marshal(res)
	return json.Unmarshal(raw, outv)
}

func pstr(p []any, i int) string {
	if i < len(p) {
		s, _ := p[i].(string)
		return s
	}
	return ""
}

func pint(p []any, i int, def int64) int64 {
	if i >= len(p) {
		return def
	}
	switch v := p[i].(type) {
	case int:
		return int64(v)
	case int64:
		return v
	case float64:
		return int64(v)
	case bool:
		if v {
			return 1
		}
		return 0
	}
	return def
}

func (n *fakeNode) call(method string, p []any) (any, error) {
	tip := n.chain[len(n.chain)-1]
	switch method {
	case "getblockcount":
		return tip.height, nil
	case "getbestblockhash":
		return tip.hash, nil
	case "getblockhash":
		h := pint(p, 0, -1)
		if h < 0 || h >= int64(len(n.chain)) {
			return nil, &RPCError{-8, "Block height out of range"}
		}
		return n.chain[h].hash, nil
	case "getblock", "getblockheader":
		b := n.find(pstr(p, 0))
		if b == nil {
			return nil, &RPCError{-5, "Block not found"}
		}
		v := int(pint(p, 1, 1))
		if method == "getblockheader" {
			v = 1
		}
		return n.blockJSON(b, v), nil
	case "getrawtransaction":
		id := pstr(p, 0)
		if t, ok := n.mempool[id]; ok {
			return t, nil
		}
		t, ok := n.txs[id]
		if !ok {
			return nil, &RPCError{-5, "No such mempool or blockchain transaction"}
		}
		cp := *t
		b := n.find(t.BlockHash)
		cp.Confirmations = int64(len(n.chain)) - b.height
		cp.Time = b.time
		return cp, nil
	case "getblockchaininfo":
		var lf any
		if tip.height >= 12 {
			lf = map[string]any{"hash": n.chain[tip.height-12].hash, "height": tip.height - 12}
		}
		return map[string]any{"chain": "regtest", "blocks": tip.height, "headers": tip.height, "bestblockhash": tip.hash,
			"initialblockdownload": false, "mediantime": tip.time, "lastfinal": lf}, nil
	case "getmininginfo":
		return map[string]any{"blocks": tip.height, "algos": map[string]any{
			"sha256d": map[string]any{"difficulty": 1.5, "bits": "1d00ffff", "reward": 8.5, "rewardsat": 850000000, "family": "asic", "direct": true},
			"scrypt":  map[string]any{"difficulty": 0.002, "bits": "1e0fffff", "reward": 9.75, "rewardsat": 975000000, "family": "asic", "direct": true},
			"kawpow":  map[string]any{"difficulty": 0.25, "bits": "1e00ffff", "reward": 14.2, "rewardsat": 1420000000, "family": "gpu", "direct": false},
		}}, nil
	case "getfinality":
		var lf any
		if tip.height >= 12 {
			lf = map[string]any{"hash": n.chain[tip.height-12].hash, "height": tip.height - 12}
		}
		return map[string]any{"finalitydepth": 10, "finalityperfamily": 2, "finalityfamilies": 2, "tipheight": tip.height, "lastfinal": lf}, nil
	case "getparentalerts":
		if n.alerts == nil {
			return []any{}, nil
		}
		return n.alerts, nil
	case "getparentregistry":
		if len(p) == 0 {
			m := map[string]int{}
			for k, v := range n.reg {
				m[k] = len(v)
			}
			return m, nil
		}
		es := n.reg[pstr(p, 0)]
		if c := int(pint(p, 1, 100)); len(es) > c {
			es = es[len(es)-c:]
		}
		if es == nil {
			return []any{}, nil
		}
		return es, nil
	case "getnetworkinfo":
		return map[string]any{"connections": 2, "connections_in": 1, "connections_out": 1, "subversion": "/veiniumd:1.0.0/", "relayfee": 0.00001}, nil
	case "estimatesmartfee":
		if n.feeRate == 0 {
			return nil, &RPCError{-32601, "Method not found"}
		}
		return map[string]any{"feerate": n.feeRate, "blocks": pint(p, 0, 6)}, nil
	case "sendrawtransaction":
		if e := n.rejectNext; e != nil {
			n.rejectNext = nil
			return nil, e
		}
		hx := pstr(p, 0)
		n.broadcast = append(n.broadcast, hx)
		return fakeHash("raw", hx), nil
	case "getpeerinfo":
		return []any{map[string]any{"id": 1, "addr": "127.0.0.1:27740", "inbound": false, "subver": "/veiniumd:1.0.0/", "synced_headers": tip.height, "pingtime": 0.012}}, nil
	case "getmempoolinfo":
		return map[string]any{"size": len(n.mempool), "bytes": 225 * len(n.mempool)}, nil
	case "getrawmempool":
		if pint(p, 0, 0) == 0 {
			ids := []string{}
			for id := range n.mempool {
				ids = append(ids, id)
			}
			return ids, nil
		}
		m := map[string]any{}
		for id, t := range n.mempool {
			m[id] = map[string]any{"size": t.Size, "fee": 0.0001, "time": 1765000000}
		}
		return m, nil
	}
	return nil, &RPCError{-32601, "Method not found"}
}
