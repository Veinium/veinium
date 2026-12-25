// Package mocknode is a tiny in-memory stand-in for veiniumd's mining RPC surface, used to unit-test the tools
// (mergesim, loadtest) without a real node. It validates AuxPoW independently with tools/mm (SPEC §3),
// enforces MaxConsecutive (SPEC §5) and keeps a toy parent registry (SPEC §8). It is NOT consensus code.
package mocknode

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/tools/mm"
)

// Node is the mock.
type Node struct {
	mu             sync.Mutex
	Bits           uint32
	MaxConsecutive int
	chain          []*types.Block
	byHash         map[types.Hash]int
	pending        map[types.Hash]*types.Block
	registry       map[string]types.Hash // tag|height -> parent prev hash
	Alerts         []map[string]interface{}
	counter        int
}

// New creates a mock with a genesis block.
func New() *Node {
	n := &Node{Bits: 0x207fffff, MaxConsecutive: 6, byHash: map[types.Hash]int{}, pending: map[types.Hash]*types.Block{},
		registry: map[string]types.Hash{}}
	g := &types.Block{Header: types.Header{Version: 1, Time: 1700000000, Bits: n.Bits}}
	g.Txs = []*types.Tx{mm.BuildParentCoinbase(mm.CoinbaseParams{Height: 0, Value: 0})}
	g.Header.MerkleRoot = g.TxMerkleRoot()
	n.chain = append(n.chain, g)
	n.byHash[g.Hash()] = 0
	return n
}

func (n *Node) tip() *types.Block { return n.chain[len(n.chain)-1] }

// Height returns the chain height.
func (n *Node) Height() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.chain) - 1
}

// Algos returns the algo of each block (index = height).
func (n *Node) Algos() []int {
	n.mu.Lock()
	defer n.mu.Unlock()
	var r []int
	for _, b := range n.chain {
		r = append(r, b.Header.Algo())
	}
	return r
}

type req struct {
	ID     interface{}       `json:"id"`
	Method string            `json:"method"`
	Params []json.RawMessage `json:"params"`
}

func (n *Node) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var q req
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	res, err := n.call(q.Method, q.Params)
	out := map[string]interface{}{"id": q.ID, "result": res, "error": nil}
	if err != nil {
		out["result"] = nil
		out["error"] = map[string]interface{}{"code": -1, "message": err.Error()}
		w.WriteHeader(500)
	}
	_ = json.NewEncoder(w).Encode(out)
}

func str(p []json.RawMessage, i int) string {
	if i >= len(p) {
		return ""
	}
	var s string
	if json.Unmarshal(p[i], &s) != nil {
		return string(p[i])
	}
	return s
}

func (n *Node) call(method string, p []json.RawMessage) (interface{}, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch method {
	case "getblockcount":
		return len(n.chain) - 1, nil
	case "getbestblockhash":
		return n.tip().Hash().String(), nil
	case "getblockhash":
		var h int
		_ = json.Unmarshal(p[0], &h)
		if h < 0 || h >= len(n.chain) {
			return nil, fmt.Errorf("height out of range")
		}
		return n.chain[h].Hash().String(), nil
	case "getblock":
		h, err := types.HashFromString(str(p, 0))
		if err != nil {
			return nil, err
		}
		i, ok := n.byHash[h]
		if !ok {
			return nil, fmt.Errorf("block not found")
		}
		return hex.EncodeToString(n.chain[i].Bytes()), nil
	case "getnewaddress":
		n.counter++
		return fmt.Sprintf("mockaddr%d", n.counter), nil
	case "getblockchaininfo":
		return map[string]interface{}{"chain": "mock", "blocks": len(n.chain) - 1, "bestblockhash": n.tip().Hash().String()}, nil
	case "getmininginfo":
		return map[string]interface{}{"blocks": len(n.chain) - 1}, nil
	case "getmempoolinfo":
		return map[string]interface{}{"size": 0, "bytes": 0}, nil
	case "getpeerinfo":
		return []interface{}{}, nil
	case "getdifficulty":
		return 1.0, nil
	case "getfinality":
		return map[string]interface{}{"final": false}, nil
	case "getparentalerts":
		return n.Alerts, nil
	case "createauxblock":
		algo, ok := types.AlgoFromName(str(p, 1))
		if !ok {
			return nil, fmt.Errorf("bad algo")
		}
		n.counter++
		hd := types.Header{Version: types.VersionAuxPow | 1, PrevBlock: n.tip().Hash(), Time: uint32(time.Now().Unix()), Bits: n.Bits}
		hd.SetAlgo(algo)
		b := &types.Block{Header: hd}
		b.Txs = []*types.Tx{mm.BuildParentCoinbase(mm.CoinbaseParams{Height: int64(len(n.chain)), ExtraNonce: []byte(fmt.Sprint(n.counter)), Value: 1000000000})}
		b.Header.MerkleRoot = b.TxMerkleRoot()
		n.pending[b.Hash()] = b
		return map[string]interface{}{"hash": b.Hash().String(), "chainid": mm.VeinChainID,
			"previousblockhash": hd.PrevBlock.String(), "coinbasevalue": 1000000000, "bits": fmt.Sprintf("%08x", n.Bits),
			"height": len(n.chain), "target": mm.CompactToBig(n.Bits).Text(16), "algo": types.AlgoName(algo)}, nil
	case "submitauxblock":
		h, err := types.HashFromString(str(p, 0))
		if err != nil {
			return nil, err
		}
		b, ok := n.pending[h]
		if !ok {
			return nil, fmt.Errorf("unknown aux block")
		}
		raw, err := hex.DecodeString(str(p, 1))
		if err != nil {
			return nil, err
		}
		ap, err := types.DeserializeAuxPow(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		algo := b.Header.Algo()
		if err := mm.VerifyAuxPow(ap, h, algo, mm.CompactToBig(b.Header.Bits)); err != nil {
			return nil, fmt.Errorf("bad-auxpow: %v", err)
		}
		if b.Header.PrevBlock != n.tip().Hash() {
			return false, nil // stale
		}
		if len(n.chain) > n.MaxConsecutive {
			all := true
			for i := 1; i <= n.MaxConsecutive; i++ {
				if n.chain[len(n.chain)-i].Header.Algo() != algo {
					all = false
				}
			}
			if all {
				return nil, fmt.Errorf("bad-max-consecutive: %d previous blocks are %s", n.MaxConsecutive, types.AlgoName(algo))
			}
		}
		b.AuxPow = ap
		delete(n.pending, h)
		n.chain = append(n.chain, b)
		n.byHash[h] = len(n.chain) - 1
		n.record(ap, len(n.chain)-1)
		return true, nil
	}
	return nil, fmt.Errorf("method not found: %s", method)
}

func (n *Node) record(ap *types.AuxPow, veinHeight int) {
	var ph int64 = -1
	if len(ap.ParentHeader) == mm.KawPowHeaderLen {
		ph = int64(binary.LittleEndian.Uint32(ap.ParentHeader[80:]))
	} else if cb, err := types.DeserializeTx(bytes.NewReader(ap.ParentCoinbase)); err == nil {
		if v, ok := mm.ParseBIP34Height(cb.Inputs[0].ScriptSig); ok {
			ph = v
		}
	}
	if ph < 0 {
		return
	}
	// like consensus.Registry: same (tag, height) with a DIFFERENT parent prev hash = parent reorg
	key := fmt.Sprintf("%s|%d", string(bytes.TrimRight(ap.ParentChainTag[:], "\x00")), ph)
	var prev types.Hash
	copy(prev[:], ap.ParentHeader[4:36])
	if old, ok := n.registry[key]; ok && old != prev {
		n.Alerts = append(n.Alerts, map[string]interface{}{"tag": string(bytes.TrimRight(ap.ParentChainTag[:], "\x00")),
			"parentheight": ph, "veinheight": veinHeight})
	}
	n.registry[key] = prev
}
