// Package integration holds the Veinium multi-node integration test (build tag `integration`) and its helpers.
package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/tools/loadtest"
	"github.com/Veinium/veinium/tools/mergesim"
	"github.com/Veinium/veinium/tools/rpc"
)

// Mine merge-mines n accepted blocks on node, round-robin over algos (deterministic algo pattern: one pool
// round at a time, so slow kawpow is never starved by stale templates). A rejected round is retried (up to 5x).
func Mine(ctx context.Context, node *rpc.Client, algos []int, n int, address string) (*mergesim.Sim, error) {
	sim, err := mergesim.New(mergesim.Config{Nodes: []*rpc.Client{node}, Algos: algos, DummyAux: true,
		ExtraParentTxs: 2, AdvanceParentOnBlock: true, Address: address})
	if err != nil {
		return nil, err
	}
	if err := sim.Prepare(ctx); err != nil {
		return nil, err
	}
	for i, fails := 0, 0; i < n; {
		a := algos[i%len(algos)]
		ev, err := sim.Mine(ctx, a, sim.Parents(a)[0], nil)
		if err == nil && ev.Accepted {
			i, fails = i+1, 0
			continue
		}
		if fails++; fails > 5 {
			return sim, fmt.Errorf("block %d/%d (%s) not accepted: %v %v", i+1, n, types.AlgoName(a), err, ev.Err)
		}
	}
	return sim, nil
}

// MineConcurrent runs the pool simulator with one concurrent worker per algo until n blocks are accepted.
func MineConcurrent(ctx context.Context, node *rpc.Client, algos []int, n int, address string) (*mergesim.Sim, error) {
	sim, err := mergesim.New(mergesim.Config{Nodes: []*rpc.Client{node}, Algos: algos, MaxBlocks: n, DummyAux: true,
		ExtraParentTxs: 2, AdvanceParentOnBlock: true, Address: address})
	if err != nil {
		return nil, err
	}
	before, _ := node.GetBlockCount(ctx)
	if err := sim.Run(ctx); err != nil {
		return sim, err
	}
	after, _ := node.GetBlockCount(ctx)
	if after-before < int64(n) {
		st, _ := sim.Stats()
		return sim, fmt.Errorf("mined only %d/%d blocks: %+v", after-before, n, st)
	}
	return sim, nil
}

// ExpectedLastFinal recomputes SPEC §7 from the chain: highest height h with depth >= depth such that the blocks
// above h contain >= perFamily blocks of each of >= families distinct hardware families. -1 if none.
func ExpectedLastFinal(blocks []loadtest.BlockInfo, depth, perFamily, families int) int64 {
	tip := int64(len(blocks) - 1)
	for h := tip - int64(depth); h >= 0; h-- {
		cnt := map[int]int{}
		for x := h + 1; x <= tip; x++ {
			cnt[types.AlgoFamily(blocks[x].Algo)]++
		}
		ok := 0
		for _, c := range cnt {
			if c >= perFamily {
				ok++
			}
		}
		if ok >= families {
			return h
		}
	}
	return -1
}

// FinalHeight extracts the last-final height from a getfinality result, tolerating several field names.
func FinalHeight(raw json.RawMessage) (int64, bool) {
	var m map[string]interface{}
	if json.Unmarshal(raw, &m) != nil {
		return -1, false
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, want := range []string{"lastfinalheight", "finalheight", "last_final_height", "lastfinal_height"} {
		for _, k := range keys {
			if strings.ToLower(k) == want {
				if f, ok := m[k].(float64); ok {
					return int64(f), true
				}
			}
		}
	}
	if lf, ok := m["lastfinal"].(map[string]interface{}); ok {
		if f, ok := lf["height"].(float64); ok {
			return int64(f), true
		}
	}
	return -1, false
}

// AlertsFor returns getparentalerts entries mentioning tag.
func AlertsFor(raw json.RawMessage, tag string) []map[string]interface{} {
	var list []map[string]interface{}
	if json.Unmarshal(raw, &list) != nil {
		var wrap map[string]json.RawMessage
		if json.Unmarshal(raw, &wrap) == nil {
			_ = json.Unmarshal(wrap["alerts"], &list)
		}
	}
	var out []map[string]interface{}
	for _, a := range list {
		b, _ := json.Marshal(a)
		if strings.Contains(string(b), tag) {
			out = append(out, a)
		}
	}
	return out
}
