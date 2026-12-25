package loadtest

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/tools/rpc"
	"github.com/Veinium/veinium/tools/txutil"
)

// TxFloodResult aggregates a transaction flood.
type TxFloodResult struct {
	Kind     string
	Workers  int
	Duration time.Duration
	Sent     int
	Errors   int
	Lat      []time.Duration
	ErrKinds map[string]int
	SentAt   map[types.Hash]time.Time
	Note     string
}

func newTxRes(kind string, workers int) *TxFloodResult {
	return &TxFloodResult{Kind: kind, Workers: workers, ErrKinds: map[string]int{}, SentAt: map[types.Hash]time.Time{}}
}

func errKind(err error) string {
	s := err.Error()
	if len(s) > 70 {
		s = s[:70]
	}
	return s
}

// WalletFlood calls sendtoaddress(dst, amount) from `workers` goroutines for d.
func WalletFlood(ctx context.Context, src *rpc.Client, dst string, amount float64, workers int, d time.Duration) *TxFloodResult {
	res := newTxRes("wallet sendtoaddress", workers)
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				t0 := time.Now()
				txid, err := src.SendToAddress(ctx, dst, amount)
				lat := time.Since(t0)
				if ctx.Err() != nil {
					return
				}
				mu.Lock()
				if err != nil {
					res.Errors++
					res.ErrKinds[errKind(err)]++
				} else {
					res.Sent++
					res.Lat = append(res.Lat, lat)
					if h, e := types.HashFromString(txid); e == nil {
						res.SentAt[h] = t0
					}
				}
				mu.Unlock()
				if err != nil {
					time.Sleep(250 * time.Millisecond) // e.g. insufficient mature funds: do not spin
				}
			}
		}()
	}
	wg.Wait()
	res.Duration = time.Since(start)
	return res
}

type utxo struct {
	op    types.OutPoint
	value int64
}

// RawFlood funds a fresh key from the src wallet, fans the funds out into many outputs with self-signed raw
// transactions, then floods 1-in/1-out signed transactions with sendrawtransaction for up to d.
func RawFlood(ctx context.Context, src, submit *rpc.Client, addrVersion byte, fundTxs, fanout, workers int,
	fundAmount float64, d time.Duration) *TxFloodResult {
	res := newTxRes("raw sendrawtransaction (self-signed P2PKH)", workers)
	key, err := txutil.NewKey()
	if err != nil {
		res.Note = err.Error()
		return res
	}
	addr := key.Address(addrVersion)
	const fee = 10000 // sat, far above 1000 sat/kB for ~200-byte txs
	// 1. fund
	var funds []utxo
	for i := 0; i < fundTxs && ctx.Err() == nil; i++ {
		txid, err := src.SendToAddress(ctx, addr, fundAmount)
		if err != nil {
			res.Note = "funding sendtoaddress: " + err.Error()
			break
		}
		tx, err := src.GetRawTransaction(ctx, txid)
		if err != nil {
			res.Note = "funding getrawtransaction: " + err.Error()
			break
		}
		id := tx.TxID()
		for vi, o := range tx.Outputs {
			if bytes.Equal(o.ScriptPubKey, key.Script) {
				funds = append(funds, utxo{types.OutPoint{TxID: id, Index: uint32(vi)}, o.Value})
			}
		}
	}
	if len(funds) == 0 {
		if res.Note == "" {
			res.Note = "no funding outputs"
		}
		return res
	}
	// 2. fan-out (each split is itself a measured raw tx)
	pool := make(chan utxo, len(funds)*fanout+16)
	send := func(tx *types.Tx) (types.Hash, error) {
		t0 := time.Now()
		_, err := submit.SendRawTransaction(ctx, tx)
		lat := time.Since(t0)
		id := tx.TxID()
		if err != nil {
			res.Errors++
			res.ErrKinds[errKind(err)]++
			return id, err
		}
		res.Sent++
		res.Lat = append(res.Lat, lat)
		res.SentAt[id] = t0
		return id, nil
	}
	for _, f := range funds {
		per := (f.value - fee) / int64(fanout)
		if per < 2*fee {
			continue
		}
		tx := &types.Tx{Version: 1, Inputs: []types.TxIn{{Prev: f.op, Sequence: 0xffffffff}}}
		for k := 0; k < fanout; k++ {
			tx.Outputs = append(tx.Outputs, types.TxOut{Value: per, ScriptPubKey: key.Script})
		}
		key.SignInput(tx, 0)
		id, err := send(tx)
		if err != nil {
			continue
		}
		for k := 0; k < fanout; k++ {
			pool <- utxo{types.OutPoint{TxID: id, Index: uint32(k)}, per}
		}
	}
	close(pool)
	// 3. flood
	fctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for u := range pool {
				if fctx.Err() != nil {
					return
				}
				tx := &types.Tx{Version: 1, Inputs: []types.TxIn{{Prev: u.op, Sequence: 0xffffffff}},
					Outputs: []types.TxOut{{Value: u.value - fee, ScriptPubKey: key.Script}}}
				key.SignInput(tx, 0)
				t0 := time.Now()
				_, err := submit.SendRawTransaction(fctx, tx)
				lat := time.Since(t0)
				mu.Lock()
				if err != nil {
					if fctx.Err() == nil {
						res.Errors++
						res.ErrKinds[errKind(err)]++
					}
				} else {
					res.Sent++
					res.Lat = append(res.Lat, lat)
					res.SentAt[tx.TxID()] = t0
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	res.Duration = time.Since(start)
	res.Note = fmt.Sprintf("funded %d outputs, fan-out %d (address %s)", len(funds), fanout, addr)
	return res
}

// BlockTracker follows the chain tip of one node, recording when each block was first seen and its txids.
type BlockTracker struct {
	C       *rpc.Client
	mu      sync.Mutex
	seen    map[types.Hash]time.Time // txid -> time its block was first seen
	Blocks  []BlockInfo
	lastH   int64
	Started time.Time
}

func NewBlockTracker(c *rpc.Client) *BlockTracker {
	return &BlockTracker{C: c, seen: map[types.Hash]time.Time{}}
}

func (t *BlockTracker) Run(ctx context.Context) {
	t.Started = time.Now()
	t.lastH, _ = t.C.GetBlockCount(ctx)
	tk := time.NewTicker(250 * time.Millisecond)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
		n, err := t.C.GetBlockCount(ctx)
		if err != nil || n <= t.lastH {
			continue
		}
		now := time.Now()
		bs, err := ScanChain(ctx, t.C, t.lastH+1, n)
		t.mu.Lock()
		for _, b := range bs {
			t.Blocks = append(t.Blocks, b)
			for _, id := range b.TxIDs[1:] {
				if _, ok := t.seen[id]; !ok {
					t.seen[id] = now
				}
			}
		}
		t.mu.Unlock()
		if err == nil {
			t.lastH = n
		}
	}
}

// ConfirmLatency returns the inclusion latencies of sent txids found in tracked blocks.
func (t *BlockTracker) ConfirmLatency(sent map[types.Hash]time.Time) ([]time.Duration, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []time.Duration
	missing := 0
	for id, at := range sent {
		if s, ok := t.seen[id]; ok {
			out = append(out, s.Sub(at))
		} else {
			missing++
		}
	}
	return out, missing
}

// TxsPerBlock returns non-coinbase tx counts of tracked blocks.
func (t *BlockTracker) TxsPerBlock() []int {
	t.mu.Lock()
	defer t.mu.Unlock()
	var r []int
	for _, b := range t.Blocks {
		r = append(r, b.NTx-1)
	}
	return r
}

// MempoolSampler samples getmempoolinfo.size on every node.
type MempoolSampler struct {
	Nodes []*rpc.Client
	mu    sync.Mutex
	Max   []int
	Last  []int
	N     int
}

func (m *MempoolSampler) Run(ctx context.Context) {
	m.Max, m.Last = make([]int, len(m.Nodes)), make([]int, len(m.Nodes))
	tk := time.NewTicker(500 * time.Millisecond)
	defer tk.Stop()
	for {
		for i, c := range m.Nodes {
			if s, err := c.MempoolSize(ctx); err == nil {
				m.mu.Lock()
				m.Last[i] = s
				if s > m.Max[i] {
					m.Max[i] = s
				}
				m.mu.Unlock()
			}
		}
		m.N++
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
	}
}

// TxPropagation sends n wallet txs on src and measures when each appears (getrawtransaction) on the other nodes.
func TxPropagation(ctx context.Context, src *rpc.Client, others []*rpc.Client, dst string, n int) (map[int][]time.Duration, map[int]int) {
	d, miss := map[int][]time.Duration{}, map[int]int{}
	for k := 0; k < n && ctx.Err() == nil; k++ {
		txid, err := src.SendToAddress(ctx, dst, 0.001)
		if err != nil {
			miss[-1]++
			continue
		}
		t0 := time.Now()
		for i, o := range others {
			found := false
			for time.Since(t0) < 5*time.Second && ctx.Err() == nil {
				if _, err := o.GetRawTransaction(ctx, txid); err == nil {
					d[i] = append(d[i], time.Since(t0))
					found = true
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !found {
				miss[i]++
			}
		}
	}
	return d, miss
}
