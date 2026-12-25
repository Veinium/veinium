package loadtest

import (
	"context"
	"sync"
	"time"

	"github.com/Veinium/veinium/tools/rpc"
)

// PropWatcher measures P2P block propagation: it records when the submit node accepted height h and when
// every other node first reports a block count >= h (robust even if tips skip heights).
type PropWatcher struct {
	mu        sync.Mutex
	accepted  map[int64]time.Time   // height -> accept time on the submit node
	reached   []map[int64]time.Time // per node: height -> first time count >= height
	lastCount []int64
	Nodes     []*rpc.Client
	Interval  time.Duration
}

func NewPropWatcher(nodes []*rpc.Client) *PropWatcher {
	w := &PropWatcher{accepted: map[int64]time.Time{}, Nodes: nodes, Interval: 20 * time.Millisecond,
		lastCount: make([]int64, len(nodes))}
	for range nodes {
		w.reached = append(w.reached, map[int64]time.Time{})
	}
	return w
}

// Accepted records that the submit node accepted a block at height at time t.
func (w *PropWatcher) Accepted(height int64, t time.Time) {
	w.mu.Lock()
	if _, ok := w.accepted[height]; !ok {
		w.accepted[height] = t
	}
	w.mu.Unlock()
}

// Run polls getblockcount on every node until ctx is done.
func (w *PropWatcher) Run(ctx context.Context) {
	for i := range w.Nodes {
		c, cc := context.WithTimeout(ctx, 2*time.Second)
		n, _ := w.Nodes[i].GetBlockCount(c)
		cc()
		w.lastCount[i] = n
	}
	var wg sync.WaitGroup
	for i := range w.Nodes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			t := time.NewTicker(w.Interval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				c, cc := context.WithTimeout(ctx, 2*time.Second)
				n, err := w.Nodes[i].GetBlockCount(c)
				cc()
				if err != nil {
					continue
				}
				now := time.Now()
				w.mu.Lock()
				for h := w.lastCount[i] + 1; h <= n; h++ {
					if _, ok := w.reached[i][h]; !ok {
						w.reached[i][h] = now
					}
				}
				if n > w.lastCount[i] {
					w.lastCount[i] = n
				}
				w.mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
}

// Delays returns, per node index (other than skip), the propagation delays of heights accepted on the submit
// node, and the number of accepted heights never seen on that node.
func (w *PropWatcher) Delays(skip int) (map[int][]time.Duration, map[int]int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	d := map[int][]time.Duration{}
	missing := map[int]int{}
	for i := range w.Nodes {
		if i == skip {
			continue
		}
		for h, t := range w.accepted {
			r, ok := w.reached[i][h]
			if !ok {
				missing[i]++
				continue
			}
			dl := r.Sub(t)
			if dl < 0 {
				dl = 0 // the node had this height already (competing block) before our accept returned
			}
			d[i] = append(d[i], dl)
		}
	}
	return d, missing
}
