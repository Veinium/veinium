package mergesim

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/tools/mocknode"
	"github.com/Veinium/veinium/tools/rpc"
)

func TestSimAgainstMock(t *testing.T) {
	mock := mocknode.New()
	srv := httptest.NewServer(mock)
	defer srv.Close()
	c := rpc.New(srv.URL, "", "", 8)
	sim, err := New(Config{Nodes: []*rpc.Client{c}, Algos: []int{types.AlgoSHA256D, types.AlgoScrypt},
		DummyAux: true, ExtraParentTxs: 3, AdvanceParentOnBlock: true, MaxBlocks: 30, Duration: 30 * time.Second,
		RejectBackoff: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := sim.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, _ := sim.Stats()
	acc := st[types.AlgoSHA256D].Accepted + st[types.AlgoScrypt].Accepted
	if acc < 30 || mock.Height() < 30 {
		t.Fatalf("accepted %d height %d\n%s", acc, mock.Height(), sim.Summary(0))
	}
	if st[types.AlgoSHA256D].Accepted == 0 || st[types.AlgoScrypt].Accepted == 0 {
		t.Fatal("both algos must produce blocks")
	}
	// the mock enforces max-consecutive; no run in the chain may exceed 6
	run, last := 0, -1
	for _, a := range mock.Algos()[1:] {
		if a == last {
			run++
		} else {
			run, last = 1, a
		}
		if run > 6 {
			t.Fatal("run longer than MaxConsecutive")
		}
	}
}

func TestSimParentReorgRaisesAlert(t *testing.T) {
	mock := mocknode.New()
	srv := httptest.NewServer(mock)
	defer srv.Close()
	c := rpc.New(srv.URL, "", "", 8)
	sim, err := New(Config{Nodes: []*rpc.Client{c}, Algos: []int{types.AlgoSHA256D, types.AlgoScrypt},
		DummyAux: true, AdvanceParentOnBlock: true, RejectBackoff: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = sim.Prepare(ctx)
	r := sim.SimulateParentReorg(ctx, types.AlgoScrypt, 3)
	if !r.AlertSeen || r.Accepted != 3 || len(mock.Alerts) < 1 { // prev-hash rule: first conflict at fork+2
		t.Fatalf("reorg %+v alerts=%d", r, len(mock.Alerts))
	}
}

func TestMaxConsecutiveRejected(t *testing.T) {
	mock := mocknode.New()
	srv := httptest.NewServer(mock)
	defer srv.Close()
	c := rpc.New(srv.URL, "", "", 8)
	sim, _ := New(Config{Nodes: []*rpc.Client{c}, Algos: []int{types.AlgoSHA256D}, AdvanceParentOnBlock: true})
	ctx := context.Background()
	_ = sim.Prepare(ctx)
	p := sim.Parents(types.AlgoSHA256D)[0]
	for i := 0; i < 6; i++ {
		ev, err := sim.Mine(ctx, types.AlgoSHA256D, p, nil)
		if err != nil || !ev.Accepted {
			t.Fatalf("block %d: %v %v", i, err, ev.Err)
		}
	}
	ev, err := sim.Mine(ctx, types.AlgoSHA256D, p, nil)
	if err != nil || ev.Accepted || ev.Err == nil {
		t.Fatalf("7th consecutive must be rejected: %v %+v", err, ev)
	}
}
