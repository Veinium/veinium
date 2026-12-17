package explorer

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func syncAll(t *testing.T, s *Syncer) {
	t.Helper()
	for i := 0; i < 100; i++ {
		more, err := s.Step(context.Background())
		if err != nil {
			t.Fatalf("sync: %v", err)
		}
		if !more {
			return
		}
	}
	t.Fatal("sync did not converge")
}

func balance(ix *Index, a string) int64 {
	st, _, _ := ix.Address(a, 0, 0)
	return st.Balance
}

// verifyAgainstNode recomputes balances from the fake node's main chain and compares with the index.
func verifyAgainstNode(t *testing.T, n *fakeNode, ix *Index) {
	t.Helper()
	utxo := map[string]RPCOut{}
	var supply int64
	for _, b := range n.chain[1:] {
		for _, tx := range b.txs {
			for _, in := range tx.Vin {
				if in.TxID != "" {
					delete(utxo, in.TxID+":"+string(rune('0'+in.Vout)))
				}
			}
			for _, o := range tx.Vout {
				if o.ScriptPubKey.Type != "nulldata" {
					utxo[tx.TxID+":"+string(rune('0'+o.N))] = o
				}
			}
		}
	}
	for _, o := range utxo {
		supply += Sat(o.Value)
	}
	bal := map[string]int64{}
	for _, o := range utxo {
		if o.ScriptPubKey.Address != "" {
			bal[o.ScriptPubKey.Address] += Sat(o.Value)
		}
	}
	for a, v := range bal {
		if got := balance(ix, a); got != v {
			t.Errorf("balance %s = %d, want %d", a, got, v)
		}
	}
	if ix.Supply() != supply {
		t.Errorf("supply %d, want %d", ix.Supply(), supply)
	}
	if ix.Height() != int64(len(n.chain)-1) {
		t.Errorf("index height %d, node %d", ix.Height(), len(n.chain)-1)
	}
	for h, b := range n.chain {
		m, ok := ix.Meta(int64(h))
		if !ok || m.Hash != b.hash {
			t.Errorf("height %d: index hash %s, node %s", h, m.Hash, b.hash)
		}
	}
}

func newTestEnv(t *testing.T) (*fakeNode, *Index, *Syncer, string) {
	t.Helper()
	dir := t.TempDir()
	ix, err := OpenIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ix.Close() })
	n := newFakeNode()
	return n, ix, &Syncer{RPC: n, Index: ix, Batch: 3}, dir
}

func TestIndexBalancesHistoryRestart(t *testing.T) {
	n, ix, s, dir := newTestEnv(t)
	A, B, C := testAddr(1), testAddr(2), testAddr(3)
	b1 := n.mine("sha256d", "", A, nil)
	n.mine("scrypt", "LTC", A, nil)
	n.mine("kawpow", "RVN", B, nil)
	// A pays 3 VNM to C, 6.999 back to itself (fee 0.001)
	tx := n.spend([][2]any{{b1.txs[0].TxID, 0}}, out(C, 3*CoinUnit, 0), out(A, 699_900_000, 1), out("", 0, 2))
	n.mine("sha256d", "", B, []*RPCTx{tx})
	syncAll(t, s)
	verifyAgainstNode(t, n, ix)

	if got := balance(ix, C); got != 3*CoinUnit {
		t.Fatalf("C balance %d", got)
	}
	if got := balance(ix, A); got != 10*CoinUnit+699_900_000 {
		t.Fatalf("A balance %d", got)
	}
	// genesis coinbase excluded from supply; the fee is recycled into the coinbase, not new money
	if ix.Supply() != 40*CoinUnit {
		t.Fatalf("supply %d", ix.Supply())
	}
	st, total, _ := ix.Address(A, 0, 10)
	if total != 3 || st.Hist[0].Delta != -300_100_000 || st.Sent != 10*CoinUnit {
		t.Fatalf("A history %+v total %d", st, total)
	}
	rec, h, ok := ix.FindTx(tx.TxID)
	if !ok || h != 4 || rec.Fee() != 100_000 || rec.Ins[0].Addr != A {
		t.Fatalf("FindTx: %+v %d %v", rec, h, ok)
	}
	m, _ := ix.Meta(3)
	if m.Algo != "kawpow" || !m.Aux || m.Tag != "RVN" || m.Miner != B {
		t.Fatalf("meta %+v", m)
	}
	shares, win := ix.AlgoShare(360)
	if win != 5 || shares["sha256d"] != 3 || shares["kawpow"] != 1 {
		t.Fatalf("share %v %d", shares, win)
	}

	// restart: replay must rebuild the exact same state
	ix.Close()
	ix2, err := OpenIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ix2.Close()
	verifyAgainstNode(t, n, ix2)
	if _, _, ok := ix2.FindTx(tx.TxID); !ok {
		t.Fatal("tx lost after restart")
	}
}

func TestReorgRollback(t *testing.T) {
	n, ix, s, dir := newTestEnv(t)
	A, B, C, D := testAddr(1), testAddr(2), testAddr(3), testAddr(4)
	b1 := n.mine("sha256d", "", A, nil)
	for i := 0; i < 3; i++ {
		n.mine("scrypt", "", B, nil)
	}
	spendC := n.spend([][2]any{{b1.txs[0].TxID, 0}}, out(C, 10*CoinUnit, 0))
	n.mine("kawpow", "RVN", B, []*RPCTx{spendC})
	n.mine("sha256d", "", B, nil)
	syncAll(t, s)
	verifyAgainstNode(t, n, ix)
	if balance(ix, C) != 10*CoinUnit {
		t.Fatal("C not paid")
	}
	// reorg: fork at height 4, the same coin now goes to D, and the new branch is longer
	n.mu.Lock()
	spendD := n.spend([][2]any{{b1.txs[0].TxID, 0}}, out(D, 9*CoinUnit, 0))
	n.mineOn(4, "sha256d", "", A, []*RPCTx{spendD}, "fork")
	n.mineOn(5, "kawpow", "LTC", A, nil, "fork")
	n.mineOn(6, "scrypt", "", A, nil, "fork")
	n.mu.Unlock()
	syncAll(t, s)
	verifyAgainstNode(t, n, ix)
	if balance(ix, C) != 0 || balance(ix, D) != 9*CoinUnit {
		t.Fatalf("after reorg C=%d D=%d", balance(ix, C), balance(ix, D))
	}
	if _, _, ok := ix.FindTx(spendC.TxID); ok {
		t.Fatal("orphaned tx still indexed")
	}
	if st := s.Status(); st.Reorgs != 1 {
		t.Fatalf("reorgs %d", st.Reorgs)
	}
	// reopen after the truncation
	ix.Close()
	ix2, err := OpenIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ix2.Close()
	verifyAgainstNode(t, n, ix2)

	// node rewinds to a shorter chain (e.g. invalidateblock): index follows down
	s2 := &Syncer{RPC: n, Index: ix2}
	n.mu.Lock()
	n.mineOn(2, "scrypt", "", C, nil, "short")
	n.mu.Unlock()
	syncAll(t, s2)
	verifyAgainstNode(t, n, ix2)
}

func TestTornTailRecovered(t *testing.T) {
	n, ix, s, dir := newTestEnv(t)
	for i := 0; i < 4; i++ {
		n.mine([]string{"sha256d", "scrypt"}[i%2], "", testAddr(1), nil)
	}
	syncAll(t, s)
	ix.Close()
	f, err := os.OpenFile(filepath.Join(dir, "blocks.dat"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte{200, 0, 0, 0, 1, 2, 3, 4, '{', '"'}) // torn frame
	f.Close()
	ix2, err := OpenIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ix2.Close()
	if ix2.Height() != 4 {
		t.Fatalf("height after torn tail %d", ix2.Height())
	}
	// and it can keep appending
	n.mine("kawpow", "RVN", testAddr(2), nil)
	syncAll(t, &Syncer{RPC: n, Index: ix2})
	verifyAgainstNode(t, n, ix2)
}

func TestDifferentChainResetsIndex(t *testing.T) {
	n, ix, s, _ := newTestEnv(t)
	n.mine("sha256d", "", testAddr(1), nil)
	syncAll(t, s)
	other := newFakeNode()
	other.seq = 999
	other.mu.Lock()
	other.mineOn(-1, "scrypt", "", testAddr(5), nil, "other-genesis")
	other.mu.Unlock()
	other.mine("sha256d", "", testAddr(6), nil)
	other.mine("scrypt", "", testAddr(6), nil)
	s2 := &Syncer{RPC: other, Index: ix}
	syncAll(t, s2)
	verifyAgainstNode(t, other, ix)
	if balance(ix, testAddr(1)) != 0 {
		t.Fatal("old chain balance survived")
	}
}

func TestSyncNodeDown(t *testing.T) {
	n, ix, s, _ := newTestEnv(t)
	n.mine("sha256d", "", testAddr(1), nil)
	n.fail = true
	if _, err := s.Step(context.Background()); err == nil {
		t.Fatal("expected error with node down")
	}
	n.fail = false
	syncAll(t, s)
	verifyAgainstNode(t, n, ix)
}

func TestBase58(t *testing.T) {
	a := testAddr(7)
	if v, ok := DecodeAddress(a); !ok || v != 0x7f || a[0] != 't' {
		t.Fatalf("decode %s: %v %v", a, v, ok)
	}
	var h [20]byte
	if m := EncodeAddress(0x46, h); m[0] != 'V' {
		t.Fatalf("mainnet address %s", m)
	}
	bad := []byte(a)
	bad[5] ^= 1
	if bad[5] == '0' || bad[5] == 'O' || bad[5] == 'I' || bad[5] == 'l' {
		bad[5] = '2'
	}
	for _, s := range []string{string(bad), "", "short", a + "x", "0OIl" + a[4:], "<script>alert(1)</script>xxxxxxxxx"} {
		if _, ok := DecodeAddress(s); ok {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestFormat(t *testing.T) {
	cases := map[int64]string{0: "0.00", 1: "0.00000001", 10 * CoinUnit: "10.00", 2102400000000000: "21,024,000.00", -150_000_000: "-1.50"}
	for in, want := range cases {
		if got := prettyVNM(in); got != want {
			t.Errorf("prettyVNM(%d) = %q want %q", in, got, want)
		}
	}
	if FormatVNMPlain(MaxSupplySat) != "21024000.00000000" {
		t.Fatal(FormatVNMPlain(MaxSupplySat))
	}
	if Sat(0.29) != 29_000_000 || Sat(8.5) != 850_000_000 || Sat(1e-8) != 1 {
		t.Fatal("Sat rounding")
	}
	if BaseSubsidy(0) != 10*CoinUnit || BaseSubsidy(HalvingInterval) != 5*CoinUnit {
		t.Fatal("subsidy")
	}
}
