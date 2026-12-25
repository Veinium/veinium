package consensus

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

func TestBIP34Height(t *testing.T) {
	tests := []struct {
		h   int64
		enc string
	}{
		{0, "00"}, {1, "51"}, {16, "60"}, {17, "0111"}, {127, "017f"}, {128, "028000"}, {255, "02ff00"},
		{256, "020001"}, {32767, "02ff7f"}, {32768, "03008000"}, {65535, "03ffff00"}, {1051200, "03400a10"},
		{8388608, "0400008000"},
	}
	for _, tc := range tests {
		if got := hex.EncodeToString(BIP34HeightScript(tc.h)); got != tc.enc {
			t.Errorf("%d -> %s want %s", tc.h, got, tc.enc)
		}
		if v, ok := ParseBIP34Height(append(BIP34HeightScript(tc.h), 0xfa, 0xbe)); !ok || v != tc.h {
			t.Errorf("parse %d -> %d %v", tc.h, v, ok)
		}
	}
	for _, bad := range []string{"", "4c01ff", "0381", "0201", "09000000000000000000"} {
		b, _ := hex.DecodeString(bad)
		if _, ok := ParseBIP34Height(b); ok {
			t.Errorf("parsed %s", bad)
		}
	}
	if hex.EncodeToString(scriptNum(-1)) != "81" || hex.EncodeToString(scriptNum(-128)) != "8080" {
		t.Fatal("negative scriptnum")
	}
}

func TestCheckTxSanity(t *testing.T) {
	op := func(s string, i uint32) types.OutPoint { return types.OutPoint{TxID: h32(s), Index: i} }
	out := []types.TxOut{{Value: 1, ScriptPubKey: []byte{opReturn}}}
	cb := CreateCoinbase(5, 10, []byte{1}, nil)
	tests := []struct {
		name string
		tx   *types.Tx
		want error
	}{
		{"ok", &types.Tx{Inputs: []types.TxIn{{Prev: op("a", 0)}}, Outputs: out}, nil},
		{"coinbase ok", cb, nil},
		{"nil", nil, ErrTxNoInputs},
		{"no inputs", &types.Tx{Outputs: out}, ErrTxNoInputs},
		{"no outputs", &types.Tx{Inputs: []types.TxIn{{Prev: op("a", 0)}}}, ErrTxNoOutputs},
		{"negative", &types.Tx{Inputs: []types.TxIn{{Prev: op("a", 0)}}, Outputs: []types.TxOut{{Value: -1}}}, ErrTxBadValue},
		{"above max", &types.Tx{Inputs: []types.TxIn{{Prev: op("a", 0)}}, Outputs: []types.TxOut{{Value: MaxMoney + 1}}}, ErrTxBadValue},
		{"max ok", &types.Tx{Inputs: []types.TxIn{{Prev: op("a", 0)}}, Outputs: []types.TxOut{{Value: MaxMoney}}}, nil},
		{"sum above max", &types.Tx{Inputs: []types.TxIn{{Prev: op("a", 0)}}, Outputs: []types.TxOut{{Value: MaxMoney}, {Value: 1}}}, ErrTxBadValue},
		{"dup input", &types.Tx{Inputs: []types.TxIn{{Prev: op("a", 0)}, {Prev: op("a", 0)}}, Outputs: out}, ErrTxDupInput},
		{"same tx other index ok", &types.Tx{Inputs: []types.TxIn{{Prev: op("a", 0)}, {Prev: op("a", 1)}}, Outputs: out}, nil},
		{"coinbase script 1 byte", &types.Tx{Inputs: []types.TxIn{{Prev: types.OutPoint{Index: 0xFFFFFFFF}, ScriptSig: []byte{1}}}, Outputs: out}, ErrTxCoinbaseScript},
		{"coinbase script 101 bytes", &types.Tx{Inputs: []types.TxIn{{Prev: types.OutPoint{Index: 0xFFFFFFFF}, ScriptSig: make([]byte, 101)}}, Outputs: out}, ErrTxCoinbaseScript},
		{"null prevout in normal tx", &types.Tx{Inputs: []types.TxIn{{Prev: op("a", 0)}, {Prev: types.OutPoint{Index: 0xFFFFFFFF}}}, Outputs: out}, ErrTxNullPrevout},
	}
	for _, tc := range tests {
		if err := CheckTxSanity(tc.tx); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v want %v", tc.name, err, tc.want)
		}
	}
}

func TestIsFinalTxAndCoinbaseValue(t *testing.T) {
	tx := &types.Tx{Inputs: []types.TxIn{{Sequence: 0}}, LockTime: 100}
	if IsFinalTx(tx, 100, 0) || !IsFinalTx(tx, 101, 0) {
		t.Fatal("height lock")
	}
	tx.LockTime = 600_000_000
	if IsFinalTx(tx, 1, 600_000_000) || !IsFinalTx(tx, 1, 600_000_001) {
		t.Fatal("time lock")
	}
	tx.Inputs[0].Sequence = 0xFFFFFFFF
	if !IsFinalTx(tx, 1, 0) {
		t.Fatal("final sequences")
	}
	b := &types.Block{Txs: []*types.Tx{CreateCoinbase(1, 100, nil, nil)}}
	if CheckCoinbaseValue(b, 90, 10) != nil || !errors.Is(CheckCoinbaseValue(b, 90, 9), ErrCoinbaseValue) {
		t.Fatal("coinbase value")
	}
	if !errors.Is(CheckCoinbaseValue(&types.Block{}, 1, 1), ErrNoTxs) {
		t.Fatal("empty")
	}
}

func TestCheckBlockSanity(t *testing.T) {
	m := newTestMiner(t)
	m.p.setActivation(mask5)
	g := m.c.Genesis()
	ok := func(algo int, aux bool) *types.Block { return m.nextBlock(g, algo, aux) }
	remerkle := func(b *types.Block) *types.Block {
		b.Header.MerkleRoot = b.TxMerkleRoot()
		for {
			if err := CheckHeaderPow(&b.Header, nil, m.p); err == nil {
				return b
			}
			b.Header.Nonce++
		}
	}
	spend := &types.Tx{Version: 1, Inputs: []types.TxIn{{Prev: types.OutPoint{TxID: h32("u"), Index: 0}}},
		Outputs: []types.TxOut{{Value: 1, ScriptPubKey: []byte{opReturn}}}}
	tests := []struct {
		name string
		b    func() *types.Block
		want error
	}{
		{"sha256d ok", func() *types.Block { return ok(0, false) }, nil},
		{"scrypt ok", func() *types.Block { return ok(1, false) }, nil},
		{"sha256d aux ok", func() *types.Block { return ok(0, true) }, nil},
		{"scrypt aux ok", func() *types.Block { return ok(1, true) }, nil},
		{"kawpow aux ok", func() *types.Block { return ok(2, true) }, nil},
		{"with spend ok", func() *types.Block { b := ok(0, false); b.Txs = append(b.Txs, spend); return remerkle(b) }, nil},
		{"bad merkle", func() *types.Block {
			b := ok(0, false)
			b.Txs[0].Outputs[0].Value++
			return b
		}, ErrBadMerkleRoot},
		{"no txs", func() *types.Block { b := ok(0, false); b.Txs = nil; return b }, ErrNoTxs},
		{"first not coinbase", func() *types.Block { b := ok(0, false); b.Txs = []*types.Tx{spend}; return remerkle(b) }, ErrFirstNotCoinbase},
		{"two coinbases", func() *types.Block {
			b := ok(0, false)
			b.Txs = append(b.Txs, CreateCoinbase(9, 1, nil, []byte("x")))
			return remerkle(b)
		}, ErrMultiCoinbase},
		{"duplicate tx", func() *types.Block { b := ok(0, false); b.Txs = append(b.Txs, spend, spend); return remerkle(b) }, ErrDuplicateTx},
		{"bad tx", func() *types.Block {
			b := ok(0, false)
			b.Txs = append(b.Txs, &types.Tx{Inputs: spend.Inputs})
			return remerkle(b)
		}, ErrTxNoOutputs},
		{"direct kawpow", func() *types.Block {
			b := ok(0, false)
			b.Header.SetAlgo(types.AlgoKawPow)
			return b
		}, ErrAuxDirectKawPow},
		{"unknown algo", func() *types.Block { b := ok(0, false); b.Header.SetAlgo(types.MaxAlgoID); return b }, ErrBadAlgo},
		{"disabled algo", func() *types.Block { b := ok(0, false); b.Header.SetAlgo(types.AlgoRandomX); return b }, ErrAlgoDisabled},
		{"high hash", func() *types.Block {
			b := ok(0, false)
			b.Header.Bits = 0x1d00ffff
			return b
		}, ErrHighHash},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckBlockSanity(tc.b(), m.p); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
	// Bits easier than the network powLimit.
	mp := MainNetParams()
	b := ok(0, false)
	if err := CheckBlockSanity(b, mp); err == nil {
		t.Fatal("regtest bits accepted on mainnet")
	}
}

func TestCheckContextual(t *testing.T) {
	m := newTestMiner(t)
	S, C, K := types.AlgoSHA256D, types.AlgoScrypt, types.AlgoKawPow
	base := m.extend(m.c.Tip(), C, K, C) // genesis(S), C, K, C
	tip := base[len(base)-1]
	now := int64(tip.Header.Time) + 1000

	fresh := func(algo int) *types.Block { return m.nextBlock(tip, algo, false) }
	type tc struct {
		name string
		b    func() *types.Block
		now  int64
		want error
	}
	tests := []tc{
		{"ok", func() *types.Block { return fresh(S) }, now, nil},
		{"wrong bits", func() *types.Block { b := fresh(S); b.Header.Bits = 0x207ffffe; return b }, now, ErrBadBits},
		{"time == MTP", func() *types.Block {
			b := fresh(S)
			b.Header.Time = uint32(tip.MedianTimePast())
			return b
		}, now, ErrTimeTooOld},
		{"time = MTP+1 ok", func() *types.Block {
			b := fresh(S)
			b.Header.Time = uint32(tip.MedianTimePast() + 1)
			return b
		}, now, nil},
		{"future +121", func() *types.Block { return fresh(S) }, int64(tip.Header.Time) + 60 - 121, ErrTimeTooNew},
		{"future +120 ok", func() *types.Block { return fresh(S) }, int64(tip.Header.Time) + 60 - 120, nil},
		{"prev mismatch", func() *types.Block { b := fresh(S); b.Header.PrevBlock = h32("x"); return b }, now, ErrPrevMismatch},
		{"bad BIP34 height", func() *types.Block {
			b := fresh(S)
			b.Txs[0].Inputs[0].ScriptSig = append(BIP34HeightScript(tip.Height+2), 0)
			return b
		}, now, ErrBadHeight},
		{"non-final tx", func() *types.Block {
			b := fresh(S)
			b.Txs = append(b.Txs, &types.Tx{Inputs: []types.TxIn{{Prev: types.OutPoint{TxID: h32("q")}}},
				Outputs: []types.TxOut{{Value: 1}}, LockTime: uint32(tip.Height + 1)})
			return b
		}, now, ErrNonFinalTx},
	}
	for _, x := range tests {
		t.Run(x.name, func(t *testing.T) {
			if err := CheckContextual(x.b(), tip, m.p, x.now); !errors.Is(err, x.want) {
				t.Fatalf("got %v want %v", err, x.want)
			}
		})
	}
	if !errors.Is(CheckContextual(fresh(S), nil, m.p, now), ErrNoParent) {
		t.Fatal("nil prev")
	}

	// Fair-launch gate: a block dated before LaunchTime is invalid, one dated at LaunchTime is fine.
	b := fresh(S)
	lp := *m.p
	lp.LaunchTime = int64(b.Header.Time) + 1
	if err := CheckContextual(b, tip, &lp, now); !errors.Is(err, ErrBeforeLaunch) {
		t.Fatalf("before launch: got %v", err)
	}
	lp.LaunchTime = int64(b.Header.Time)
	if err := CheckContextual(b, tip, &lp, now); err != nil {
		t.Fatalf("at launch: %v", err)
	}
}

func TestLaunchTimeParams(t *testing.T) {
	if MainNetParams().LaunchTime != 1798909200 { // 2027-01-02T17:00:00Z
		t.Fatal("mainnet launch time changed")
	}
	if TestNetParams().LaunchTime != 0 || RegTestParams().LaunchTime != 0 {
		t.Fatal("testnet/regtest must not be gated")
	}
	if int64(MainNetParams().Genesis.Header.Time) >= MainNetLaunchTime {
		t.Fatal("genesis must predate the launch")
	}
}

func TestMaxConsecutive(t *testing.T) {
	m := newTestMiner(t)
	S, C := types.AlgoSHA256D, types.AlgoScrypt
	// genesis is sha256d: 5 more sha256d -> 6 consecutive.
	idx := m.extend(m.c.Tip(), S, S, S, S, S)
	tip := idx[len(idx)-1]
	b := m.nextBlock(tip, S, false)
	if _, _, _, err := m.add(b); !errors.Is(err, ErrMaxConsecutive) {
		t.Fatalf("7th consecutive sha256d: %v", err)
	}
	if _, err := m.c.AcceptHeader(b.Header, nil, farFuture); !errors.Is(err, ErrMaxConsecutive) {
		t.Fatalf("AcceptHeader: %v", err)
	}
	// Another algo is fine, and after it sha256d is allowed again (6 in a row max).
	idx = m.extend(tip, C, S, S, S, S, S, S)
	if _, _, _, err := m.add(m.nextBlock(idx[len(idx)-1], S, false)); !errors.Is(err, ErrMaxConsecutive) {
		t.Fatalf("after reset: %v", err)
	}
	// Aux blocks count too (same algo).
	m2 := newTestMiner(t)
	t2 := m2.c.Tip()
	for i := 0; i < 6; i++ {
		x, _, _, err := m2.add(m2.nextBlock(t2, C, true))
		if err != nil {
			t.Fatal(err)
		}
		t2 = x
	}
	if _, _, _, err := m2.add(m2.nextBlock(t2, C, true)); !errors.Is(err, ErrMaxConsecutive) {
		t.Fatalf("aux scrypt 7th: %v", err)
	}
	// Disabled when MaxConsecutive <= 0.
	p := RegTestParams()
	p.MaxConsecutive = 0
	ch := synthChain(p, algoSpecs(S, S, S, S, S, S, S, S))
	h := types.Header{PrevBlock: ch[8].Hash, Time: ch[8].Header.Time + 60, Bits: p.PowLimitBits[0]}
	if err := CheckHeaderContextual(&h, ch[8], p, farFuture); err != nil {
		t.Fatal(err)
	}
}
