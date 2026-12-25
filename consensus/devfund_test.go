package consensus

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

// TestMainnetDevFundAddressSet guards mainnet releases: with VEINIUM_MAINNET_RELEASE=1 (set by scripts/release.ps1 and
// scripts/release.sh for every non-testnet version) it fails until MainNetDevFundAddress holds the real mainnet P2PKH
// address, so the placeholder can never ship. veiniumd also refuses to start on mainnet without it.
func TestMainnetDevFundAddressSet(t *testing.T) {
	if os.Getenv("VEINIUM_MAINNET_RELEASE") != "1" && !MainNetParams().DevFundConfigured() {
		t.Skip("mainnet development fund address not set yet (release guard: VEINIUM_MAINNET_RELEASE=1)")
	}
	p := MainNetParams()
	pkh, err := DecodeAddress(MainNetDevFundAddress, p)
	if err != nil {
		t.Fatalf("MainNetDevFundAddress %q is not a valid mainnet P2PKH address (%v): set it in consensus/devfund.go "+
			"before any mainnet release", MainNetDevFundAddress, err)
	}
	if !bytes.Equal(p.DevFundScript, P2PKHScript(pkh)) || !p.DevFundConfigured() {
		t.Fatal("mainnet DevFundScript does not match MainNetDevFundAddress")
	}
}

func TestDevFundParams(t *testing.T) {
	for _, tc := range []struct {
		p      *Params
		addr   string
		height int64
	}{
		{TestNetParams(), TestNetDevFundAddress, 3000},
		{RegTestParams(), RegTestDevFundAddress, 1},
	} {
		pkh, err := DecodeAddress(tc.addr, tc.p)
		if err != nil {
			t.Fatalf("%s fund address: %v", tc.p.Name, err)
		}
		if !bytes.Equal(tc.p.DevFundScript, P2PKHScript(pkh)) || tc.p.DevFundAddress() != tc.addr {
			t.Fatalf("%s fund script/address mismatch", tc.p.Name)
		}
		if tc.p.DevFundHeight != tc.height || tc.p.DevFundActive(tc.height-1) || !tc.p.DevFundActive(tc.height) {
			t.Fatalf("%s activation %d, want %d", tc.p.Name, tc.p.DevFundHeight, tc.height)
		}
		if tc.p.DevFundActive(0) {
			t.Fatalf("%s: the rule must never apply to genesis", tc.p.Name)
		}
	}
	if TestNetDevFundHeight != TestNetNewAlgosHeight {
		t.Fatal("testnet3 fund activation must be the algos 8-12 upgrade height")
	}
	m := MainNetParams()
	if m.DevFundHeight != 1 || !m.DevFundActive(1) || m.DevFundActive(0) {
		t.Fatal("mainnet fund must apply from the first block after genesis")
	}
	if TestNetDevFundAddress == RegTestDevFundAddress {
		t.Fatal("testnet and regtest use distinct fund addresses")
	}
}

func TestDevFundAmount(t *testing.T) {
	for _, tc := range []struct{ s, f int64 }{
		{0, 0}, {-5, 0}, {1, 0}, {33, 0}, {34, 1}, {100, 3}, {199, 5},
		{10 * CoinUnit, 30_000_000}, // 10 VNM -> 0.3 VNM
		{5 * CoinUnit, 15_000_000},
		{2 * 10 * CoinUnit, 60_000_000}, // multiplier 2
		{10 * CoinUnit / 2, 15_000_000}, // multiplier 0.5
		{999_999_999, 29_999_999},       // floor
		{MaxMoney, MaxMoney * 3 / 100},  // no overflow
		{1_000_000_007, 30_000_000},     // floor(30_000_000.21)
	} {
		if got := DevFundAmount(tc.s); got != tc.f {
			t.Errorf("DevFundAmount(%d) = %d, want %d", tc.s, got, tc.f)
		}
		if tc.s > 0 && DevFundAmount(tc.s) > tc.s {
			t.Errorf("fund above subsidy for %d", tc.s)
		}
	}
	// Every halving era on mainnet at base subsidy: F = floor(S*3/100), miner = S - F, and the fund reaches 0 with
	// the subsidy.
	p := MainNetParams()
	var total int64
	for era := int64(0); era < 64; era++ {
		h := 1 + era*p.HalvingInterval
		s := BaseSubsidyAt(h, p)
		f := DevFundAt(h, s, p)
		if want := s * 3 / 100; f != want {
			t.Fatalf("era %d: fund %d want %d", era, f, want)
		}
		if s == 0 && f != 0 {
			t.Fatalf("era %d: S=0 must give F=0", era)
		}
		total += f * p.HalvingInterval
	}
	// The fund is ~3 % of the 21,024,000 VNM cap: 630,720 VNM minus per-era rounding; never more.
	if total > 630_720*CoinUnit || total < 630_700*CoinUnit {
		t.Fatalf("lifetime fund at base subsidy %d sat", total)
	}
	t.Logf("lifetime development fund at base subsidy: %d sat (%.8f VNM)", total, float64(total)/1e8)
	// Height 0 (genesis) never pays, whatever the subsidy argument.
	if DevFundAt(0, 10*CoinUnit, p) != 0 {
		t.Fatal("genesis pays no fund")
	}
}

// TestDevFundMultiplierExtremes: the fund follows the final (balanced) subsidy at the multiplier extremes of the
// mainnet launch set (five algos).
func TestDevFundMultiplierExtremes(t *testing.T) {
	p := MainNetParams()
	en := p.EnabledAlgos(1)
	// Lowest: an algo at m = 0.5 (share >= 2/5) while the others stay unclamped (sum of obs*m = 1): 0.5 x base.
	var mix [types.NumAlgos]int64
	mix[types.AlgoSHA256D], mix[types.AlgoScrypt], mix[types.AlgoKawPow], mix[types.AlgoX11], mix[types.AlgoGroestl] = 145, 54, 54, 54, 53
	lo := BalancedReward(p.BaseSubsidy, types.AlgoSHA256D, mix, 360, en)
	// Highest: one algo mined the whole window; a block of a missing algo pays ~3.87 x base.
	var counts [types.NumAlgos]int64
	counts[types.AlgoSHA256D] = 360
	hi := BalancedReward(p.BaseSubsidy, types.AlgoScrypt, counts, 360, en)
	if lo != 5*CoinUnit || DevFundAt(1, lo, p) != 15_000_000 || hi != 3_872_679_045 || DevFundAt(1, hi, p) != 116_180_371 {
		t.Fatalf("extremes: lo %d hi %d", lo, hi)
	}
	for _, s := range []int64{lo, hi} {
		f := DevFundAt(1, s, p)
		if f != s*3/100 || s-f+f != s {
			t.Fatalf("subsidy %d fund %d", s, f)
		}
		t.Logf("subsidy %.8f VNM -> fund %.8f VNM, miner %.8f VNM", float64(s)/1e8, float64(f)/1e8, float64(s-f)/1e8)
	}
	if lo >= p.BaseSubsidy || hi <= p.BaseSubsidy {
		t.Fatalf("extremes %d / %d", lo, hi)
	}
}

// TestDevFundEnvelope: the fund is computed on the subsidy after the launch envelope clamp (0 when the envelope
// leaves no room).
func TestDevFundEnvelope(t *testing.T) {
	p := MainNetParams()
	g := NewBlockIndex(p.Genesis.Header, nil)
	h := types.Header{PrevBlock: g.Hash, Time: uint32(p.LaunchTime), Bits: p.PowLimitBits[0]}
	tip := NewBlockIndex(h, g)
	tip.Supply = EmissionEnvelope(p.LaunchTime, p) - 7 // 7 sat of room left
	s := BlockReward(tip, types.AlgoSHA256D, p)
	if s != 7 || DevFundAt(tip.Height+1, s, p) != 0 {
		t.Fatalf("clamped subsidy %d fund %d", s, DevFundAt(tip.Height+1, s, p))
	}
	tip.Supply = EmissionEnvelope(p.LaunchTime, p) - 1000
	if s := BlockReward(tip, types.AlgoSHA256D, p); s != 1000 || DevFundAt(2, s, p) != 30 {
		t.Fatalf("clamped subsidy %d fund %d", s, DevFundAt(2, s, p))
	}
	tip.Supply = EmissionEnvelope(p.LaunchTime, p)
	if s := BlockReward(tip, types.AlgoSHA256D, p); s != 0 || DevFundAt(2, s, p) != 0 {
		t.Fatal("no room: S = 0 and F = 0")
	}
}

func fundBlock(outs ...types.TxOut) *types.Block {
	cb := CreateCoinbase(5, 0, nil, nil)
	cb.Outputs = outs
	return &types.Block{Txs: []*types.Tx{cb}}
}

func TestCheckDevFund(t *testing.T) {
	p := RegTestParams()
	s := 10 * CoinUnit
	f := DevFundAmount(s)
	fund := p.DevFundScript
	miner := P2PKHScript(Hash160([]byte("miner")))
	other := P2PKHScript(Hash160([]byte("not the fund")))
	for _, tc := range []struct {
		name string
		b    *types.Block
		ok   bool
	}{
		{"missing", fundBlock(types.TxOut{Value: s, ScriptPubKey: miner}), false},
		{"underpaid", fundBlock(types.TxOut{Value: s - f + 1, ScriptPubKey: miner}, types.TxOut{Value: f - 1, ScriptPubKey: fund}), false},
		{"wrong script", fundBlock(types.TxOut{Value: s - f, ScriptPubKey: miner}, types.TxOut{Value: f, ScriptPubKey: other}), false},
		{"script prefix", fundBlock(types.TxOut{Value: s - f, ScriptPubKey: miner}, types.TxOut{Value: f, ScriptPubKey: append(append([]byte{}, fund...), 0x61)}), false},
		{"split payment", fundBlock(types.TxOut{Value: s - f, ScriptPubKey: miner}, types.TxOut{Value: f / 2, ScriptPubKey: fund}, types.TxOut{Value: f - f/2, ScriptPubKey: fund}), false},
		{"exact", fundBlock(types.TxOut{Value: s - f, ScriptPubKey: miner}, types.TxOut{Value: f, ScriptPubKey: fund}), true},
		{"overpaid", fundBlock(types.TxOut{Value: 1, ScriptPubKey: miner}, types.TxOut{Value: s - 1, ScriptPubKey: fund}), true},
		{"fund first", fundBlock(types.TxOut{Value: f, ScriptPubKey: fund}, types.TxOut{Value: s - f, ScriptPubKey: miner}), true},
		{"fund only", fundBlock(types.TxOut{Value: f, ScriptPubKey: fund}), true},
	} {
		err := CheckDevFund(tc.b, 5, s, p)
		if tc.ok != (err == nil) {
			t.Errorf("%s: err = %v", tc.name, err)
		}
		if !tc.ok && !errors.Is(err, ErrDevFund) {
			t.Errorf("%s: want ErrDevFund, got %v", tc.name, err)
		}
	}
	// F = 0 (S = 0, S < 34 sat, or before activation): no output required.
	nofund := fundBlock(types.TxOut{Value: s, ScriptPubKey: miner})
	for _, c := range []struct{ h, s int64 }{{5, 0}, {5, 33}, {0, s}} {
		if err := CheckDevFund(nofund, c.h, c.s, p); err != nil {
			t.Errorf("height %d subsidy %d: %v", c.h, c.s, err)
		}
	}
	// Unconfigured network (mainnet placeholder): every block with F > 0 is invalid.
	u := RegTestParams()
	u.DevFundScript = nil
	if err := CheckDevFund(nofund, 5, s, u); !errors.Is(err, ErrDevFundUnset) {
		t.Fatalf("unset fund script: %v", err)
	}
}

// TestDevFundTestnetBoundary: on testnet3 the rule starts exactly at height 3000.
func TestDevFundTestnetBoundary(t *testing.T) {
	p := TestNetParams()
	s := 10 * CoinUnit
	miner := P2PKHScript(Hash160([]byte("miner")))
	nofund := fundBlock(types.TxOut{Value: s, ScriptPubKey: miner})
	if err := CheckDevFund(nofund, 2999, s, p); err != nil {
		t.Fatalf("height 2999 (before activation) must not need the fund: %v", err)
	}
	if err := CheckDevFund(nofund, 3000, s, p); !errors.Is(err, ErrDevFund) {
		t.Fatalf("height 3000 without the fund output: %v", err)
	}
	cb := CreateCoinbaseWithDevFund(3000, s, 0, miner, nil, p)
	if err := CheckDevFund(&types.Block{Txs: []*types.Tx{cb}}, 3000, s, p); err != nil {
		t.Fatal(err)
	}
	if cb2 := CreateCoinbaseWithDevFund(2999, s, 0, miner, nil, p); len(cb2.Outputs) != 1 || cb2.Outputs[0].Value != s {
		t.Fatal("no fund output before activation")
	}
}

func TestCreateCoinbaseWithDevFund(t *testing.T) {
	p := RegTestParams()
	miner := P2PKHScript(Hash160([]byte("miner")))
	s, fees := int64(10*CoinUnit), int64(12_345)
	cb := CreateCoinbaseWithDevFund(7, s, fees, miner, []byte("x"), p)
	if len(cb.Outputs) != 2 || cb.Outputs[0].Value != s+fees-30_000_000 || cb.Outputs[1].Value != 30_000_000 ||
		!bytes.Equal(cb.Outputs[1].ScriptPubKey, p.DevFundScript) || !bytes.Equal(cb.Outputs[0].ScriptPubKey, miner) {
		t.Fatalf("coinbase outputs %+v", cb.Outputs)
	}
	b := &types.Block{Txs: []*types.Tx{cb}}
	if err := CheckCoinbaseValue(b, s, fees); err != nil {
		t.Fatal(err)
	}
	if err := CheckDevFund(b, 7, s, p); err != nil {
		t.Fatal(err)
	}
	if DevFundOutputIndex(cb, p) != 1 {
		t.Fatal("fund output index")
	}
	cb.Outputs[1].ScriptPubKey[3] ^= 1 // the builder must have copied the script
	if bytes.Equal(cb.Outputs[1].ScriptPubKey, p.DevFundScript) || DevFundOutputIndex(cb, p) != -1 {
		t.Fatal("fund script aliased")
	}
}

// TestDevFundContextual: CheckContextual rejects regtest blocks without the fund output and accepts them with it.
func TestDevFundContextual(t *testing.T) {
	m := newTestMiner(t)
	g := m.c.Genesis()
	ok := m.nextBlock(g, types.AlgoSHA256D, false)
	if err := CheckContextual(ok, g, m.p, farFuture); err != nil {
		t.Fatalf("block with fund output: %v", err)
	}
	for name, mutate := range map[string]func(cb *types.Tx){
		"missing":   func(cb *types.Tx) { cb.Outputs = cb.Outputs[:1] },
		"underpaid": func(cb *types.Tx) { cb.Outputs[1].Value--; cb.Outputs[0].Value++ },
		"wrong":     func(cb *types.Tx) { cb.Outputs[1].ScriptPubKey = P2PKHScript(Hash160([]byte("thief"))) },
	} {
		b := m.nextBlock(g, types.AlgoSHA256D, false)
		mutate(b.Txs[0])
		b.Header.MerkleRoot = b.TxMerkleRoot()
		if err := CheckContextual(b, g, m.p, farFuture); !errors.Is(err, ErrDevFund) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A whole regtest chain mined with the fund output (aux and direct) is accepted.
	m.extend(g, rr(30, 0)...)
}
