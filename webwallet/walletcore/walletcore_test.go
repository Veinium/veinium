package walletcore

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/hd"
)

const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

var beforeLaunch = time.Unix(consensus.MainNetLaunchTime-1, 0)

func open(t *testing.T) *Session {
	t.Helper()
	s, err := Open(phrase, "", "testnet")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func fakeTxID(n byte) string {
	var h types.Hash
	h[0], h[31] = n, 0x5a
	return h.String()
}

func utxoAt(t *testing.T, s *Session, chain, idx uint32, n byte, value, conf int64, coinbase bool) UTXO {
	t.Helper()
	as, err := s.Addresses(chain, idx, 1)
	if err != nil {
		t.Fatal(err)
	}
	return UTXO{TxID: fakeTxID(n), Vout: uint32(n % 3), Value: value, Address: as[0].Address, Chain: chain, Index: idx,
		Height: 100, Confirmations: conf, Coinbase: coinbase}
}

func TestMainnetGate(t *testing.T) {
	if _, err := ParamsFor("mainnet", beforeLaunch); !errors.Is(err, ErrMainnetNotLaunched) {
		t.Fatalf("mainnet before launch: %v", err)
	}
	if p, err := ParamsFor("mainnet", time.Unix(consensus.MainNetLaunchTime, 0)); err != nil || p.Name != "mainnet" {
		t.Fatalf("mainnet at launch: %v", err)
	}
	// a mainnet wallet opens before the launch (addresses for miners) and refuses to sign until the launch
	defer func(f func() time.Time) { Now = f }(Now)
	Now = func() time.Time { return beforeLaunch }
	m, err := Open(phrase, "", "mainnet")
	if err != nil {
		t.Fatalf("mainnet wallet before launch: %v", err)
	}
	as, err := m.Addresses(0, 0, 1)
	if err != nil || as[0].Address != "VSz5Nd5ywAFwENU5m9JW3cUsb7vm9tNrh5" || as[0].Path != "m/44'/5656141'/0'/0/0" {
		t.Fatalf("mainnet address before launch: %+v %v", as, err)
	}
	req := SendRequest{UTXOs: []UTXO{{TxID: strings.Repeat("ab", 32), Value: 5e8, Address: as[0].Address, Height: 1, Confirmations: 200}},
		Outputs: []Output{{Address: as[0].Address, Value: 1e8}}, FeeRate: 1000}
	if ch, e := m.Addresses(1, 0, 1); e == nil {
		req.ChangeAddress = ch[0].Address
	}
	if _, err := m.BuildAndSign(req); !errors.Is(err, ErrMainnetNotLaunched) {
		t.Fatalf("mainnet signing before launch: %v", err)
	}
	Now = func() time.Time { return time.Unix(consensus.MainNetLaunchTime, 0) }
	if tx, err := m.BuildAndSign(req); err != nil || tx == nil {
		t.Fatalf("mainnet signing at launch: %v", err)
	}
	if _, err := ParamsFor("bogus", beforeLaunch); err == nil {
		t.Fatal("unknown network")
	}
	// address validation works for mainnet addresses at any time (to tell users what they pasted)
	if err := ValidateAddress("VSz5Nd5ywAFwENU5m9JW3cUsb7vm9tNrh5", "mainnet"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAddress("VSz5Nd5ywAFwENU5m9JW3cUsb7vm9tNrh5", "testnet"); err == nil || !strings.Contains(err.Error(), "testnet") {
		t.Fatalf("mainnet address on testnet: %v", err)
	}
	if err := ValidateAddress("tCEDTHevFvG9CF6SCw3c4E7yxi9Tmnvr2y", "testnet"); err == nil {
		t.Fatal("bad checksum accepted")
	}
}

func TestAmounts(t *testing.T) {
	good := map[string]int64{"1": 100000000, "0.5": 50000000, ".00000546": 546, "12.34567890": 1234567890, " 3 ": 300000000, "0": 0}
	for s, want := range good {
		if v, err := ParseAmount(s); err != nil || v != want {
			t.Errorf("%q: %d %v", s, v, err)
		}
	}
	for _, s := range []string{"", "1.123456789", "-1", "1e5", "abc", "1,5", "99999999999", "21024001"} {
		if _, err := ParseAmount(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	if FormatAmount(123456789) != "1.23456789" || FormatAmount(-5) != "-0.00000005" {
		t.Error("format")
	}
}

func TestSessionAddresses(t *testing.T) {
	s := open(t)
	acct, _ := hd.NewAccountFromMnemonic(phrase, "", consensus.TestNetParams(), 0)
	as, err := s.Addresses(hd.Internal, 3, 4)
	if err != nil || len(as) != 4 {
		t.Fatal(err)
	}
	for _, a := range as {
		want, _ := acct.Address(a.Chain, a.Index)
		if a.Address != want || a.Path != acct.Path(a.Chain, a.Index) {
			t.Fatalf("%+v want %s", a, want)
		}
	}
	if as[0].Path != "m/44'/1'/0'/1/3" {
		t.Fatal(as[0].Path)
	}
	info := s.Info()
	if info.CoinType != hd.TestCoinType || info.GapLimit != 20 || info.Maturity != 100 || !strings.HasPrefix(info.XPub, "tpub") {
		t.Fatalf("%+v", info)
	}
	s.Close()
	if _, err := s.Addresses(0, 0, 1); !errors.Is(err, ErrNoSession) {
		t.Fatal("closed session still derives")
	}
}

func verifyTx(t *testing.T, s *Session, st *SignedTx, us []UTXO) *types.Tx {
	t.Helper()
	raw, _ := hex.DecodeString(st.Hex)
	tx, err := types.DeserializeTx(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if tx.TxID().String() != st.TxID || len(raw) != st.Size {
		t.Fatal("txid/size")
	}
	byOP := map[string]UTXO{}
	for _, u := range us {
		byOP[u.TxID+":"+string(rune('0'+u.Vout))] = u
	}
	var in, out int64
	for i, ti := range tx.Inputs {
		u, ok := byOP[ti.Prev.TxID.String()+":"+string(rune('0'+ti.Prev.Index))]
		if !ok {
			t.Fatalf("input %d spends an unknown coin", i)
		}
		pkh, _ := consensus.DecodeAddress(u.Address, s.Params())
		if err := consensus.VerifyP2PKH(tx, i, consensus.P2PKHScript(pkh)); err != nil {
			t.Fatalf("input %d: %v", i, err)
		}
		in += u.Value
	}
	for _, o := range tx.Outputs {
		if o.Value < DustLimit {
			t.Fatalf("dust output %d", o.Value)
		}
		out += o.Value
	}
	if in-out != st.Fee {
		t.Fatalf("fee %d, inputs-outputs %d", st.Fee, in-out)
	}
	if st.Fee*1000 < MinRelayFeeRate*int64(len(raw)) {
		t.Fatalf("fee %d below relay minimum for %d bytes", st.Fee, len(raw))
	}
	return tx
}

func TestBuildAndSign(t *testing.T) {
	s := open(t)
	dest := "tCEDTHevFvG9CF6SCw3c4E7yxi9Tmnvr2x" // receive/0 of the same phrase: fine as a recipient
	other, _ := Open("legal winner thank year wave sausage worth useful legal winner thank yellow", "", "testnet")
	defer other.Close()
	oa, _ := other.Addresses(0, 0, 1)
	dest = oa[0].Address
	us := []UTXO{
		utxoAt(t, s, 0, 0, 1, 10*consensus.CoinUnit, 6, false),
		utxoAt(t, s, 0, 2, 2, 2*consensus.CoinUnit, 1, false),
		utxoAt(t, s, 0, 5, 3, 50*consensus.CoinUnit, 99, true),  // immature coinbase: never spent
		utxoAt(t, s, 1, 0, 4, 40*consensus.CoinUnit, 0, false),  // unconfirmed, not ours: never spent
		utxoAt(t, s, 0, 7, 5, 25*consensus.CoinUnit, 100, true), // mature coinbase
	}
	conf, pend, imm := Balances(us, 100)
	if conf != 37*consensus.CoinUnit || pend != 40*consensus.CoinUnit || imm != 50*consensus.CoinUnit {
		t.Fatalf("balances %d %d %d", conf, pend, imm)
	}
	ch, _ := s.Addresses(1, 3, 1)
	req := SendRequest{UTXOs: us, Outputs: []Output{{Address: dest, Value: 30 * consensus.CoinUnit}}, FeeRate: 2000,
		ChangeAddress: ch[0].Address, ChangeIndex: 3}
	st, err := s.BuildAndSign(req)
	if err != nil {
		t.Fatal(err)
	}
	tx := verifyTx(t, s, st, us)
	// 25 (mature coinbase) + 10: two inputs, largest first
	if st.Inputs != 2 || len(tx.Outputs) != 2 || st.Amount != 30*consensus.CoinUnit {
		t.Fatalf("%+v", st)
	}
	if st.Fee != FeeFor(2, 2, 2000) || st.Change != 35*consensus.CoinUnit-30*consensus.CoinUnit-st.Fee {
		t.Fatalf("fee %d change %d", st.Fee, st.Change)
	}
	pkh, _ := consensus.DecodeAddress(ch[0].Address, s.Params())
	if !bytes.Equal(tx.Outputs[1].ScriptPubKey, consensus.P2PKHScript(pkh)) {
		t.Fatal("change output")
	}
	// RFC6979: deterministic
	st2, _ := s.BuildAndSign(req)
	if st2.Hex != st.Hex {
		t.Fatal("signing is not deterministic")
	}

	// errors
	bad := req
	bad.Outputs = []Output{{Address: dest, Value: 545}}
	if _, err := s.BuildAndSign(bad); err == nil || !strings.Contains(err.Error(), "too small") {
		t.Fatalf("dust: %v", err)
	}
	bad.Outputs = []Output{{Address: dest, Value: 38 * consensus.CoinUnit}}
	if _, err := s.BuildAndSign(bad); !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("insufficient: %v", err)
	}
	bad.Outputs = []Output{{Address: "VSz5Nd5ywAFwENU5m9JW3cUsb7vm9tNrh5", Value: consensus.CoinUnit}}
	if _, err := s.BuildAndSign(bad); err == nil || !strings.Contains(err.Error(), "testnet") {
		t.Fatalf("wrong network: %v", err)
	}
	bad = req
	bad.ChangeIndex = 4
	if _, err := s.BuildAndSign(bad); err == nil || !strings.Contains(err.Error(), "change address") {
		t.Fatalf("foreign change: %v", err)
	}
	bad = req
	wrong := append([]UTXO(nil), us...)
	wrong[4].Index = 8 // claims a position whose address differs
	bad.UTXOs = wrong
	if _, err := s.BuildAndSign(bad); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Fatalf("foreign coin: %v", err)
	}
	bad = req
	bad.FeeRate = MaxFeeRate + 1
	if _, err := s.BuildAndSign(bad); err == nil {
		t.Fatal("absurd fee accepted")
	}
	bad = req
	bad.FeeRate = 1 // raised to the relay minimum
	if st, err := s.BuildAndSign(bad); err != nil || st.FeeRate != MinRelayFeeRate {
		t.Fatalf("low fee rate: %v", err)
	}
}

func TestSendMaxAndDustChange(t *testing.T) {
	s := open(t)
	us := []UTXO{
		utxoAt(t, s, 0, 0, 1, 3*consensus.CoinUnit, 3, false),
		utxoAt(t, s, 1, 1, 2, 1*consensus.CoinUnit, 0, false),
	}
	us[1].Trusted = true // our own pending change: spendable
	dest := "tCEDTHevFvG9CF6SCw3c4E7yxi9Tmnvr2x"
	max := MaxSendable(us, 1000, 100)
	st, err := s.BuildAndSign(SendRequest{UTXOs: us, Outputs: []Output{{Address: dest}}, FeeRate: 1000, SendMax: true})
	if err != nil {
		t.Fatal(err)
	}
	tx := verifyTx(t, s, st, us)
	if len(tx.Outputs) != 1 || st.Amount != max || st.Amount+st.Fee != 4*consensus.CoinUnit || st.Fee != FeeFor(2, 1, 1000) {
		t.Fatalf("send max %+v (max %d)", st, max)
	}
	// a remainder below the dust limit goes to the fee instead of a change output
	amt := 3*consensus.CoinUnit - FeeFor(1, 2, 1000) - 500
	ch, _ := s.Addresses(1, 0, 1)
	st, err = s.BuildAndSign(SendRequest{UTXOs: us[:1], Outputs: []Output{{Address: dest, Value: amt}}, FeeRate: 1000,
		ChangeAddress: ch[0].Address, ChangeIndex: 0})
	if err != nil {
		t.Fatal(err)
	}
	tx = verifyTx(t, s, st, us)
	if len(tx.Outputs) != 1 || st.Change != 0 || st.Fee != FeeFor(1, 2, 1000)+500 {
		t.Fatalf("dust change %+v", st)
	}
	if MaxSendable(nil, 1000, 100) != 0 {
		t.Fatal("max of nothing")
	}
}

func TestCheckMnemonic(t *testing.T) {
	n, err := CheckMnemonic("  ABANDON abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about ")
	if err != nil || n != phrase {
		t.Fatalf("%q %v", n, err)
	}
	m, err := NewMnemonic(12)
	if err != nil || len(strings.Fields(m)) != 12 {
		t.Fatal(err)
	}
	if _, err := Open(m+"x", "", "testnet"); err == nil {
		t.Fatal("bad phrase opened")
	}
	// the BIP39 passphrase changes every address
	a, _ := Open(phrase, "", "testnet")
	b, _ := Open(phrase, "TREZOR", "testnet")
	x, _ := a.Addresses(0, 0, 1)
	y, _ := b.Addresses(0, 0, 1)
	if x[0].Address == y[0].Address {
		t.Fatal("passphrase ignored")
	}
}
