package rpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/node/wallet"
)

func TestParseAmountStrict(t *testing.T) {
	good := map[string]int64{"1": 1e8, "0.00000001": 1, ".5": 5e7, "1.": 1e8, "21024000": consensus.MaxMoney,
		"21024000.00000000": consensus.MaxMoney, "1e-8": 1, "2.5E3": 2500e8, "007.10": 710000000}
	for s, want := range good {
		if v, err := parseAmount(s); err != nil || v != want {
			t.Errorf("%q: %d %v, want %d", s, v, err, want)
		}
	}
	for _, s := range []string{"", ".", "-1", "+1", "1.+5", "1.-5", "1.5.5", " 1", "1 ", "0x10", "1_000",
		"21024000.00000001", "99999999999999999999", "1.000000001", "nan", "inf", "1e300", "１"} {
		if v, err := parseAmount(s); err == nil {
			t.Errorf("%q accepted as %d", s, v)
		}
	}
}

func TestParsePaymentsStrict(t *testing.T) {
	ok := func(string) error { return nil }
	for _, s := range []string{`{"a":1,"a":2}`, `{}`, `{"a":1} x`, `{"a":1}{"b":1}`, `[1]`, `{"a":-1}`, `{"a":0}`} {
		if _, err := parsePayments(json.RawMessage(s), ok); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i <= wallet.MaxPayments; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"a%d":1`, i)
	}
	b.WriteString("}")
	if _, err := parsePayments(json.RawMessage(b.String()), ok); err == nil {
		t.Error("too many recipients accepted")
	}
	p, err := parsePayments(json.RawMessage(`{"a":"1.5","b":2}`), ok)
	if err != nil || len(p) != 2 || p[0].Amount != 150000000 || p[1].Amount != 2e8 {
		t.Fatalf("%v %v", p, err)
	}
}

// parseAmount accepts exactly the decimal strings with at most 8 decimals in (0, MaxMoney] (plus exponent forms),
// and returns their exact value in satoshis.
func FuzzParseAmount(f *testing.F) {
	for _, s := range []string{"1", "0.00000001", "21024000", "21024000.00000001", "1.+5", "1e-8", "2.5E3", ".5", "-1",
		"1.5.5", "0x10", "99999999999999999999"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := parseAmount(s)
		if err != nil {
			return
		}
		if v < 0 || v > consensus.MaxMoney {
			t.Fatalf("%q -> %d out of range", s, v)
		}
		if strings.ContainsAny(s, "eE") {
			return
		}
		// Exact decimal value.
		r, ok := new(big.Rat).SetString(s)
		if !ok {
			t.Fatalf("%q accepted but not a decimal", s)
		}
		if strings.ContainsAny(s, "+-/ ") {
			t.Fatalf("%q accepted with a sign or separator", s)
		}
		r.Mul(r, big.NewRat(consensus.CoinUnit, 1))
		if !r.IsInt() || r.Num().Int64() != v {
			t.Fatalf("%q -> %d, exact %s", s, v, r.RatString())
		}
	})
}

func FuzzParsePayments(f *testing.F) {
	for _, s := range []string{`{"VaddrA":1,"VaddrB":"0.5"}`, `{"a":1,"a":2}`, `{"a":1e-8}`, `{}`, `{"a":1}}`,
		`{"a":{"b":1}}`, `{"a":1,}`, `{"a":21024000.00000001}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, obj []byte) {
		pays, err := parsePayments(json.RawMessage(obj), func(a string) error {
			if a == "" || len(a) > consensus.MaxAddressLen {
				return errors.New("bad address")
			}
			return nil
		})
		if err != nil {
			return
		}
		if len(pays) == 0 || len(pays) > wallet.MaxPayments {
			t.Fatalf("%d payments", len(pays))
		}
		seen := map[string]bool{}
		for _, p := range pays {
			if p.Amount <= 0 || p.Amount > consensus.MaxMoney || seen[p.Address] {
				t.Fatalf("payment %+v", p)
			}
			seen[p.Address] = true
		}
		if !json.Valid(obj) {
			t.Fatalf("invalid JSON accepted: %q", obj)
		}
	})
}
