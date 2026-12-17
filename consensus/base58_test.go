package consensus

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/rand"
	"strings"
	"testing"
)

func TestBase58Vectors(t *testing.T) {
	// Bitcoin Core base58_encode_decode.json
	tests := []struct{ hex, enc string }{
		{"", ""},
		{"61", "2g"},
		{"626262", "a3gV"},
		{"636363", "aPEr"},
		{"73696d706c792061206c6f6e6720737472696e67", "2cFupjhnEsSn59qHXstmK2ffpLv2"},
		{"00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"},
		{"516b6fcd0f", "ABnLTmg"},
		{"bf4f89001e670274dd", "3SEo3LWLoPntC"},
		{"572e4794", "3EFU7m"},
		{"ecac89cad93923c02321", "EJDM8drfXA6uyA"},
		{"10c8511e", "Rt5zm"},
		{"00000000000000000000", "1111111111"},
		{"000111d38e5fc9071ffcd20b4a763cc9ae4f252bb4e48fd66a835e252ada93ff480d6dd43dc62a641155a5", "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"},
	}
	for _, tc := range tests {
		b, _ := hex.DecodeString(tc.hex)
		if got := Base58Encode(b); got != tc.enc {
			t.Errorf("encode %s = %s want %s", tc.hex, got, tc.enc)
		}
		d, err := Base58Decode(tc.enc)
		if err != nil || !bytes.Equal(d, b) {
			t.Errorf("decode %s = %x %v", tc.enc, d, err)
		}
	}
	for _, bad := range []string{"0", "O", "I", "l", "abc+", "é"} {
		if _, err := Base58Decode(bad); !errors.Is(err, ErrBase58Char) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestBase58RandomRoundTrip(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for i := 0; i < 1000; i++ {
		b := make([]byte, r.Intn(40))
		r.Read(b)
		if r.Intn(4) == 0 && len(b) > 2 {
			b[0], b[1] = 0, 0
		}
		d, err := Base58Decode(Base58Encode(b))
		if err != nil || !bytes.Equal(d, b) {
			t.Fatalf("roundtrip %x", b)
		}
	}
}

func TestAddressBitcoinVector(t *testing.T) {
	// Bitcoin wiki "Technical background of version 1 Bitcoin addresses".
	pub, _ := hex.DecodeString("0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352")
	pkh := Hash160(pub)
	if hex.EncodeToString(pkh[:]) != "f54a5851e9372b87810a8e60cdd2e7cfd80b6e31" {
		t.Fatalf("Hash160 = %x", pkh)
	}
	btc := &Params{AddrVersion: 0x00}
	if a := EncodeAddress(pkh, btc); a != "1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs" {
		t.Fatalf("address %s", a)
	}
	got, err := DecodeAddress("1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs", btc)
	if err != nil || got != pkh {
		t.Fatal("decode")
	}
}

func TestAddressNetworks(t *testing.T) {
	m, tn := MainNetParams(), TestNetParams()
	pkh := Hash160([]byte("vein"))
	am, at := EncodeAddress(pkh, m), EncodeAddress(pkh, tn)
	if !strings.HasPrefix(am, "V") {
		t.Fatalf("mainnet %s", am)
	}
	if h, err := DecodeAddress(am, m); err != nil || h != pkh {
		t.Fatal("mainnet roundtrip")
	}
	if h, err := DecodeAddress(at, tn); err != nil || h != pkh {
		t.Fatal("testnet roundtrip")
	}
	if _, err := DecodeAddress(am, tn); !errors.Is(err, ErrAddrVersion) {
		t.Fatal("cross-network must fail")
	}
	// checksum corruption
	bad := []byte(am)
	if bad[10] == 'a' {
		bad[10] = 'b'
	} else {
		bad[10] = 'a'
	}
	if _, err := DecodeAddress(string(bad), m); !errors.Is(err, ErrBase58Checksum) {
		t.Fatalf("checksum: %v", err)
	}
	if _, err := DecodeAddress("1111", m); !errors.Is(err, ErrBase58Length) {
		t.Fatal("short")
	}
	// wrong payload length with valid checksum
	if _, err := DecodeAddress(Base58CheckEncode(m.AddrVersion, make([]byte, 21)), m); !errors.Is(err, ErrBase58Length) {
		t.Fatal("payload length")
	}
}
