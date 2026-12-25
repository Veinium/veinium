package consensus

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow"
)

func TestCompactVectors(t *testing.T) {
	// Bitcoin arith_uint256 SetCompact/GetCompact vectors.
	tests := []struct {
		bits    uint32
		val     string // hex, may be negative
		compact uint32 // GetCompact(SetCompact(bits))
	}{
		{0x00000000, "0", 0},
		{0x00123456, "0", 0},
		{0x01003456, "0", 0},
		{0x02000056, "0", 0},
		{0x01123456, "12", 0x01120000},
		{0x02008000, "80", 0x02008000},
		{0x05009234, "92340000", 0x05009234},
		{0x04123456, "12345600", 0x04123456},
		{0x04923456, "-12345600", 0x04923456},
		{0x01fedcba, "-7e", 0x01fe0000},
		{0x20123456, "1234560000000000000000000000000000000000000000000000000000000000", 0x20123456},
		{0x1d00ffff, "ffff0000000000000000000000000000000000000000000000000000", 0x1d00ffff},
	}
	for _, tc := range tests {
		want, _ := new(big.Int).SetString(tc.val, 16)
		got := CompactToBig(tc.bits)
		if got.Cmp(want) != 0 {
			t.Errorf("CompactToBig(%08x)=%x want %x", tc.bits, got, want)
		}
		if c := BigToCompact(got); c != tc.compact {
			t.Errorf("BigToCompact(%x)=%08x want %08x", got, c, tc.compact)
		}
	}
}

func TestCompactRoundTripRandom(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 2000; i++ {
		b := make([]byte, 1+r.Intn(32))
		r.Read(b)
		x := new(big.Int).SetBytes(b)
		if x.Sign() == 0 {
			continue
		}
		c := BigToCompact(x)
		y := CompactToBig(c)
		if y.Cmp(x) > 0 || BigToCompact(y) != c {
			t.Fatalf("roundtrip %x -> %08x -> %x", x, c, y)
		}
		// precision: at least 15 significant bits kept
		diff := new(big.Int).Sub(x, y)
		if diff.Lsh(diff, 15).Cmp(x) > 0 {
			t.Fatalf("too lossy %x -> %x", x, y)
		}
	}
}

func TestTargetFromBits(t *testing.T) {
	tests := []struct {
		bits uint32
		ok   bool
	}{
		{0x1d00ffff, true},
		{0x207fffff, true},
		{0x00000000, false},
		{0x01003456, false}, // zero after shift
		{0x04923456, false}, // negative
		{0xff123456, false}, // overflow
		{0x22000001, true},  // exp 34, mant 1: within 256 bits? 1<<(8*31) ok
		{0x23000001, false}, // exp 35 overflow
		{0x21010000, false}, // mant > 0xff with exp 33
	}
	for _, tc := range tests {
		_, err := TargetFromBits(tc.bits)
		if (err == nil) != tc.ok {
			t.Errorf("%08x ok=%v err=%v", tc.bits, tc.ok, err)
		}
	}
}

func TestWork(t *testing.T) {
	if w := Work(0x1d00ffff); w.Cmp(big.NewInt(0x100010001)) != 0 {
		t.Fatalf("Work(diff1) = %v", w)
	}
	if w := Work(0x207fffff); w.Cmp(big.NewInt(2)) != 0 {
		t.Fatalf("Work(regtest) = %v", w)
	}
	if Work(0).Sign() != 0 || Work(0x04923456).Sign() != 0 {
		t.Fatal("invalid bits must have zero work")
	}
	if Work(0x1c00ffff).Cmp(Work(0x1d00ffff)) <= 0 {
		t.Fatal("harder target must have more work")
	}
}

func TestHashToBigMatchesPow(t *testing.T) {
	h := h32("x")
	if HashToBig(h).Cmp(pow.HashToBig(h)) != 0 {
		t.Fatal("HashToBig differs from pow.HashToBig")
	}
	var one types.Hash
	one[0] = 1
	if HashToBig(one).Cmp(big.NewInt(1)) != 0 {
		t.Fatal("little-endian")
	}
}
