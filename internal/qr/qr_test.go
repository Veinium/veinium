package qr

import (
	"bytes"
	"strings"
	"testing"
)

// ISO 18004 / thonky.com worked example "HELLO WORLD" 1-M: data codewords -> 10 EC codewords.
func TestQRReedSolomon(t *testing.T) {
	data := []byte{32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17}
	want := []byte{196, 35, 39, 119, 235, 215, 231, 226, 93, 23}
	if got := rsRemainder(data, rsDivisor(10)); !bytes.Equal(got, want) {
		t.Fatalf("ec = %v want %v", got, want)
	}
}

func TestQRFormatBits(t *testing.T) {
	// Known format strings (ISO 18004 table C.1): M/mask0 = 101010000010010, L/mask4 = 110011000101111,
	// H/mask7 = 000100000111011 (level bits L=01 M=00 Q=11 H=10).
	for _, c := range []struct{ ecl, mask, want int }{{0, 0, 0b101010000010010}, {1, 4, 0b110011000101111}, {2, 7, 0b000100000111011}} {
		if got := qrFormatBits(c.ecl, c.mask); got != c.want {
			t.Errorf("format(%d,%d) = %015b want %015b", c.ecl, c.mask, got, c.want)
		}
	}
}

func finderAt(q *QR, r, c int) bool {
	for dy := 0; dy < 7; dy++ {
		for dx := 0; dx < 7; dx++ {
			d := max(abs(dx-3), abs(dy-3))
			if q.Modules[r+dy][c+dx] != (d != 2) {
				return false
			}
		}
	}
	return true
}

func TestQRStructure(t *testing.T) {
	for _, tc := range []struct {
		data string
		ver  int
	}{{"veinium:tQ5qY3fRrHkKm8NzWb2xJ7pLs4vD9eGh1A", 3}, {"x", 1}, {strings.Repeat("a", 160), 9}, {strings.Repeat("b", 213), 10}} {
		q, err := Encode([]byte(tc.data))
		if err != nil {
			t.Fatal(err)
		}
		if q.Version != tc.ver || q.Size != 17+4*tc.ver {
			t.Fatalf("%d bytes: version %d size %d, want version %d", len(tc.data), q.Version, q.Size, tc.ver)
		}
		n := q.Size
		if !finderAt(q, 0, 0) || !finderAt(q, 0, n-7) || !finderAt(q, n-7, 0) {
			t.Fatal("finder patterns missing")
		}
		for i := 8; i < n-8; i++ {
			if q.Modules[6][i] != (i%2 == 0) || q.Modules[i][6] != (i%2 == 0) {
				t.Fatal("timing pattern broken")
			}
		}
		if !q.Modules[n-8][8] {
			t.Fatal("dark module missing")
		}
		// both format-info copies must agree
		var f1, f2 int
		for i := 0; i <= 5; i++ {
			f1 |= b2i(q.Modules[i][8]) << i
		}
		f1 |= b2i(q.Modules[7][8])<<6 | b2i(q.Modules[8][8])<<7 | b2i(q.Modules[8][7])<<8
		for i := 9; i < 15; i++ {
			f1 |= b2i(q.Modules[8][14-i]) << i
		}
		for i := 0; i < 8; i++ {
			f2 |= b2i(q.Modules[8][n-1-i]) << i
		}
		for i := 8; i < 15; i++ {
			f2 |= b2i(q.Modules[n-15+i][8]) << i
		}
		if f1 != f2 || (f1^0x5412)>>13 != 0 { // level M = 00
			t.Fatalf("format info %015b / %015b", f1, f2)
		}
		if !strings.HasPrefix(q.SVG(), "<svg") {
			t.Fatal("svg")
		}
	}
	if _, err := Encode(make([]byte, 214)); err != ErrTooLong {
		t.Fatal("expected ErrTooLong")
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
