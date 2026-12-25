// KAT tests for cubehash. Vectors: kat_data_test.go (sphlib 3.0 nist_vec512 =
// SHA-3 competition ShortMsgKAT_512), messages: vein/pow/x11/nistkat.
// Original vein code (MIT).

package cubehash

import (
	"encoding/hex"
	"testing"

	"github.com/Veinium/veinium/pow/x11/nistkat"
)

func TestShortMsgKAT512(t *testing.T) {
	for n := 0; n < 256; n++ {
		msg := nistkat.Msg(n)
		want := katShortMsg512[n]
		got := Sum512(msg)
		if hex.EncodeToString(got[:]) != want {
			t.Fatalf("Len=%d: got %x want %s", 8*n, got, want)
		}
	}
}

// TestStreaming checks split writes, misaligned input, Sum (non-destructive)
// and reuse of one Digest after Close against the same vectors.
func TestStreaming(t *testing.T) {
	d := New()
	var out [64]byte
	buf := make([]byte, 257)
	for n := 0; n < 256; n++ {
		msg := nistkat.Msg(n)
		want := katShortMsg512[n]
		// one byte at a time, from a misaligned copy
		copy(buf[1:], msg)
		for i := 0; i < n; i++ {
			d.Write(buf[1+i : 2+i])
		}
		if s := d.Sum(nil); hex.EncodeToString(s) != want {
			t.Fatalf("Len=%d: Sum got %x want %s", 8*n, s, want)
		}
		if err := d.Close(out[:], 0, 0); err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(out[:]) != want {
			t.Fatalf("Len=%d: bytewise got %x want %s", 8*n, out, want)
		}
		// two chunks at every 7th split point
		for k := 0; k <= n; k += 7 {
			d.Write(msg[:k])
			d.Write(msg[k:])
			d.Close(out[:], 0, 0)
			if hex.EncodeToString(out[:]) != want {
				t.Fatalf("Len=%d split %d: got %x want %s", 8*n, k, out, want)
			}
		}
	}
	if err := d.Close(out[:63], 0, 0); err == nil {
		t.Fatal("Close accepted a short dst")
	}
}

func TestSum512NoAlloc(t *testing.T) {
	msg := nistkat.Msg(80)
	if a := testing.AllocsPerRun(20, func() { Sum512(msg) }); a != 0 {
		t.Fatalf("Sum512 allocates %.0f times", a)
	}
}

func BenchmarkSum512_64B(b *testing.B) {
	msg := nistkat.Msg(64)
	b.SetBytes(64)
	b.ReportAllocs()
	for b.Loop() {
		Sum512(msg)
	}
}
