// Tests for the X11 chain: known-answer strings and real Dash mainnet headers.
// Original vein code (MIT).

package x11

import (
	"encoding/hex"
	"math/big"
	"testing"
)

// Short-string vectors published with go-x11 (x11_test.go, ISC), the same values
// as other X11 implementations (e.g. the "DASH" and empty-string vectors).
var stringVectors = []struct{ in, want string }{
	{"", "51b572209083576ea221c27e62b4e22063257571ccb6cc3dc3cd17eb67584eba"},
	{"DASH", "fe809ebca8753d907f6ad32cdcf8e5c4e090d7bece5df35b2147e10b88c12d26"},
	{"The quick brown fox jumps over the lazy dog", "534536a4e4f16b32447f02f77200449dc2f23b532e3d9878fe111c9de666bc5c"},
}

func TestStrings(t *testing.T) {
	for _, v := range stringVectors {
		got := Sum([]byte(v.in))
		if hex.EncodeToString(got[:]) != v.want {
			t.Errorf("X11(%q) = %x, want %s", v.in, got, v.want)
		}
	}
}

// Real Dash mainnet block headers (raw 80-byte serialization = first 160 hex
// chars of the raw block returned by the Insight API). Fetched 2026-12-16 from
//
//	https://insight.dash.org/insight-api/block-index/<height>  (hash)
//	https://insight.dash.org/insight-api/rawblock/<hash>       (raw block)
//
// The block hash is printed byte-reversed (explorer / RPC order).
var dashBlocks = []struct {
	height int
	hash   string
	header string
}{
	{0, "00000ffd590b1485b3caadc19b22e6379c733355108f107a430458cdf3407ab6",
		"010000000000000000000000000000000000000000000000000000000000000000000000c762a6567f3cc092f0684bb62b7e00a84890b990f07cc71a6bb58d64b98e02e0022ddb52f0ff0f1ec23fb901"},
	{1000000, "000000000000000c9167ee9675411440e10e9adbc21fb57b88879fc293e9d494",
		"0000002014ecf22e110c6268fdc7e654c81f848d7ea216d6528ef5384900000000000000595c1a25a6109ba69d5e9bd095a69b1919875b3e360ea35d5b76968b1787f89eb873325c1c444a198ca26a1d"},
	{2000000, "0000000000000009bd68b5e00976c3f7482d4cc12b6596614fbba5678ef13a59",
		"0000002032060b2816b25db4cbc20dad9c6bdba406851191ba3be8c41d0000000000000029b59c356e22194a12227b79e867a56bc730b3b445b285634a1c763696cb3865e8b19865f3144c19c67780e8"},
	{2380000, "00000000000000142874b6314fb3129cf0db2227ecff298d4461a7b5a4d2b2c7",
		"00000020f420dee8c0aceabc77b50b341d1d8c842424941a63c8c6901200000000000000a7e1efb5c3c4b14eb2fb42cc5bfdc0325a7dd85c50ac34a757e0f3025797df0f753a2a697a6924195813f61d"},
}

func TestDashMainnetHeaders(t *testing.T) {
	for _, b := range dashBlocks {
		hdr, err := hex.DecodeString(b.header)
		if err != nil || len(hdr) != 80 {
			t.Fatalf("height %d: bad header fixture (len %d, %v)", b.height, len(hdr), err)
		}
		h := Sum(hdr)
		if got := reversedHex(h[:]); got != b.hash {
			t.Fatalf("height %d: X11 = %s, want %s", b.height, got, b.hash)
		}
		// Proof of work: hash (little-endian uint256) <= target(nBits).
		bits := uint32(hdr[72]) | uint32(hdr[73])<<8 | uint32(hdr[74])<<16 | uint32(hdr[75])<<24
		if !meetsCompact(h, bits) {
			t.Fatalf("height %d: hash %s above target of nBits %08x", b.height, b.hash, bits)
		}
		// A single flipped nonce bit must give a different hash that misses the target
		// (overwhelmingly likely at these difficulties).
		hdr[79] ^= 1
		h2 := Sum(hdr)
		if h2 == h || meetsCompact(h2, bits) {
			t.Fatalf("height %d: tampered header still valid", b.height)
		}
	}
}

func TestSumNoAlloc(t *testing.T) {
	hdr, _ := hex.DecodeString(dashBlocks[1].header)
	if a := testing.AllocsPerRun(20, func() { Sum(hdr) }); a != 0 {
		t.Fatalf("Sum allocates %.0f times", a)
	}
}

func BenchmarkSum80(b *testing.B) {
	hdr, _ := hex.DecodeString(dashBlocks[1].header)
	b.SetBytes(80)
	b.ReportAllocs()
	for b.Loop() {
		Sum(hdr)
	}
}

func BenchmarkSum80Parallel(b *testing.B) {
	hdr, _ := hex.DecodeString(dashBlocks[1].header)
	b.SetBytes(80)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			Sum(hdr)
		}
	})
}

func reversedHex(h []byte) string {
	r := make([]byte, len(h))
	for i := range h {
		r[len(h)-1-i] = h[i]
	}
	return hex.EncodeToString(r)
}

// meetsCompact reports whether hash, read as a little-endian uint256, is <= the
// target encoded by the Bitcoin compact nBits (positive, non-overflowing).
func meetsCompact(hash [32]byte, bits uint32) bool {
	exp := uint(bits >> 24)
	mant := new(big.Int).SetUint64(uint64(bits & 0x007fffff))
	if bits&0x00800000 != 0 || mant.Sign() == 0 {
		return false
	}
	var target *big.Int
	if exp <= 3 {
		target = mant.Rsh(mant, 8*(3-exp))
	} else {
		target = mant.Lsh(mant, 8*(exp-3))
	}
	be := make([]byte, 32)
	for i := range hash {
		be[31-i] = hash[i]
	}
	return new(big.Int).SetBytes(be).Cmp(target) <= 0
}
