// Tests for GroestlcoinHash against real Groestlcoin mainnet headers.
// Original vein code (MIT).

package groestl

import (
	"encoding/hex"
	"math/big"
	"testing"
)

// Real Groestlcoin mainnet block headers (raw 80-byte serialization = first 160
// hex chars of the raw block). Fetched 2026-12-16 from the official Blockbook:
//
//	https://blockbook.groestlcoin.org/api/v2/block-index/<height>  (hash)
//	https://blockbook.groestlcoin.org/api/v2/rawblock/<hash>       (raw block)
//
// Hashes cross-checked with https://chainz.cryptoid.info/grs/api.dws?q=getblockhash&height=1000000
// and https://groestlsight.groestlcoin.org/api/block-index/<height>.
// The block hash is printed byte-reversed (explorer / RPC order).
var grsBlocks = []struct {
	height int
	hash   string
	header string
}{
	{0, "00000ac5927c594d49cc0bdb81759d0da8297eb614683d3acb62f0703b639023",
		"700000000000000000000000000000000000000000000000000000000000000000000000bb2866aaca46c4428ad08b57bc9d1493abaf64724b6c3052a7c8f958df68e93ced3d2b53ffff0f1e835b0300"},
	{1000000, "000000000df8560f2612d5f28b52ed1cf81b0f87ac0c9c7242cbcf721ca6854a",
		"03000000b33a09b2c75526aaed7dffe9b7d49c3f40ed9209610a69c1a956e5050000000049894605c4e22826c90e6cf99466d97368471a547908e7073d3124ac0da97d49098ade568a001a1cb3fa1708"},
	{5000000, "00000000000001045f5cab0cbbf61af50bd8eeb383d8a4dbd7772951c93f175e",
		"00000020218c00066ef83dd531519469bc50f9cc55d7aceec6b4a6c64e0c0000000000008f393d274038f33854d97a2c5d801c5b2591699cfca1e2d1b97d4e39b2e5d623cd9aed65705e1b1a5c5e6159"},
	{6380000, "000000000000f1a5b0eabe48c7c65de2e6b76d82fa24fd46785ad24ca60a93e1",
		"00000020b897158d8570b87b32612024c583ecba20294a83496797a6a0f900000000000092ebe96b4812489101edfbdccae9b59aab7325c8ed350db0a376f54444dbe1e2a2771d6b6e1c011ba2839a5a"},
}

func TestGroestlcoinMainnetHeaders(t *testing.T) {
	for _, b := range grsBlocks {
		hdr, err := hex.DecodeString(b.header)
		if err != nil || len(hdr) != 80 {
			t.Fatalf("height %d: bad header fixture (len %d, %v)", b.height, len(hdr), err)
		}
		h := GroestlcoinHash(hdr)
		if got := reversedHex(h[:]); got != b.hash {
			t.Fatalf("height %d: hash = %s, want %s", b.height, got, b.hash)
		}
		// Must equal the definition: first 32 bytes of Groestl-512(Groestl-512(hdr)).
		s1 := Sum512(hdr)
		s2 := Sum512(s1[:])
		if [32]byte(s2[:32]) != h {
			t.Fatalf("height %d: GroestlcoinHash differs from Sum512(Sum512(x))[:32]", b.height)
		}
		bits := uint32(hdr[72]) | uint32(hdr[73])<<8 | uint32(hdr[74])<<16 | uint32(hdr[75])<<24
		if !meetsCompact(h, bits) {
			t.Fatalf("height %d: hash %s above target of nBits %08x", b.height, b.hash, bits)
		}
		hdr[79] ^= 1
		h2 := GroestlcoinHash(hdr)
		if h2 == h || meetsCompact(h2, bits) {
			t.Fatalf("height %d: tampered header still valid", b.height)
		}
	}
}

func TestGroestlcoinHashNoAlloc(t *testing.T) {
	hdr, _ := hex.DecodeString(grsBlocks[1].header)
	if a := testing.AllocsPerRun(20, func() { GroestlcoinHash(hdr) }); a != 0 {
		t.Fatalf("GroestlcoinHash allocates %.0f times", a)
	}
}

func BenchmarkGroestlcoinHash80(b *testing.B) {
	hdr, _ := hex.DecodeString(grsBlocks[1].header)
	b.SetBytes(80)
	b.ReportAllocs()
	for b.Loop() {
		GroestlcoinHash(hdr)
	}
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
