package odo

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"
)

// Package-level checks for the Odocrypt transcription (the consensus package also verifies real DigiByte parents
// through the AuxPoW path: consensus/newalgos_test.go).

func TestKey(t *testing.T) {
	for _, c := range []struct{ in, want uint32 }{
		{0, 0},
		{ShapechangeInterval - 1, 0},
		{ShapechangeInterval, ShapechangeInterval},
		{5*ShapechangeInterval + 123, 5 * ShapechangeInterval},
		{1563753600 + 7, 1563753600 - 1563753600%ShapechangeInterval},
	} {
		if got := Key(c.in); got != c.want {
			t.Errorf("Key(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

// TestEncryptIsPermutation: Decrypt(Encrypt(x)) == x for several keys and inputs. A wrong s-box, p-box, rotation or
// round-key transcription almost always breaks invertibility, so this catches most copy errors from odocrypt.cpp.
func TestEncryptIsPermutation(t *testing.T) {
	for _, key := range []uint32{0, ShapechangeInterval, Key(1700000000), Key(1797600000), 0xfffffff0} {
		c := New(key)
		for i := 0; i < 8; i++ {
			plain := make([]byte, digestSize)
			for j := range plain {
				plain[j] = byte(int(key>>3) + i*31 + j*7)
			}
			enc := make([]byte, digestSize)
			c.Encrypt(enc, plain)
			if bytes.Equal(enc, plain) {
				t.Fatalf("key %d input %d: Encrypt is the identity", key, i)
			}
			dec := make([]byte, digestSize)
			c.Decrypt(dec, enc)
			if !bytes.Equal(dec, plain) {
				t.Fatalf("key %d input %d: Decrypt(Encrypt(x)) != x", key, i)
			}
		}
	}
}

func TestKeysGiveDifferentCiphers(t *testing.T) {
	plain := make([]byte, digestSize)
	a, b := make([]byte, digestSize), make([]byte, digestSize)
	New(Key(1797600000)).Encrypt(a, plain)
	New(Key(1797600000)+ShapechangeInterval).Encrypt(b, plain)
	if bytes.Equal(a, b) {
		t.Fatal("two shapechange keys encrypt the same block identically")
	}
}

// TestCacheMatchesFreshCipher: Hash goes through the key cache; it must equal a hash built from a fresh cipher,
// also after the ring has wrapped.
func TestCacheMatchesFreshCipher(t *testing.T) {
	data := bytes.Repeat([]byte{0x5a}, digestSize)
	first := Hash(data, 42*ShapechangeInterval)
	for k := uint32(0); k < cacheEntries+3; k++ {
		Hash(data, k*ShapechangeInterval)
	}
	if again := Hash(data, 42*ShapechangeInterval); again != first {
		t.Fatal("hash changed after the cache wrapped")
	}
	var buf [keccakStateLen]byte
	copy(buf[:], data)
	buf[digestSize] = 1
	New(42*ShapechangeInterval).Encrypt(buf[:digestSize], buf[:digestSize])
	var a [25]uint32
	for i := range a {
		a[i] = binary.LittleEndian.Uint32(buf[4*i:])
	}
	keccakP800(&a, 12)
	var want [32]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(want[4*i:], a[i])
	}
	if want != first {
		t.Fatal("cached cipher and fresh cipher disagree")
	}
}

func TestHashRejectsLongInput(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Hash accepted 81 bytes")
		}
	}()
	Hash(make([]byte, digestSize+1), 0)
}

func compactTarget(bits uint32) *big.Int {
	exp := bits >> 24
	mant := big.NewInt(int64(bits & 0x007fffff))
	if exp <= 3 {
		return mant.Rsh(mant, uint(8*(3-exp)))
	}
	return mant.Lsh(mant, uint(8*(exp-3)))
}

// TestRealDigiByteHeaders: real DigiByte mainnet Odocrypt blocks (pow/testdata/new_algo_blocks.json). The header's
// sha256d is the published block hash (the fixture is what it claims to be), and HeaderHash meets the block's bits.
// A random 32-byte value meets these targets with probability ~2^-70, so passing proves the transcription.
func TestRealDigiByteHeaders(t *testing.T) {
	raw, err := os.ReadFile("../testdata/new_algo_blocks.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Blocks []struct{ Coin, Algo, Hash, Header, Bits string }
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, b := range f.Blocks {
		if b.Algo != "odocrypt" {
			continue
		}
		n++
		hdr, err := hex.DecodeString(b.Header)
		if err != nil || len(hdr) != 80 {
			t.Fatalf("%s: bad header", b.Hash)
		}
		s1 := sha256.Sum256(hdr)
		s2 := sha256.Sum256(s1[:])
		for i, j := 0, 31; i < j; i, j = i+1, j-1 {
			s2[i], s2[j] = s2[j], s2[i]
		}
		if hex.EncodeToString(s2[:]) != b.Hash {
			t.Fatalf("%s: header does not hash to the published block hash", b.Hash)
		}
		bits, err := hex.DecodeString(b.Bits)
		if err != nil || len(bits) != 4 {
			t.Fatalf("%s: bad bits", b.Hash)
		}
		target := compactTarget(binary.BigEndian.Uint32(bits))
		h := HeaderHash(hdr)
		for i, j := 0, 31; i < j; i, j = i+1, j-1 { // little-endian uint256 -> big-endian for big.Int
			h[i], h[j] = h[j], h[i]
		}
		if v := new(big.Int).SetBytes(h[:]); v.Cmp(target) > 0 {
			t.Fatalf("%s: odocrypt hash %x above target %x", b.Hash, v, target)
		}
	}
	if n == 0 {
		t.Fatal("no odocrypt block in the fixture")
	}
}
