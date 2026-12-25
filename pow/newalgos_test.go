package pow

import (
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strconv"
	"testing"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow/odo"
)

// newAlgoBlock is one real parent block of testdata/new_algo_blocks.json (sources in the file).
type newAlgoBlock struct {
	Coin, Algo, Hash, Header, Bits, Coinbase string
	Height                                   uint32
	Txids                                    []string
}

func loadNewAlgoBlocks(t testing.TB) []newAlgoBlock {
	t.Helper()
	raw, err := os.ReadFile("testdata/new_algo_blocks.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Blocks []newAlgoBlock }
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f.Blocks
}

// veinHeader converts a parent's serialized header to the Veinium PoW header for its algo: 80 bytes as is; Firo's
// 120-byte ProgPoW header gets the zero nNonce32 slot at offset 76 (124-byte kawpow layout).
func (b newAlgoBlock) veinHeader(t testing.TB) []byte {
	h := mustHex(t, b.Header)
	if b.Algo != "firopow" {
		return h
	}
	if len(h) != 120 {
		t.Fatalf("firo header %d bytes", len(h))
	}
	out := make([]byte, 0, KawPowHeaderLen)
	out = append(out, h[:76]...)
	out = append(out, 0, 0, 0, 0)
	return append(out, h[76:]...)
}

func bitsTarget(t testing.TB, s string) *big.Int {
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		t.Fatal(err)
	}
	return compactToBig(uint32(v))
}

// TestNewAlgosRealParentBlocks: every real parent block hashes (with pow.Hash, the function consensus uses) to a
// value that meets its own bits, and for the coins whose block hash IS the PoW hash (Radiant) to the block hash.
// DigiByte and Firo block hashes are sha256d of the header (checked too). Any bit flip breaks the PoW.
func TestNewAlgosRealParentBlocks(t *testing.T) {
	seen := map[string]int{}
	for _, b := range loadNewAlgoBlocks(t) {
		algo, ok := types.AlgoFromName(b.Algo)
		if !ok {
			t.Fatalf("unknown algo %s", b.Algo)
		}
		if testing.Short() && algo == types.AlgoFiroPow && seen[b.Algo] > 0 {
			continue // one Firo block in -short (epoch 1100 light cache is ~160 MB / several seconds)
		}
		seen[b.Algo]++
		hdr := b.veinHeader(t)
		h, err := Hash(algo, hdr)
		if err != nil {
			t.Fatalf("%s %d: %v", b.Coin, b.Height, err)
		}
		target := bitsTarget(t, b.Bits)
		if HashToBig(h).Cmp(target) > 0 {
			t.Fatalf("%s %s %d: pow hash %s above target %s", b.Coin, b.Algo, b.Height, h, b.Bits)
		}
		if ok, err := Verify(algo, hdr, target); !ok || err != nil {
			t.Fatalf("%s %d: Verify %v %v", b.Coin, b.Height, ok, err)
		}
		switch b.Coin {
		case "RXD":
			if h.String() != b.Hash {
				t.Fatalf("radiant %d: hash %s want %s", b.Height, h, b.Hash)
			}
		case "DGB":
			if types.DoubleSHA256(hdr).String() != b.Hash {
				t.Fatalf("dgb %d: block hash", b.Height)
			}
		case "FIRO":
			if FiroBlockHash(hdr).String() != b.Hash || types.DoubleSHA256(mustHex(t, b.Header)).String() != b.Hash {
				t.Fatalf("firo %d: block hash %s want %s", b.Height, FiroBlockHash(hdr), b.Hash)
			}
			fin, err := FiroPowFinalNoVerify(hdr)
			if err != nil || fin != h {
				t.Fatalf("firo %d: final without verification %s / %s %v", b.Height, fin, h, err)
			}
			mix, final, err := FiroPowCompute(hdr[:80], b.Height, binary.LittleEndian.Uint64(hdr[84:92]))
			if err != nil || final != h || string(mix[:]) != string(hdr[92:124]) {
				t.Fatalf("firo %d: FiroPowCompute", b.Height)
			}
		}
		// A one-bit change in the merkle root must break the PoW (for kawpow-layout headers: the mix check).
		bad := append([]byte(nil), hdr...)
		bad[40] ^= 1
		if ok, err := Verify(algo, bad, target); ok {
			t.Fatalf("%s %d: tampered header still valid (%v)", b.Coin, b.Height, err)
		}
		// The block does not pass under another bitcoin80 algo's hash.
		if len(hdr) == HeaderLen {
			for _, other := range []int{types.AlgoSHA256D, types.AlgoSHA512256D, types.AlgoSkein, types.AlgoQubit, types.AlgoOdocrypt} {
				if other == algo || (other == types.AlgoSHA256D && b.Coin == "DGB") {
					continue // a DGB block hash is sha256d(header), not a PoW
				}
				if ok, _ := Verify(other, hdr, target); ok {
					t.Fatalf("%s %d valid under %s", b.Coin, b.Height, types.AlgoName(other))
				}
			}
		}
	}
	for _, a := range []string{"sha512256d", "skein", "qubit", "odocrypt", "firopow"} {
		if seen[a] == 0 {
			t.Fatalf("no real block for %s", a)
		}
	}
}

// FIPS 180-4 SHA-512/256 test vectors (NIST CSRC examples) plus the double application Radiant uses.
func TestSHA512256Vectors(t *testing.T) {
	for in, want := range map[string]string{
		"abc": "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
		"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu": "3928e184fb8690f840da3988121d31be65cb9d3ef83ee6146feac861e19b563a",
	} {
		h := sha512.Sum512_256([]byte(in))
		if hex.EncodeToString(h[:]) != want {
			t.Fatalf("sha512/256(%q) = %x", in, h)
		}
		a := sha512.Sum512_256([]byte(in))
		if d := SHA512256d([]byte(in)); d != types.Hash(sha512.Sum512_256(a[:])) {
			t.Fatal("double sha512/256")
		}
	}
}

// TestOdocryptKeysAndPermutation: the key changes exactly every 10 days, two real key epochs are covered by the
// real blocks, Encrypt is a permutation (DigiByte's Decrypt inverts it) and the cipher cache returns equal results.
func TestOdocryptKeysAndPermutation(t *testing.T) {
	if odo.Key(864000*2000+5) != 864000*2000 || odo.Key(864000*2000-1) != 864000*1999 {
		t.Fatal("odo key interval")
	}
	keys := map[uint32]bool{}
	for _, b := range loadNewAlgoBlocks(t) {
		if b.Algo == "odocrypt" {
			hdr := mustHex(t, b.Header)
			keys[odo.Key(binary.LittleEndian.Uint32(hdr[68:72]))] = true
		}
	}
	if len(keys) < 2 {
		t.Fatalf("real odocrypt blocks cover %d key(s), want >= 2", len(keys))
	}
	for _, key := range []uint32{0, 1, 1797379200, 0xffffffff} {
		c := odo.New(key)
		plain := make([]byte, 80)
		for i := range plain {
			plain[i] = byte(i*7 + int(key))
		}
		enc := make([]byte, 80)
		c.Encrypt(enc, plain)
		dec := make([]byte, 80)
		c.Decrypt(dec, enc)
		if string(dec) != string(plain) || string(enc) == string(plain) {
			t.Fatalf("key %d: decrypt(encrypt(x)) != x", key)
		}
		if odo.Hash(plain, key) != odo.Hash(plain, key) || odo.Hash(plain, key) == odo.Hash(plain, key+1) {
			t.Fatalf("key %d: hash determinism / key dependence", key)
		}
	}
}

// TestFiroPowReferenceVectors: firoorg/firo src/crypto/progpow/firopow_test_vectors.hpp (epochs 0..419).
func TestFiroPowReferenceVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/firopow_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			Block                     uint32
			Header, Nonce, Mix, Final string
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) != 55 {
		t.Fatalf("%d vectors", len(f.Cases))
	}
	for i, c := range f.Cases {
		if testing.Short() && c.Block/FiroPowEpochLength > 10 {
			continue
		}
		hb := mustHex(t, c.Header)
		var h [32]byte
		copy(h[:], hb)
		n, _ := strconv.ParseUint(c.Nonce, 16, 64)
		mw, fw, err := firopowComputeWords(&h, c.Block, n)
		if err != nil {
			t.Fatal(err)
		}
		mb, fb := words8ToBytes(&mw), words8ToBytes(&fw)
		if hex.EncodeToString(mb[:]) != c.Mix || hex.EncodeToString(fb[:]) != c.Final {
			t.Fatalf("vector %d block %d: mix %x final %x", i, c.Block, mb, fb)
		}
	}
}

func TestNewAlgoErrors(t *testing.T) {
	for _, a := range []int{types.AlgoSHA512256D, types.AlgoSkein, types.AlgoQubit, types.AlgoOdocrypt} {
		for _, n := range []int{0, 79, 81, 124} {
			if _, err := Hash(a, make([]byte, n)); !errors.Is(err, ErrHeaderLength) {
				t.Fatalf("%s len %d: %v", types.AlgoName(a), n, err)
			}
		}
	}
	for _, n := range []int{0, 80, 120, 125} {
		if _, err := Hash(types.AlgoFiroPow, make([]byte, n)); !errors.Is(err, ErrHeaderLength) {
			t.Fatalf("firopow len %d: %v", n, err)
		}
	}
	hdr := make([]byte, KawPowHeaderLen)
	binary.LittleEndian.PutUint32(hdr[80:], FiroPowMaxHeight+1)
	if _, err := Hash(types.AlgoFiroPow, hdr); err == nil {
		t.Fatal("height above FiroPowMaxHeight must error")
	}
	// Firo's mainnet DAG clamp: epochs 0..926 by height, then 650 for ever.
	for h, e := range map[uint32]int{0: 0, 1299: 0, 1300: 1, 1205099: 926, 1205100: 650, 1430560: 650, FiroPowMaxHeight: 650} {
		if FiroPowEpoch(h) != e {
			t.Fatalf("FiroPowEpoch(%d) = %d want %d", h, FiroPowEpoch(h), e)
		}
	}
	// A wrong mix is rejected (epoch 0, cheap), and Verify rejects a final above the target before any cache use.
	binary.LittleEndian.PutUint32(hdr[80:], 5)
	if _, err := Hash(types.AlgoFiroPow, hdr); !errors.Is(err, ErrMixMismatch) {
		t.Fatalf("zero mix: %v", err)
	}
	if ok, err := Verify(types.AlgoFiroPow, hdr, big.NewInt(0)); ok || err != nil {
		t.Fatalf("zero target: %v %v", ok, err)
	}
}
