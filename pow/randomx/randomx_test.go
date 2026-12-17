package randomx

import (
	"encoding/hex"
	"testing"
	"time"
)

// No t.Parallel anywhere in this package: one 256 MiB cache is built at a time and tests run sequentially.

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReciprocal(t *testing.T) {
	// tevador/RandomX src/tests/tests.cpp "randomx_reciprocal"
	for _, v := range []struct {
		d uint32
		r uint64
	}{{3, 12297829382473034410}, {13, 11351842506898185609}, {33, 17887751829051686415},
		{65537, 18446462603027742720}, {15000001, 10316166306300415204},
		{3845182035, 10302264209224146340}, {0xffffffff, 9223372039002259456}} {
		if got := reciprocal(v.d); got != v.r {
			t.Errorf("reciprocal(%d) = %d, want %d", v.d, got, v.r)
		}
	}
}

func TestAesGenerator1R(t *testing.T) {
	// tevador tests.cpp "AesGenerator1R"
	var state [64]byte
	copy(state[:], mustHex(t, "6c19536eb2de31b6c0065f7f116e86f960d8af0c57210a6584c3237b9d064dc7"))
	fillAes1Rx4(&state, state[:])
	if got := hex.EncodeToString(state[:32]); got != "fa89397dd6ca422513aeadba3f124b5540324c4ad4b6db434394307a17c833ab" {
		t.Fatalf("AesGenerator1R = %s", got)
	}
}

func TestAesConstantsDerivation(t *testing.T) {
	words := func(b []byte) (w [][4]uint32) {
		for i := 0; i+16 <= len(b); i += 16 {
			var k [4]uint32
			for j := range 4 {
				k[j] = uint32(b[i+4*j]) | uint32(b[i+4*j+1])<<8 | uint32(b[i+4*j+2])<<16 | uint32(b[i+4*j+3])<<24
			}
			w = append(w, k)
		}
		return w
	}
	h := blake2bSum512([]byte("RandomX AesGenerator1R keys"))
	g4a := blake2bSum512([]byte("RandomX AesGenerator4R keys 0-3"))
	g4b := blake2bSum512([]byte("RandomX AesGenerator4R keys 4-7"))
	st := blake2bSum512([]byte("RandomX AesHash1R state"))
	xk := blake2bSum256([]byte("RandomX AesHash1R xkeys"))
	check := func(name string, got [][4]uint32, want [][4]uint32) {
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s[%d] = %08x, derived %08x", name, i, want[i], got[i])
			}
		}
	}
	check("gen1R", words(h[:]), aesGen1RKeys[:])
	check("gen4R", append(words(g4a[:]), words(g4b[:])...), aesGen4RKeys[:])
	check("hashState", words(st[:]), aesHash1RState[:])
	check("xkeys", words(xk[:]), aesHash1RXKeys[:])
}

func TestAesGoRandomXVectors(t *testing.T) {
	// go-randomx internal/aes/aes_test.go: inputs are bytes 0,1,2,...
	seq := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i)
		}
		return b
	}
	h := hashAes1Rx4(seq(512))
	if got := hex.EncodeToString(h[:]); got != "2704289d4735e61f10e6c39084e1971cffa7f1d93b2ba736abb02fad0aad3fc73f4a7047d79ec4742e2f98cf5128b661110750fb3ae07a879c537b887a007ef9" {
		t.Errorf("HashAes1Rx4 = %s", got)
	}
	var state [64]byte
	copy(state[:], seq(64))
	out := make([]byte, 128)
	fillAes1Rx4(&state, out)
	if got := hex.EncodeToString(out); got != "40063a71277f580c3c1a4769d1f46fe501eaeb488ad327cdf79dae6d1839db32fd41d3d7f308eeb30d160fe0637559e8695cf99a0b0391a456fae2342c020d72b021956c7406c3b7c93a9ff213da3f88920bd02df831d545ca024a356d174cd200ac7ec2a88cf753097386d3ec2bc6d2897d8619329ada5db8ea05a2f1f41c21" {
		t.Errorf("FillAes1Rx4 = %s", got)
	}
}

// Official vectors from tevador/RandomX src/tests/tests.cpp (Hash test 1a..1f).
var officialVectors = []struct {
	name, key, input, want string // key/input raw strings unless hexInput
	hexInput               bool
}{
	{"1a", "test key 000", "This is a test", "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f", false},
	{"1b", "test key 000", "Lorem ipsum dolor sit amet", "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969", false},
	{"1c", "test key 000", "sed do eiusmod tempor incididunt ut labore et dolore magna aliqua", "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8", false},
	{"1d", "test key 001", "sed do eiusmod tempor incididunt ut labore et dolore magna aliqua", "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc", false},
	{"1e", "test key 001", "0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416", "c56414121acda1713c2f2a819d8ae38aed7c80c35c2a769298d34f03833cd5f1", true},
	// 1f: ISUB_R edge case (tevador PR #325); 31-byte binary key.
	{"1f", "7797373ea4633194640bf8d8c3b66724d6aa7bd2dc20e009df2f8f1710abe8", "1010e1eaf8cf067b37b5f0ee031ab23ed1755e090a3af4415830145853e2be3e1f6821fed84dae58d00e00da5214d6c1f2d0622e0abd51f9373d04e0b0f8e6d6514d90689721c4aac5a9bb0d", "78af2a1864c42abce36d2e8983e13df99b2af0ce1362999af09fab004d4435a8", true},
}

func TestOfficialVectors(t *testing.T) {
	if testing.Short() {
		t.Skip("builds 256 MiB caches")
	}
	defer dropCaches()
	for _, v := range officialVectors {
		key, input := []byte(v.key), []byte(v.input)
		if v.name == "1f" {
			key = mustHex(t, v.key)
		}
		if v.hexInput {
			input = mustHex(t, v.input)
		}
		start := time.Now()
		got := Hash(key, input)
		if hex.EncodeToString(got[:]) != v.want {
			t.Errorf("vector %s: got %x want %s", v.name, got, v.want)
		} else {
			t.Logf("vector %s ok (%v incl. any cache build)", v.name, time.Since(start))
		}
	}
}

func TestCacheAndDatasetItems(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a 256 MiB cache")
	}
	defer dropCaches()
	start := time.Now()
	c := getCache([]byte("test key 000"))
	t.Logf("cache build: %v", time.Since(start))
	// tevador tests.cpp "Cache initialization"
	for _, v := range []struct {
		i    int
		want uint64
	}{{0, 0x191e0e1d23c02186}, {1568413, 0xf1b62fe6210bf8b1}, {33554431, 0x1f47f056d05cd99b}} {
		if c.mem[v.i] != v.want {
			t.Errorf("cache[%d] = %#x want %#x", v.i, c.mem[v.i], v.want)
		}
	}
	// tevador tests.cpp "Dataset initialization (interpreter)"
	var rl [8]uint64
	for _, v := range []struct {
		item uint64
		want uint64
	}{{0, 0x680588a85ae222db}, {10000000, 0x7943a1f6186ffb72}, {20000000, 0x9035244d718095e1}, {30000000, 0x145a5091f7853099}} {
		c.initDatasetItem(&rl, v.item)
		if rl[0] != v.want {
			t.Errorf("dataset item %d = %#x want %#x", v.item, rl[0], v.want)
		}
	}
}

func TestLRU(t *testing.T) {
	if testing.Short() {
		t.Skip("builds 256 MiB caches")
	}
	dropCaches()
	defer func() { maxCaches = MaxCaches; dropCaches() }()
	maxCaches = 1 // keep RAM low in tests: one cache at a time
	b0 := CacheBuilds()
	Hash([]byte("lru key A"), []byte("x"))
	Hash([]byte("lru key A"), []byte("y"))
	if d := CacheBuilds() - b0; d != 1 {
		t.Fatalf("builds after same key twice = %d, want 1", d)
	}
	Hash([]byte("lru key B"), []byte("x"))
	if HasCache([]byte("lru key A")) || !HasCache([]byte("lru key B")) {
		t.Fatal("LRU did not evict A for B with maxCaches=1")
	}
	if d := CacheBuilds() - b0; d != 2 {
		t.Fatalf("builds = %d, want 2", d)
	}
}

func TestConcurrentHash(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a 256 MiB cache")
	}
	defer dropCaches()
	b0 := CacheBuilds()
	v := officialVectors[0]
	errs := make(chan string, 4)
	for range 4 {
		go func() {
			got := Hash([]byte(v.key), []byte(v.input))
			errs <- hex.EncodeToString(got[:])
		}()
	}
	for range 4 {
		if got := <-errs; got != v.want {
			t.Errorf("concurrent hash %s", got)
		}
	}
	if d := CacheBuilds() - b0; d != 1 {
		t.Errorf("concurrent first use built %d caches, want 1", d)
	}
}

// BenchmarkHashLight measures one light-mode hash with a warm cache.
func BenchmarkHashLight(b *testing.B) {
	key := []byte("test key 000")
	Hash(key, []byte("warm"))
	b.ResetTimer()
	for i := 0; b.Loop(); i++ {
		Hash(key, []byte{byte(i), byte(i >> 8)})
	}
}
