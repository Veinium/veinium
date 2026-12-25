package pow

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"strconv"
	"testing"

	"golang.org/x/crypto/scrypt"

	"github.com/Veinium/veinium/core/types"
)

func mustHash(t testing.TB, s string) types.Hash {
	h, err := types.HashFromString(s)
	if err != nil {
		t.Fatalf("bad hash %q", s)
	}
	return h
}

func mustHex(t testing.TB, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// compactToBig decodes nBits (Bitcoin compact) for tests.
func compactToBig(c uint32) *big.Int {
	m := big.NewInt(int64(c & 0x007fffff))
	e := uint(c >> 24)
	if e <= 3 {
		return m.Rsh(m, 8*(3-e))
	}
	return m.Lsh(m, 8*(e-3))
}

// ---------------------------------------------------------------- sha256d

func bitcoinGenesis(t testing.TB) []byte {
	h := types.Header{
		Version:    1,
		MerkleRoot: mustHash(t, "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"),
		Time:       1231006505,
		Bits:       0x1d00ffff,
		Nonce:      2083236893,
	}
	b := h.Bytes()
	want := mustHex(t, "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c")
	if !bytes.Equal(b, want) {
		t.Fatalf("bitcoin genesis header serialization mismatch")
	}
	return b
}

func TestSHA256DBitcoinGenesis(t *testing.T) {
	hdr := bitcoinGenesis(t)
	h, err := Hash(types.AlgoSHA256D, hdr)
	if err != nil {
		t.Fatal(err)
	}
	if got := h.String(); got != "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f" {
		t.Fatalf("sha256d genesis = %s", got)
	}
	ok, err := Verify(types.AlgoSHA256D, hdr, compactToBig(0x1d00ffff))
	if err != nil || !ok {
		t.Fatalf("verify genesis: ok=%v err=%v", ok, err)
	}
	ok, _ = Verify(types.AlgoSHA256D, hdr, HashToBig(h).Sub(HashToBig(h), big.NewInt(1)))
	if ok {
		t.Fatal("verify must fail for target = hash-1")
	}
	ok, _ = Verify(types.AlgoSHA256D, hdr, HashToBig(h))
	if !ok {
		t.Fatal("verify must pass for target = hash")
	}
}

// ---------------------------------------------------------------- scrypt

func TestScryptRFC7914(t *testing.T) {
	vec := []struct {
		pw, salt string
		N, r, p  int
		dk       string
	}{
		{"", "", 16, 1, 1, "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"},
		{"password", "NaCl", 1024, 8, 16, "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"},
	}
	for _, v := range vec {
		k, err := scrypt.Key([]byte(v.pw), []byte(v.salt), v.N, v.r, v.p, 64)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(k) != v.dk {
			t.Fatalf("RFC 7914 scrypt(%q,%q) = %x", v.pw, v.salt, k)
		}
	}
}

// Litecoin genesis: sha256d identity 12a765e3..., scrypt PoW hash derived here and asserted below. Independent
// sanity check: the scrypt hash meets the genesis target 0x1e0ffff0 (probability ~2^-20 for a wrong function).
func TestScryptLitecoinGenesis(t *testing.T) {
	h := types.Header{
		Version:    1,
		MerkleRoot: mustHash(t, "97ddfbbae6be97fd6cdf3e7ca13232a3afff2353e29badfab7f73011edd4ced9"),
		Time:       1317972665,
		Bits:       0x1e0ffff0,
		Nonce:      2084524493,
	}
	hdr := h.Bytes()
	if got := types.DoubleSHA256(hdr).String(); got != "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2" {
		t.Fatalf("litecoin genesis sha256d = %s", got)
	}
	ph, err := Hash(types.AlgoScrypt, hdr)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("litecoin genesis scrypt PoW hash = %s", ph)
	if got := ph.String(); got != litecoinGenesisScrypt {
		t.Fatalf("litecoin genesis scrypt = %s, want %s", got, litecoinGenesisScrypt)
	}
	ok, err := Verify(types.AlgoScrypt, hdr, compactToBig(0x1e0ffff0))
	if err != nil || !ok {
		t.Fatalf("litecoin genesis scrypt hash does not meet its target: ok=%v err=%v", ok, err)
	}
}

// Litecoin genesis scrypt PoW hash (display order), widely published value; meets target 0x1e0ffff0.
const litecoinGenesisScrypt = "0000050c34a64b415b6b15b37f2216634b5b1669cb9a2e38d76f7213b0671e00"

// ---------------------------------------------------------------- errors

func TestErrors(t *testing.T) {
	if _, err := Hash(15, make([]byte, 80)); !errors.Is(err, ErrUnknownAlgo) {
		t.Fatalf("unknown algo: %v", err)
	}
	for _, a := range []int{types.AlgoEquihash200, types.AlgoEquihash144, types.AlgoRandomX} {
		if _, err := Hash(a, make([]byte, 80)); !errors.Is(err, ErrNotSupported) {
			t.Fatalf("%s: %v", types.AlgoName(a), err)
		}
	}
	for _, a := range []int{types.AlgoX11, types.AlgoGroestl} {
		if _, err := Hash(a, make([]byte, 79)); !errors.Is(err, ErrHeaderLength) {
			t.Fatalf("%s short header: %v", types.AlgoName(a), err)
		}
	}
	if _, err := Hash(-1, make([]byte, 80)); !errors.Is(err, ErrUnknownAlgo) {
		t.Fatalf("unknown algo -1: %v", err)
	}
	for _, a := range []int{types.AlgoSHA256D, types.AlgoScrypt} {
		for _, n := range []int{0, 79, 81, 124} {
			if _, err := Hash(a, make([]byte, n)); !errors.Is(err, ErrHeaderLength) {
				t.Fatalf("algo %d len %d: %v", a, n, err)
			}
		}
	}
	for _, n := range []int{0, 80, 120, 123, 125} {
		if _, err := Hash(types.AlgoKawPow, make([]byte, n)); !errors.Is(err, ErrHeaderLength) {
			t.Fatalf("kawpow len %d: %v", n, err)
		}
	}
	if _, err := Verify(types.AlgoSHA256D, make([]byte, 80), nil); err == nil {
		t.Fatal("nil target must error")
	}
	// epoch bound
	hdr := make([]byte, KawPowHeaderLen)
	binary.LittleEndian.PutUint32(hdr[80:], uint32((KawPowMaxEpoch+1)*kawpowEpochLength))
	if _, err := Hash(types.AlgoKawPow, hdr); err == nil {
		t.Fatal("epoch above KawPowMaxEpoch must error")
	}
}

// ---------------------------------------------------------------- ethash light cache

func TestEthashSizesAndSeeds(t *testing.T) {
	// cpp-kawpow test/unittests/test_ethash.cpp (sizes are the standard ethash table, independent of
	// epoch length and of the number of dataset parents).
	sizes := []struct {
		epoch       int
		light, full uint64
	}{
		{0, 16776896, 1073739904}, {14, 18611392, 1191180416}, {158, 37486528, 2399139968},
		{203, 43382848, 2776625536}, {350, 62651584, 4009751168}, {656, 102760384, 6576662912},
		{1093, 160038464, 10242489472}, {2047, 285081536, 18245220736},
	}
	for _, s := range sizes {
		if got := uint64(lightCacheNumItems(s.epoch)) * 64; got != s.light {
			t.Errorf("epoch %d light cache size %d want %d", s.epoch, got, s.light)
		}
		if got := uint64(fullDatasetNumItems(s.epoch)) * 128; got != s.full {
			t.Errorf("epoch %d dataset size %d want %d", s.epoch, got, s.full)
		}
	}
	seeds := map[int]string{
		0:    "0000000000000000000000000000000000000000000000000000000000000000",
		1:    "290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563",
		171:  "a9b0e0c9aca72c07ba06b5bbdae8b8f69e61878301508473379bb4f71807d707",
		2048: "20a7678ca7b50829183baac2e1e3c43fa3c4bcbc171b11cf5a9f30bebd172920",
	}
	for e, want := range seeds {
		s := epochSeed(e)
		if hex.EncodeToString(s[:]) != want {
			t.Errorf("epoch %d seed %x", e, s)
		}
	}
	// Ravencoin get_epoch_number test (epoch length 7500).
	for _, c := range [][2]int{{0, 0}, {7499, 0}, {7500, 1}, {7502, 1}, {1245000, 166}} {
		if c[0]/kawpowEpochLength != c[1] {
			t.Errorf("epoch of %d", c[0])
		}
	}
}

func lightCacheKeccak(ctx *epochContext) string {
	b := make([]byte, len(ctx.cache)*4)
	for i, w := range ctx.cache {
		binary.LittleEndian.PutUint32(b[4*i:], w)
	}
	h := keccak256(b)
	return hex.EncodeToString(h[:])
}

func TestKeccakLegacy(t *testing.T) {
	// Well-known legacy Keccak (Ethereum) values.
	h := keccak256(nil)
	if hex.EncodeToString(h[:]) != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470" {
		t.Fatalf("keccak256('') = %x", h)
	}
	h5 := keccak512(nil)
	if hex.EncodeToString(h5[:]) != "0eab42de4c3ceb9235fc91acffe746b29c29a8c366b7c60e4e67c466f36a4304c00fa9caf9d87976ba469bcbe06713b435f091ef2769fb160cdab33d3670680e" {
		t.Fatalf("keccak512('') = %x", h5)
	}
	// multi-block path (200 bytes > rate 136)
	long := bytes.Repeat([]byte{0xa3}, 200)
	h = keccak256(long)
	t.Logf("keccak256(0xa3*200) = %x", h)
}

func TestEthashLightCache(t *testing.T) {
	// keccak256 of the whole light cache: cpp-kawpow test_ethash.cpp TEST(ethash, light_cache).
	for _, c := range []struct {
		epoch int
		hash  string
	}{
		{0, "35ded12eecf2ce2e8da2e15c06d463aae9b84cb2530a00b932e4bbc484cde353"},
		{171, "468ef97519bd780a0dbd19d46c099118d6f4b777c1b8d0d4b0d6f62a5018100e"},
	} {
		ctx, err := getEpochContext(c.epoch)
		if err != nil {
			t.Fatal(err)
		}
		if c.epoch == 0 && ctx.numItems*64 != 16776896 {
			t.Fatalf("epoch 0 light cache size %d", ctx.numItems*64)
		}
		if got := lightCacheKeccak(ctx); got != c.hash {
			t.Errorf("epoch %d light cache keccak256 = %s want %s", c.epoch, got, c.hash)
		}
	}
}

// ---------------------------------------------------------------- progpow / kawpow vectors

func TestProgPowL1Cache(t *testing.T) {
	// cpp-kawpow test_progpow.cpp TEST(progpow, l1_cache) (512 parents).
	want := []uint32{2492749011, 430724829, 2029256771, 3095580433, 3583790154, 3025086503,
		805985885, 4121693337, 2320382801, 3763444918, 1006127899, 1480743010,
		2592936015, 2598973744, 3038068233, 2754267228, 2867798800, 2342573634,
		467767296, 246004123}
	ctx, err := getEpochContext(0)
	if err != nil {
		t.Fatal(err)
	}
	for i, w := range want {
		if ctx.l1[i] != w {
			t.Fatalf("l1[%d] = %d want %d", i, ctx.l1[i], w)
		}
	}
}

// progpow::hash(ctx, block, header_hash, nonce) with hex in ethash byte order (cpp-kawpow vectors).
func progpowVector(t testing.TB, block uint32, headerHex string, nonce uint64) (mix, final string) {
	hb := mustHex(t, headerHex)
	hh := types.Hash(reverse32(hb))
	mw, fw, err := kawpowCompute(hh, block, nonce)
	if err != nil {
		t.Fatal(err)
	}
	mb, fb := words8ToBytes(&mw), words8ToBytes(&fw)
	return hex.EncodeToString(mb[:]), hex.EncodeToString(fb[:])
}

func TestKawPowReferenceVectors(t *testing.T) {
	// RavenCommunity/cpp-kawpow test/unittests: test_progpow.cpp (hash_empty, hash_30000) and
	// progpow_test_vectors.hpp. Heights 29950..59999 are epochs 3..7 with the 7500 epoch length.
	cases := []struct {
		block         uint32
		header, nonce string
		mix, final    string
	}{
		{0, "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000",
			"6e97b47b134fda0c7888802988e1a373affeb28bcd813b6e9a0fc669c935d03a",
			"e601a7257a70dc48fccc97a7330d704d776047623b92883d77111fb36870f3d1"},
		{49, "63155f732f2bf556967f906155b510c917e48e99685ead76ea83f4eca03ab12b", "0000000007073c07",
			"d36f7e815ee09e74eceb9c96993a3d681edf2bf0921fc7bb710364042db99777",
			"e7ced124598fd2500a55ad9f9f48e3569327fe50493c77a4ac9799b96efb9463"},
		{50, "9e7248f20914913a73d80a70174c331b1d34f260535ac3631d770e656b5dd922", "00000000076e482e",
			"d6dc634ae837e2785b347648ea515e25e5d8821ae0b95e1c2a9c2d497e0dcfbd",
			"ab0ad7ef8d8ee317dd12d10310aceed7321d34fb263791c2de5776a6658d177e"},
		{99, "de37e1824c86d35d154cf65a88de6d9286aec4f7f10c3fc9f0fa1bcc2687188d", "000000003917afab",
			"fa706860e5e0e830d5d1d7157e5bea7f5f8a350c7c8612ac1d1fcf2974d64244",
			"aa85340690f2e907054324a5021937910e15edfd1ef1577231843e7d32ec3a61"},
		{29950, "ac7b55e801511b77e11d52e9599206101550144525b5679f2dab19386f23dcce", "005d409dbc23a62a",
			"5359807b77a74878269c3a3044df8618a576ce8dc52e1c48d927d4a60e7c6b79",
			"022019e5408683f7f8326b4e46b42864a3a069f17b6151e434fcaedecaadd918"},
		{29999, "e43d7e0bdc8a4a3f6e291a5ed790b9fa1a0948a2b9e33c844888690847de19f5", "005db5fa4c2a3d03",
			"d15de3f9bfedd9b6d0f498273eb3b437115bdc8326c96c6457ac06deb5c9f389",
			"4e93630b81198752f876b24380999189b7b9366c08222ac05e4237b87114f305"},
		{30000, "ffeeddccbbaa9988776655443322110000112233445566778899aabbccddeeff", "123456789abcdef0",
			"177b565752a375501e11b6d9d3679c2df6197b2cab3a1ba2d6b10b8c71a3d459",
			"c824bee0418e3cfb7fae56e0d5b3b8b14ba895777feea81c70c0ba947146da69"},
		{30000, "d34519f72c97cae8892c277776259db3320820cb5279a299d0ef1e155e5c6454", "005db8607994ff30",
			"de0348b69bf91dfe2c3d3dba6f0132e9048a5284e57b8d9d20adc5f3dc0d3236",
			"c7953d848cda6e304f77b4c6d735645c8e8508a5e74c9e9814ef37b19087cd6c"},
		{30049, "8b6ce5da0b06d18db7bd8492d9e5717f8b53e7e098d9fef7886d58a6e913ef64", "005e2e215a8ca2e7",
			"975c6a9decc89cba7ace69338d4de8510d9619aef42b1d35d0bef7e0ce0614a9",
			"c262d8055e288d04b951a844bfca8ba529f5b4d652b408e3942727d7dd90957a"},
		{30050, "c2c46173481b9ced61123d2e293b42ede5a1b323210eb2a684df0874ffe09047", "005e30899481055e",
			"362f2fabdb9699d3634b6499703f939f378ee4eac803396c2b0ed0fe1d154972",
			"4cd7e6e79e0b63d42b2b06716a919ccc7834077ec727a9ea94edcdaff2fefab8"},
		{30099, "ea42197eb2ba79c63cb5e655b8b1f612c5f08aae1a49ff236795a3516d87bc71", "005ea6aef136f88b",
			"b1196457261bd05ccb387a8ff3fd02687bf496bd7943d89419465289669e27aa",
			"39d1ebfa783b61a6fa8e9747d0f9f134efae5cfba284a2c80e8deabae6b98676"},
		{59950, "49e15ba4bf501ce8fe8876101c808e24c69a859be15de554bf85dbc095491bd6", "02ebe0503bd7b1da",
			"df3dbb1669fd35dbb0ae96bbea2d498f0c6992cbddd092aeace42dd933505f95",
			"b8984cf4021c4433f753654848d721f33a0792b4417241f0cf7c7c2db011a54a"},
		{59999, "f5c50ba5c0d6210ddb16250ec3efda178de857b2b1703d8d5403bd0f848e19cf", "02edb6275bd221e3",
			"5017df70e97ca35638cf439cdbe54f30383d335e18eb4a74d6e166736f1038fa",
			"4cf1fa62f25b577ac822a6a28d55f8b7e3ae7fe983abd868ae00927e68c41016"},
	}
	for _, c := range cases {
		n, _ := strconv.ParseUint(c.nonce, 16, 64)
		mix, final := progpowVector(t, c.block, c.header, n)
		if mix != c.mix || final != c.final {
			t.Errorf("block %d (epoch %d): mix %s final %s; want mix %s final %s",
				c.block, c.block/kawpowEpochLength, mix, final, c.mix, c.final)
		}
	}
}

// Real Ravencoin main-net blocks (ravend getblock JSON, fetched from a public explorer 2026-12-16).
type rvnBlock struct {
	height              uint32
	hash, prev, merkle  string
	version             int32
	time                uint32
	bits                uint32
	nonce64             uint64
	mixhash, headerhash string
}

var rvnBlocks = []rvnBlock{
	{1219737, "000000000016a41cefc8cd21e7f221ad60b6706fbcdd7b7c85d4f9412c4522f6",
		"0000000000491c987674f5d8ba570ca0a2e0540bda5c8533056c5a58e27b014c",
		"cf902d1dbb2b53c5460686948c4332de52cde9cd7031dfdd41612961a6af37d5",
		805306368, 1588788027, 0x1c00ffff, 15325398,
		"ddd48bbb33c47f3905ca0bdd807f44c81cc9a7b731244649718e1c35a7a6a016",
		"a27a24eb9d4e57c3d076e187899aa321763866ea87ae10627af3db0dbc6f94e7"},
	{1500000, "000000000000bfe7629f44a84d7031c461c33ec6ac81581c57e6d6f366fb5d36",
		"0000000000019e10c641287267b74bd37ec3c119b967424328766716730e5209",
		"5188d8e97a0402826e32684b6b0ee5a85dd7a78c8896f201ea97e749d45047b6",
		805306368, 1605685763, 0x1b026d94, 6451488935382856906,
		"deb3fff43cafa4ea199bc18bac670a238ee839a5b023bb3b6f551b3a77213760",
		"a77f318ad322bedf656f8e4022af4b29f96fec18dd3647b26e973441edd00b1c"},
	{2500001, "00000000000007381cbe19627ce5ea03a8634c630a0e90259877eb2e477cb2f7",
		"00000000000031bbe7964cce4085470b6d4b2083cd3363feebb5e0157dff4175",
		"b07b7b6e76ccc034b44bbaa0311de6e5b8a6a49c46e9f450f1ea7355ae7c5569",
		805306368, 1666062282, 0x1a532d7a, 2449958200183007198,
		"14ebc9e54a6451c594eebfa1870e44dc8bc989d14bf2409b6b9fe451d7c75b2e",
		"625121f85e5edbcbcd33b5ff8bfd173c72437fd6a3268501c0481594d15e4387"},
	{4600000, "000000000003165db48a0088bcb261ebcf508ddb09a8293b012efcb81f88e17f",
		"000000000002b36c3d25eca527ae331986ae158e45ba5b1f27b761367ca22f42",
		"495cdcc1a571a7d2e9c53135918f03f2a8dca9bd8f03fb32ea818ba673ad474b",
		805306368, 1793136461, 0x1b0773c6, 2567940655280115390,
		"8258ef77fb289435b4bc6d22c87538f7f6ab2379605f871df631df79faa6564b",
		"de95a3a7c1cbb957ba92894dd9085f929452809e306a784d69f11f39ac52482c"},
}

func (b rvnBlock) header124(t testing.TB) []byte {
	h := types.Header{Version: b.version, PrevBlock: mustHash(t, b.prev), MerkleRoot: mustHash(t, b.merkle),
		Time: b.time, Bits: b.bits, Nonce: 0}
	out := make([]byte, KawPowHeaderLen)
	copy(out, h.Bytes())
	binary.LittleEndian.PutUint32(out[80:], b.height)
	binary.LittleEndian.PutUint64(out[84:], b.nonce64)
	mix := mustHash(t, b.mixhash) // display hex -> internal (serialized) order
	copy(out[92:], mix[:])
	return out
}

func TestKawPowRavencoinMainnetBlocks(t *testing.T) {
	for _, b := range rvnBlocks {
		hdr := b.header124(t)
		if got := KawPowHeaderHash(hdr).String(); got != b.headerhash {
			t.Errorf("height %d: header hash %s want %s", b.height, got, b.headerhash)
			continue
		}
		fin, err := KawPowFinalNoVerify(hdr)
		if err != nil || fin.String() != b.hash {
			t.Errorf("height %d: final (no verify) %s err %v want %s", b.height, fin, err, b.hash)
		}
		h, err := Hash(types.AlgoKawPow, hdr)
		if err != nil {
			t.Errorf("height %d (epoch %d): %v", b.height, b.height/kawpowEpochLength, err)
			continue
		}
		if h.String() != b.hash {
			t.Errorf("height %d: kawpow hash %s want block hash %s", b.height, h, b.hash)
		}
		ok, err := Verify(types.AlgoKawPow, hdr, compactToBig(b.bits))
		if err != nil || !ok {
			t.Errorf("height %d: Verify against own bits ok=%v err=%v", b.height, ok, err)
		}
		// KawPowCompute (tools/mm helper) yields the same mix and final.
		mix, final, err := KawPowCompute(hdr[:80], b.height, b.nonce64)
		if err != nil || final != h || !bytes.Equal(mix[:], hdr[92:124]) {
			t.Errorf("height %d: KawPowCompute mismatch err=%v", b.height, err)
		}
		// nonce32 is not part of KAWPOW: changing it does not change the hash.
		alt := append([]byte(nil), hdr...)
		alt[76] ^= 0xff
		if h2, err := Hash(types.AlgoKawPow, alt); err != nil || h2 != h {
			t.Errorf("height %d: nonce32 should be ignored", b.height)
		}
		// corrupted mix -> error
		bad := append([]byte(nil), hdr...)
		bad[100] ^= 1
		if _, err := Hash(types.AlgoKawPow, bad); !errors.Is(err, ErrMixMismatch) {
			t.Errorf("height %d: corrupted mix: err=%v", b.height, err)
		}
		// corrupted nonce64 -> mix no longer matches
		bad = append([]byte(nil), hdr...)
		bad[84] ^= 1
		if _, err := Hash(types.AlgoKawPow, bad); !errors.Is(err, ErrMixMismatch) {
			t.Errorf("height %d: corrupted nonce: err=%v", b.height, err)
		}
	}
}

// ---------------------------------------------------------------- benchmarks

func BenchmarkSHA256D(b *testing.B) {
	hdr := bitcoinGenesis(b)
	for i := 0; i < b.N; i++ {
		Hash(types.AlgoSHA256D, hdr)
	}
}

func BenchmarkScrypt(b *testing.B) {
	hdr := bitcoinGenesis(b)
	for i := 0; i < b.N; i++ {
		Hash(types.AlgoScrypt, hdr)
	}
}

func BenchmarkKawPowVerify(b *testing.B) {
	hdr := rvnBlocks[0].header124(b)
	if _, err := Hash(types.AlgoKawPow, hdr); err != nil { // warm the epoch cache
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Hash(types.AlgoKawPow, hdr); err != nil {
			b.Fatal(err)
		}
	}
}
