package consensus

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow/equihash"
	"github.com/Veinium/veinium/pow/randomx"
)

// Fuzz targets for every AuxPoW verification path (bitcoin80, kawpow, zcash, monero), transaction / header
// decoding and address decoding. Seeds: test-miner aux blocks (bitcoin80, kawpow), the real Zcash-family blocks of
// pow/equihash/testdata and the real Monero blocks of pow/randomx/testdata, plus synthetic Monero parents.
// RandomX hashing goes through a fake backend (sha256d): the fuzzers explore parsing and linking, not the VM, and
// never allocate a 256 MiB cache.

type fuzzRX struct{}

func (fuzzRX) Hash(key, input []byte) [32]byte {
	return types.DoubleSHA256(append(append([]byte{}, key...), input...))
}
func (fuzzRX) HasCache([]byte) bool { return false }
func (fuzzRX) CacheBuilds() int64   { return 0 }

func fuzzHex(f *testing.F, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		f.Fatal(err)
	}
	return b
}

// auxFuzzSeeds returns (80-byte header, aux) pairs covering each parent format.
func auxFuzzSeeds(f *testing.F) (out [][2][]byte) {
	p := RegTestParams()
	m := &testMiner{t: f, p: p, c: NewChain(p), salt: "fuzz-aux"}
	g := m.c.Genesis()
	for _, algo := range auxTestAlgos() {
		b := m.nextBlock(g, algo, true)
		out = append(out, [2][]byte{b.Header.Bytes(), b.AuxPow.Bytes()})
	}
	// Zcash-family parents (real blocks; the link fails on the commitment, the parsers and PoW run).
	raw, err := os.ReadFile("../pow/equihash/testdata/blocks.json")
	if err != nil {
		f.Fatal(err)
	}
	var zf struct {
		Blocks []zcashTestBlock `json:"blocks"`
	}
	if err := json.Unmarshal(raw, &zf); err != nil {
		f.Fatal(err)
	}
	for _, b := range zf.Blocks {
		if b.RawBlock == "" {
			continue
		}
		hdr, txs, err := equihash.ParseZcashBlock(fuzzHex(f, b.RawBlock))
		if err != nil {
			f.Fatal(err)
		}
		ids := make([]types.Hash, len(txs))
		for i, tx := range txs {
			ids[i] = tx.TxID()
		}
		aux := &types.AuxPow{ParentHeader: hdr.Raw, ParentCoinbase: txs[0].Raw, CoinbaseBranch: types.MerkleBranch(ids, 0),
			ChainBranch: []types.Hash{}, ParentChainTag: tag(b.Coin)}
		h := types.Header{Version: 1 | types.VersionAuxPow, Time: GenesisTime + 60, Bits: p.PowLimitBits[equihashAlgo(b.N)]}
		h.SetAlgo(equihashAlgo(b.N))
		out = append(out, [2][]byte{h.Bytes(), aux.Bytes()})
	}
	// Monero parents: real blocks and a synthetic one with a valid link.
	mraw, err := os.ReadFile("../pow/randomx/testdata/monero_blocks.json")
	if err != nil {
		f.Fatal(err)
	}
	var mf struct {
		Blocks []moneroTestBlock `json:"blocks"`
	}
	if err := json.Unmarshal(mraw, &mf); err != nil {
		f.Fatal(err)
	}
	h := types.Header{Version: 1 | types.VersionAuxPow, Time: GenesisTime + 60, Bits: p.PowLimitBits[types.AlgoRandomX]}
	h.SetAlgo(types.AlgoRandomX)
	for i, b := range mf.Blocks {
		if i >= 4 {
			break
		}
		mb, err := randomx.ParseMoneroBlock(fuzzHex(f, b.Blob))
		if err != nil {
			continue
		}
		var seed types.Hash
		copy(seed[:], fuzzHex(f, b.SeedHash))
		var branch []types.Hash
		for _, x := range mb.CoinbaseBranch() {
			branch = append(branch, x)
		}
		aux := &types.AuxPow{ParentHeader: BuildMoneroParentHeader(seed, uint32(mb.TxCount()), mb.Header.Raw),
			ParentCoinbase: mb.MinerTx.Raw, CoinbaseBranch: branch, ChainBranch: []types.Hash{}, ParentChainTag: tag("XMR")}
		out = append(out, [2][]byte{h.Bytes(), aux.Bytes()})
	}
	aux := BuildMoneroAuxPow(h.Hash(), h32("seed"), 3_000_000, uint64(h.Time), 0, "XMR")
	out = append(out, [2][]byte{h.Bytes(), aux.Bytes()})
	return out
}

func FuzzAuxPowVerify(f *testing.F) {
	for _, s := range auxFuzzSeeds(f) {
		f.Add(s[0], s[1])
	}
	p := RegTestParams() // all 8 algos enabled
	restore := SetRandomXBackendForTesting(fuzzRX{})
	defer restore()
	f.Fuzz(func(t *testing.T, hb, ab []byte) {
		if len(hb) != 80 {
			return
		}
		h, err := types.HeaderFromBytes(hb)
		if err != nil {
			return
		}
		h.Version |= types.VersionAuxPow
		aux, err := types.DeserializeAuxPow(bytes.NewReader(ab))
		if err != nil {
			return
		}
		linkErr := CheckAuxPowLink(&h, aux, p)
		full := CheckAuxPowHeader(&h, aux, p)
		if full == nil && linkErr != nil {
			t.Fatalf("full check passed, link check failed: %v", linkErr)
		}
		_, _, _ = ParentInfo(aux, h.Algo())
		switch types.AlgoParentFormat(h.Algo()) {
		case types.ParentKawPow:
			_ = KawPowParentEpoch(aux)
		case types.ParentMonero:
			_, _ = MoneroPowHash(aux)
			_, _ = MoneroSeedKey(aux)
			_, _, _, _ = MoneroAuxParts(aux)
		}
		// Contextual aux rules on a genesis-only chain (parent time window, RandomX seed epoch).
		_ = CheckAuxContextual(&h, aux, NewBlockIndex(p.Genesis.Header, nil), nil)
	})
}

func FuzzDeserializeTx(f *testing.F) {
	for _, b := range []*types.Block{MainNetParams().Genesis, RegTestParams().Genesis} {
		for _, tx := range b.Txs {
			f.Add(tx.Bytes())
		}
	}
	spend := &types.Tx{Version: 1, Inputs: []types.TxIn{{Prev: types.OutPoint{TxID: h32("x"), Index: 1},
		ScriptSig: []byte{1, 2, 3}, Sequence: 7}}, Outputs: []types.TxOut{{Value: 5, ScriptPubKey: P2PKHScript([20]byte{9})}}}
	f.Add(spend.Bytes())
	f.Add([]byte{1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	p := RegTestParams()
	f.Fuzz(func(t *testing.T, data []byte) {
		tx, err := types.DeserializeTx(bytes.NewReader(data))
		if err != nil {
			return
		}
		enc := tx.Bytes()
		tx2, err := types.DeserializeTx(bytes.NewReader(enc))
		if err != nil || !reflect.DeepEqual(tx, tx2) || !bytes.Equal(enc, tx2.Bytes()) {
			t.Fatal("tx serialization not stable")
		}
		_ = CheckTxSanity(tx)
		_ = IsFinalTx(tx, 100, int64(GenesisTime))
		_ = p
	})
}

func FuzzHeaderFromBytes(f *testing.F) {
	f.Add(MainNetParams().Genesis.Header.Bytes())
	f.Add(make([]byte, 80))
	p := RegTestParams()
	g := NewBlockIndex(p.Genesis.Header, nil)
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := types.HeaderFromBytes(b)
		if err != nil {
			return
		}
		if !bytes.Equal(h.Bytes(), b[:80]) {
			t.Fatal("header not canonical")
		}
		_ = CheckHeaderContextual(&h, g, p, farFuture)
		_, _ = TargetFromBits(h.Bits)
		if !h.IsAuxPow() {
			_ = CheckHeaderPow(&h, nil, p)
		}
	})
}

func FuzzDecodeAddress(f *testing.F) {
	for _, p := range []*Params{MainNetParams(), TestNetParams(), RegTestParams()} {
		f.Add(EncodeAddress([20]byte{1, 2, 3}, p))
		f.Add(EncodeAddress([20]byte{}, p))
	}
	f.Add("1111111111111111111114oLvT2")
	f.Fuzz(func(t *testing.T, s string) {
		for _, p := range []*Params{MainNetParams(), RegTestParams()} {
			pkh, err := DecodeAddress(s, p)
			if err != nil {
				continue
			}
			if EncodeAddress(pkh, p) != s {
				t.Fatalf("%q not canonical", s)
			}
		}
		if v, payload, err := Base58CheckDecode(s); err == nil && Base58CheckEncode(v, payload) != s {
			t.Fatalf("%q base58check not canonical", s)
		}
	})
}
