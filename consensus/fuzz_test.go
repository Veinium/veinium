package consensus

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

func fuzzSeeds(f *testing.F) (blocks, auxes [][]byte) {
	p := RegTestParams()
	blocks = append(blocks, p.Genesis.Bytes(), MainNetParams().Genesis.Bytes())
	m := &testMiner{t: f, p: p, c: NewChain(p), salt: "fuzz"}
	g := m.c.Genesis()
	for _, algo := range auxTestAlgos() {
		b := m.nextBlock(g, algo, true)
		blocks = append(blocks, b.Bytes())
		auxes = append(auxes, b.AuxPow.Bytes())
	}
	auxes = append(auxes, (&types.AuxPow{}).Bytes(), []byte{0xfd, 0xff, 0xff})
	blocks = append(blocks, []byte{}, make([]byte, 80), append(make([]byte, 80), 0xfe, 0xff, 0xff, 0x0f, 0x00))
	return
}

func FuzzDeserializeBlock(f *testing.F) {
	blocks, _ := fuzzSeeds(f)
	for _, s := range blocks {
		f.Add(s)
	}
	p := RegTestParams()
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := types.DeserializeBlock(bytes.NewReader(data))
		if err != nil {
			return
		}
		enc := b.Bytes()
		b2, err := types.DeserializeBlock(bytes.NewReader(enc))
		if err != nil {
			t.Fatalf("re-decode: %v", err)
		}
		if !reflect.DeepEqual(b, b2) || !bytes.Equal(enc, b2.Bytes()) {
			t.Fatal("serialization not stable")
		}
		// Validation must never panic on arbitrary decoded blocks.
		_ = CheckBlockSanity(b, p)
	})
}

func FuzzDeserializeAuxPow(f *testing.F) {
	_, auxes := fuzzSeeds(f)
	for _, s := range auxes {
		f.Add(s, uint32(0x00010001))
	}
	p := RegTestParams()
	f.Fuzz(func(t *testing.T, data []byte, version uint32) {
		a, err := types.DeserializeAuxPow(bytes.NewReader(data))
		if err != nil {
			return
		}
		enc := a.Bytes()
		a2, err := types.DeserializeAuxPow(bytes.NewReader(enc))
		if err != nil || !reflect.DeepEqual(a, a2) {
			t.Fatal("aux roundtrip")
		}
		h := types.Header{Version: int32(version) | types.VersionAuxPow, Bits: p.PowLimitBits[0]}
		_ = CheckAuxPowHeader(&h, a, p)
		_, _, _ = ParentInfo(a, h.Algo())
	})
}
