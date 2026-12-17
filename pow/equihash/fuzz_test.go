package equihash

import (
	"bytes"
	"testing"
)

// Fuzz targets for the Zcash-family parent parser and the Equihash verifier. Seeds: the real blocks of
// testdata/blocks.json (ZEC, Gemlink, LitecoinZ, BitcoinZ) and the librustzcash vectors.

func FuzzParseZcashParent(f *testing.F) {
	for _, b := range loadBlocks(f) {
		if b.RawBlock == "" {
			f.Add(unhex(f, b.Header), []byte{}, []byte{})
			continue
		}
		hdr, txs, err := ParseZcashBlock(unhex(f, b.RawBlock))
		if err != nil {
			f.Fatal(err)
		}
		ids := make([][32]byte, len(txs))
		for i, tx := range txs {
			ids[i] = tx.TxID()
		}
		br, _ := MerkleBranch(ids, 0)
		var flat []byte
		for _, h := range br {
			flat = append(flat, h[:]...)
		}
		f.Add(hdr.Raw, txs[0].Raw, flat)
	}
	f.Fuzz(func(t *testing.T, header, coinbase, branchB []byte) {
		br := make([][32]byte, len(branchB)/32)
		for i := range br {
			copy(br[i][:], branchB[32*i:])
		}
		if h, err := ParseZcashHeader(header); err == nil {
			if !bytes.Equal(h.Raw, header) || len(h.Solution) > MaxSolutionSize {
				t.Fatal("header raw / solution size")
			}
		}
		p, err := ParseZcashParent(header, coinbase, br)
		if err != nil {
			return
		}
		if MerkleBranchRoot(p.CoinbaseTxID, br, 0) != p.Header.MerkleRoot || !p.Coinbase.IsCoinbase() {
			t.Fatal("accepted parent without a merkle link")
		}
		// Verification must reject (or accept) without panicking whatever the parameters.
		for _, nk := range [][2]int{{200, 9}, {144, 5}, {192, 7}, {96, 5}} {
			_ = p.VerifyPoW(nk[0], nk[1], [8]byte{'Z', 'c', 'a', 's', 'h', 'P', 'o', 'W'})
		}
	})
}

func FuzzVerify(f *testing.F) {
	var vf vectorFile
	loadJSON(f, "librustzcash_vectors.json", &vf)
	zp := [8]byte{'Z', 'c', 'a', 's', 'h', 'P', 'o', 'W'}
	for _, v := range vf.Valid {
		for _, s := range v.Solutions {
			sol, err := EncodeSolution(v.N, v.K, s)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(uint8(v.N), uint8(v.K), []byte(v.Input), unhex(f, v.Nonce), sol)
		}
	}
	for _, b := range loadBlocks(f) {
		raw := unhex(f, b.Header)
		if b.RawBlock != "" {
			h, _, err := ParseZcashBlock(unhex(f, b.RawBlock))
			if err != nil {
				f.Fatal(err)
			}
			raw = h.Raw
		}
		h, err := ParseZcashHeader(raw)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(b.N), uint8(b.K), h.EquihashInput(), h.Nonce[:], h.Solution)
	}
	f.Fuzz(func(t *testing.T, n, k uint8, input, nonceB, solution []byte) {
		var nonce [32]byte
		copy(nonce[:], nonceB)
		// Only the parameter sets a parent can select, plus the toy sets of the vectors (cheap to explore).
		switch [2]int{int(n), int(k)} {
		case [2]int{200, 9}, [2]int{144, 5}, [2]int{192, 7}, [2]int{96, 5}, [2]int{48, 5}:
		default:
			n, k = 96, 5
		}
		err := Verify(int(n), int(k), zp, input, nonce, solution)
		if err != nil {
			return
		}
		idx, err := DecodeSolution(int(n), int(k), solution)
		if err != nil {
			t.Fatalf("verified solution does not decode: %v", err)
		}
		re, err := EncodeSolution(int(n), int(k), idx)
		if err != nil || !bytes.Equal(re, solution) {
			t.Fatal("verified solution not canonical")
		}
	})
}
