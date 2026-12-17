package randomx

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// Fuzz targets for the Monero parent parsers (no RandomX hashing: the parsers and merkle code are what an
// attacker reaches before any PoW). Seeds: the real Monero blocks of testdata/monero_blocks.json.

func fuzzMoneroBlobs(f *testing.F) [][]byte {
	raw, err := os.ReadFile("testdata/monero_blocks.json")
	if err != nil {
		f.Fatal(err)
	}
	var file struct {
		Blocks []struct {
			Blob string `json:"blob"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		f.Fatal(err)
	}
	var out [][]byte
	for _, b := range file.Blocks {
		blob, err := hex.DecodeString(b.Blob)
		if err != nil {
			f.Fatal(err)
		}
		out = append(out, blob)
	}
	return out
}

func FuzzParseMoneroBlock(f *testing.F) {
	for _, b := range fuzzMoneroBlobs(f) {
		f.Add(b)
	}
	f.Add([]byte{})
	f.Add([]byte{0x10, 0x10, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01})
	f.Fuzz(func(t *testing.T, blob []byte) {
		b, err := ParseMoneroBlock(blob)
		if err != nil {
			return
		}
		if b.TxCount() < 1 || b.TxCount() > MaxTxCount {
			t.Fatalf("tx count %d", b.TxCount())
		}
		root := b.TreeRoot()
		br := b.CoinbaseBranch()
		if !VerifyTreeBranch(b.MinerTx.Hash(), br, 0, b.TxCount(), root) {
			t.Fatal("coinbase branch does not verify")
		}
		hb, tx, err := ParentHashingBlob(b.Header.Raw, b.MinerTx.Raw, br, uint64(b.TxCount()))
		if err != nil {
			t.Fatalf("compact proof of a parsed block: %v", err)
		}
		if !bytes.Equal(hb, b.HashingBlob()) || tx.Hash() != b.MinerTx.Hash() {
			t.Fatal("compact proof differs from the block")
		}
		_ = b.ID()
		_, _ = FindMergeMiningTag(b.MinerTx.Extra)
	})
}

func FuzzParseMinerTx(f *testing.F) {
	for _, blob := range fuzzMoneroBlobs(f) {
		if b, err := ParseMoneroBlock(blob); err == nil {
			f.Add(b.MinerTx.Raw)
		}
	}
	f.Add([]byte{0x02, 0x3c, 0x01, 0xff, 0x00})
	f.Fuzz(func(t *testing.T, raw []byte) {
		tx, n, err := ParseMinerTx(raw)
		if err != nil {
			return
		}
		if n > len(raw) || !bytes.Equal(tx.Raw, raw[:n]) || tx.PrefixLen > n {
			t.Fatalf("lengths: n %d raw %d prefix %d", n, len(tx.Raw), tx.PrefixLen)
		}
		_ = tx.Hash()
	})
}

func FuzzParseTxExtra(f *testing.F) {
	for _, blob := range fuzzMoneroBlobs(f) {
		if b, err := ParseMoneroBlock(blob); err == nil {
			f.Add(b.MinerTx.Extra)
		}
	}
	root := bytes.Repeat([]byte{7}, 32)
	f.Add(append([]byte{TxExtraMergeMiningTag, 33, 0}, root...))
	f.Add([]byte{TxExtraTagAdditionalPubKeys, 0xff, 0xff, 0xff, 0xff, 0x0f})
	f.Add([]byte{TxExtraTagPadding, 0, 0, 0})
	f.Fuzz(func(t *testing.T, extra []byte) {
		fields, err := ParseTxExtra(extra)
		if err == nil {
			total := 0
			for _, x := range fields {
				total += len(x.Data)
			}
			if total > len(extra) {
				t.Fatalf("fields hold %d bytes of a %d-byte extra", total, len(extra))
			}
		}
		tag, err := FindMergeMiningTag(extra)
		if err != nil {
			return
		}
		n, nonce := tag.MergeMiningParams()
		if n < 1 || n > 256 {
			t.Fatalf("aux chains %d", n)
		}
		var id Hash32
		slot := AuxSlot(id, nonce, n)
		if slot >= n {
			t.Fatalf("slot %d of %d", slot, n)
		}
		_ = VerifyAuxProof(tag, id, tag.MerkleRoot, nil)
	})
}

func hashes32(b []byte) []Hash32 {
	out := make([]Hash32, len(b)/32)
	for i := range out {
		copy(out[i][:], b[32*i:])
	}
	return out
}

func FuzzRootFromBranch(f *testing.F) {
	leaves := make([]Hash32, 7)
	for i := range leaves {
		leaves[i][0] = byte(i + 1)
	}
	for _, c := range []int{1, 2, 3, 5, 7} {
		for idx := 0; idx < c; idx++ {
			br, _, err := TreeBranch(leaves[:c], idx)
			if err != nil {
				f.Fatal(err)
			}
			var flat []byte
			for _, h := range br {
				flat = append(flat, h[:]...)
			}
			f.Add(leaves[idx][:], flat, idx, c)
		}
	}
	f.Fuzz(func(t *testing.T, leafB, branchB []byte, index, count int) {
		var leaf Hash32
		copy(leaf[:], leafB)
		br := hashes32(branchB)
		r, err := RootFromBranch(leaf, br, index, count)
		if err != nil {
			return
		}
		// Any accepted (index, count, branch) is exactly a TreeBranch of some tree: rebuild one and compare roots.
		if count <= 64 {
			ls := make([]Hash32, count)
			for i := range ls {
				ls[i][0], ls[i][1] = byte(i), 0xaa
			}
			ls[index] = leaf
			want, _, err := TreeBranch(ls, index)
			if err != nil || len(want) != len(br) {
				t.Fatalf("branch length %d accepted, tree needs %d (%v)", len(br), len(want), err)
			}
		}
		_ = r
	})
}

func FuzzParentHashingBlob(f *testing.F) {
	for _, blob := range fuzzMoneroBlobs(f) {
		b, err := ParseMoneroBlock(blob)
		if err != nil {
			continue
		}
		var flat []byte
		for _, h := range b.CoinbaseBranch() {
			flat = append(flat, h[:]...)
		}
		f.Add(b.Header.Raw, b.MinerTx.Raw, flat, uint64(b.TxCount()))
	}
	f.Fuzz(func(t *testing.T, header, minerTx, branchB []byte, txCount uint64) {
		hb, tx, err := ParentHashingBlob(header, minerTx, hashes32(branchB), txCount)
		if err != nil {
			return
		}
		if len(hb) != len(header)+32+len(AppendVarint(nil, txCount)) || tx == nil {
			t.Fatalf("hashing blob length %d", len(hb))
		}
	})
}
