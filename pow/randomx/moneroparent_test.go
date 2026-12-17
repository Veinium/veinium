package randomx

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

// testdata/monero_blocks.json: Monero mainnet blocks fetched 2026-12-16 from the public RPC node
// node.sethforprivacy.com:18089 (get_block for blob/hash/difficulty/miner_tx_hash, get_block_header_by_height
// for the seed block id). Cross-check on any explorer, e.g. https://xmrchain.net/block/3000000.
//   - 3000000: v16, 37 txs, RandomX.
//   - 3829316: v16, 19 txs, RandomX, miner tx extra starts with a TX_EXTRA_MERGE_MINING_TAG (0x03).
//   - 202612:  v1 (CryptoNight era), 513 txs, the historical block-id exception.
type moneroTestBlock struct {
	Height       uint64 `json:"height"`
	Hash         string `json:"hash"`
	MajorVersion uint64 `json:"major_version"`
	Difficulty   string `json:"difficulty"`
	MinerTxHash  string `json:"miner_tx_hash"`
	NumTxes      int    `json:"num_txes"`
	Timestamp    uint64 `json:"timestamp"`
	SeedHeight   uint64 `json:"seed_height"`
	SeedHash     string `json:"seed_hash"`
	Blob         string `json:"blob"`
}

func loadMoneroBlocks(t *testing.T) []moneroTestBlock {
	t.Helper()
	raw, err := os.ReadFile("testdata/monero_blocks.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Blocks []moneroTestBlock `json:"blocks"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f.Blocks
}

func hx(h Hash32) string { return hex.EncodeToString(h[:]) }

func TestKeccak256(t *testing.T) {
	if got := Keccak256(nil); hx(got) != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470" {
		t.Fatalf("keccak256(\"\") = %x", got)
	}
	long := []byte(strings.Repeat("a", 300)) // crosses the 136-byte rate twice
	if Keccak256(long) == Keccak256(long[:299]) {
		t.Fatal("keccak collision on trivial input")
	}
}

func TestVarint(t *testing.T) {
	for _, v := range []uint64{0, 1, 127, 128, 300, 1 << 32, 1<<63 + 5, ^uint64(0)} {
		b := AppendVarint(nil, v)
		got, n, err := readVarint(b)
		if err != nil || n != len(b) || got != v {
			t.Errorf("varint %d: got %d n=%d err=%v", v, got, n, err)
		}
	}
	for _, bad := range [][]byte{{0x80}, {0x80, 0x00}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02}} {
		if _, _, err := readVarint(bad); err == nil {
			t.Errorf("varint %x accepted", bad)
		}
	}
}

func TestMoneroBlocks(t *testing.T) {
	for _, tb := range loadMoneroBlocks(t) {
		blob, _ := hex.DecodeString(tb.Blob)
		b, err := ParseMoneroBlock(blob)
		if err != nil {
			t.Fatalf("%d: parse: %v", tb.Height, err)
		}
		if b.Header.MajorVersion != tb.MajorVersion || b.TxCount() != tb.NumTxes+1 || b.MinerTx.Height != tb.Height {
			t.Errorf("%d: major %d txs %d gen height %d", tb.Height, b.Header.MajorVersion, b.TxCount(), b.MinerTx.Height)
		}
		if got := hx(b.MinerTx.Hash()); got != tb.MinerTxHash {
			t.Errorf("%d: miner tx hash %s want %s", tb.Height, got, tb.MinerTxHash)
		}
		if got := hx(b.ID()); got != tb.Hash {
			t.Errorf("%d: block id %s want %s", tb.Height, got, tb.Hash)
		}
		// Compact proof: header + miner tx + coinbase branch + tx count rebuild the same hashing blob.
		hb := b.HashingBlob()
		br := b.CoinbaseBranch()
		hb2, _, err := ParentHashingBlob(b.Header.Raw, b.MinerTx.Raw, br, uint64(b.TxCount()))
		if err != nil || hex.EncodeToString(hb2) != hex.EncodeToString(hb) {
			t.Errorf("%d: compact hashing blob mismatch (err %v)", tb.Height, err)
		}
		if _, _, err := ParentHashingBlob(b.Header.Raw, b.MinerTx.Raw, br, uint64(b.TxCount()+1)); err == nil {
			// a wrong count changes the expected branch length or the blob; it must not verify the same root
			hb3, _, _ := ParentHashingBlob(b.Header.Raw, b.MinerTx.Raw, br, uint64(b.TxCount()+1))
			if hex.EncodeToString(hb3) == hex.EncodeToString(hb) {
				t.Errorf("%d: wrong tx count gave the same hashing blob", tb.Height)
			}
		}
		// Branches for every leaf, both verification styles.
		leaves := b.Leaves()
		root := b.TreeRoot()
		for i := range leaves {
			branch, path, err := TreeBranch(leaves, i)
			if err != nil || !VerifyTreeBranch(leaves[i], branch, i, len(leaves), root) || !VerifyTreePath(leaves[i], branch, path, root) {
				t.Fatalf("%d: branch for leaf %d does not verify", tb.Height, i)
			}
			if i == 0 && path != 0 {
				t.Errorf("%d: coinbase path = %d", tb.Height, path)
			}
		}
		if len(br) > 0 {
			bad := append([]Hash32(nil), br...)
			bad[0][0] ^= 1
			if VerifyTreeBranch(leaves[0], bad, 0, len(leaves), root) {
				t.Errorf("%d: tampered branch verified", tb.Height)
			}
		}
		t.Logf("%d: id ok, miner tx v%d, %d leaves, coinbase branch depth %d, hashing blob %d bytes",
			tb.Height, b.MinerTx.Version, len(leaves), len(br), len(hb))

		tag, err := FindMergeMiningTag(b.MinerTx.Extra)
		switch {
		case err == nil:
			n, nonce := tag.MergeMiningParams()
			t.Logf("%d: merge mining tag depth=%d (n_aux_chains=%d nonce=%d) root=%s", tb.Height, tag.Depth, n, nonce, hx(tag.MerkleRoot))
		case errors.Is(err, ErrNoMMTag):
			t.Logf("%d: no merge mining tag", tb.Height)
		default:
			t.Logf("%d: extra not strictly parseable: %v", tb.Height, err)
		}
		if tb.Height == 3829316 && err != nil {
			t.Errorf("3829316: merge mining tag expected: %v", err)
		}
	}
}

func TestBlock202612Exception(t *testing.T) {
	for _, tb := range loadMoneroBlocks(t) {
		if tb.Height != 202612 {
			continue
		}
		blob, _ := hex.DecodeString(tb.Blob)
		b, err := ParseMoneroBlock(blob)
		if err != nil {
			t.Fatal(err)
		}
		if Keccak256(blob) != block202612BlobHash {
			t.Fatalf("blob hash %x is not correct_blob_hash_202612", Keccak256(blob))
		}
		plain := BlockIDFromHashingBlob(b.HashingBlob())
		if plain == block202612ID {
			t.Fatal("exception not needed?")
		}
		if b.ID() != block202612ID {
			t.Fatal("exception not applied")
		}
		t.Logf("202612: tree-hash id %s, consensus id %s", hx(plain), hx(b.ID()))
		return
	}
	t.Fatal("block 202612 missing from testdata")
}

func TestMoneroRandomXPoW(t *testing.T) {
	if testing.Short() {
		t.Skip("builds 256 MiB caches")
	}
	defer dropCaches()
	for _, tb := range loadMoneroBlocks(t) {
		if tb.MajorVersion < 12 {
			continue // CryptoNight era
		}
		if SeedHeight(tb.Height) != tb.SeedHeight {
			t.Errorf("%d: SeedHeight = %d want %d", tb.Height, SeedHeight(tb.Height), tb.SeedHeight)
		}
		blob, _ := hex.DecodeString(tb.Blob)
		b, err := ParseMoneroBlock(blob)
		if err != nil {
			t.Fatal(err)
		}
		seed, _ := hex.DecodeString(tb.SeedHash)
		diff, ok := new(big.Int).SetString(strings.TrimPrefix(tb.Difficulty, "0x"), 16)
		if !ok {
			t.Fatalf("bad difficulty %q", tb.Difficulty)
		}
		start := time.Now()
		pow := Hash(seed, b.HashingBlob())
		el := time.Since(start)
		if !MeetsDifficulty(pow, diff) {
			t.Errorf("%d: RandomX hash %x does not meet difficulty %s", tb.Height, pow, diff)
		}
		// Sanity: a different nonce must (overwhelmingly likely) fail the same difficulty.
		hb := b.HashingBlob()
		hb[len(b.Header.Raw)-1] ^= 0x55
		if MeetsDifficulty(Hash(seed, hb), diff) {
			t.Errorf("%d: tampered nonce still meets difficulty", tb.Height)
		}
		t.Logf("%d: RandomX pow %x meets difficulty %s (seed %s @%d, %v incl. cache build)", tb.Height, pow, diff, tb.SeedHash[:16], tb.SeedHeight, el)
	}
}

func TestSeedHeight(t *testing.T) {
	for _, v := range [][2]uint64{{0, 0}, {2112, 0}, {2113, 2048}, {2048 + 64 + 2048, 2048}, {2048 + 64 + 2049, 4096}, {3000000, 2998272}} {
		if got := SeedHeight(v[0]); got != v[1] {
			t.Errorf("SeedHeight(%d) = %d want %d", v[0], got, v[1])
		}
	}
}

func TestMergeMiningParamsAndAuxProof(t *testing.T) {
	// Round trip of P2Pool's encode/decode_merkle_tree_data.
	for _, c := range [][2]uint32{{1, 0}, {1, 7}, {2, 12345}, {3, 0xffffffff}, {5, 42}, {16, 9}, {200, 77}} {
		tag := MergeMiningTag{Depth: EncodeMergeMiningParams(c[0], c[1])}
		n, nonce := tag.MergeMiningParams()
		if n != c[0] || nonce != c[1] {
			t.Errorf("params %v -> %d,%d", c, n, nonce)
		}
	}
	// Legacy depth 0 = one chain, nonce 0.
	if n, nonce := (MergeMiningTag{}).MergeMiningParams(); n != 1 || nonce != 0 {
		t.Errorf("depth 0 -> %d,%d", n, nonce)
	}
	// Build an aux tree of 5 chains with slots from AuxSlot and verify each chain's proof.
	ids := make([]Hash32, 5)
	for i := range ids {
		ids[i] = Keccak256([]byte{byte(i), 'i', 'd'})
	}
	var nonce uint32
	for ; ; nonce++ { // find_aux_nonce
		used := map[uint32]bool{}
		ok := true
		for _, id := range ids {
			s := AuxSlot(id, nonce, uint32(len(ids)))
			if used[s] {
				ok = false
				break
			}
			used[s] = true
		}
		if ok {
			break
		}
	}
	leaves := make([]Hash32, len(ids))
	aux := make([]Hash32, len(ids))
	for i, id := range ids {
		aux[i] = Keccak256(append([]byte("aux block "), id[:]...))
		leaves[AuxSlot(id, nonce, uint32(len(ids)))] = aux[i]
	}
	tag := MergeMiningTag{Depth: EncodeMergeMiningParams(uint32(len(ids)), nonce), MerkleRoot: TreeHash(leaves)}
	for i, id := range ids {
		proof, _, err := TreeBranch(leaves, int(AuxSlot(id, nonce, uint32(len(ids)))))
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyAuxProof(tag, id, aux[i], proof); err != nil {
			t.Errorf("chain %d: %v", i, err)
		}
		other := ids[(i+1)%len(ids)]
		if VerifyAuxProof(tag, other, aux[i], proof) == nil {
			t.Errorf("chain %d proof accepted for another chain id", i)
		}
	}
	// Extra with the tag round-trips through FindMergeMiningTag.
	payload := AppendVarint(nil, tag.Depth)
	payload = append(payload, tag.MerkleRoot[:]...)
	extra := append([]byte{TxExtraMergeMiningTag}, AppendVarint(nil, uint64(len(payload)))...)
	extra = append(extra, payload...)
	extra = append(extra, TxExtraTagPubKey)
	extra = append(extra, make([]byte, 32)...)
	got, err := FindMergeMiningTag(extra)
	if err != nil || got != tag {
		t.Fatalf("FindMergeMiningTag: %v %+v", err, got)
	}
	if _, err := FindMergeMiningTag(append(append([]byte{}, extra...), extra[:len(payload)+2]...)); !errors.Is(err, ErrMultipleMMTags) {
		t.Errorf("duplicate tag: %v", err)
	}
	if _, err := FindMergeMiningTag([]byte{0x01, 0x02}); err == nil {
		t.Error("truncated pubkey accepted")
	}
	if _, err := FindMergeMiningTag([]byte{0x77}); err == nil {
		t.Error("unknown tag accepted")
	}
}
