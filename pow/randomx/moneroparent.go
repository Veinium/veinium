package randomx

// Monero-family parent block parsing for merged mining (Veinium algo 7).
//
// References (monero-project/monero): cryptonote_basic/cryptonote_basic.h (block_header, transaction_prefix,
// txin_gen, txout_to_key / txout_to_tagged_key), cryptonote_basic/tx_extra.h (tx_extra fields,
// TX_EXTRA_MERGE_MINING_TAG = 0x03 holding a string = varint depth || 32-byte merkle_root),
// cryptonote_basic/cryptonote_format_utils.cpp (get_transaction_hash, get_block_hashing_blob,
// calculate_block_hash and its block 202612 exception), crypto/tree-hash.c, cryptonote_core/
// cryptonote_tx_utils.cpp (rx_seedheight), cryptonote_basic/difficulty.cpp (check_hash).
// Merge-mining parameters / aux slot / proofs: SChernykh/p2pool docs/MERGE_MINING.MD, src/merkle.cpp,
// src/pool_block.h (decode_merkle_tree_data).

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

// Hash32 is a 32-byte Monero hash (byte order as on the wire / as printed by monerod).
type Hash32 = [32]byte

// Errors.
var (
	ErrTruncated      = errors.New("monero: truncated data")
	ErrVarint         = errors.New("monero: bad varint")
	ErrTrailing       = errors.New("monero: trailing bytes")
	ErrMinerTx        = errors.New("monero: bad miner tx")
	ErrExtra          = errors.New("monero: bad tx_extra")
	ErrNoMMTag        = errors.New("monero: no merge mining tag in miner tx extra")
	ErrMultipleMMTags = errors.New("monero: more than one merge mining tag")
	ErrProof          = errors.New("monero: bad merkle proof")
	ErrTooManyTxs     = errors.New("monero: tx count out of range")
)

// Bounds. A real Monero block has far fewer txs; the limits only stop hostile allocations.
const (
	MaxTxCount     = 1 << 20
	MaxMinerOuts   = 1 << 14
	MaxExtraSize   = 1 << 16
	MaxBranchDepth = 32
)

// Tx extra tags (tx_extra.h).
const (
	TxExtraTagPadding           = 0x00
	TxExtraTagPubKey            = 0x01
	TxExtraNonce                = 0x02
	TxExtraMergeMiningTag       = 0x03
	TxExtraTagAdditionalPubKeys = 0x04
	TxExtraMysteriousMinergate  = 0xDE
	txExtraPaddingMaxCount      = 255
	txExtraNonceMaxCount        = 255
	txinGenTag                  = 0xff
	txoutToKeyTag               = 0x02
	txoutToTaggedKeyTag         = 0x03
	rctTypeNull                 = 0
)

// ---- varints (Monero VARINT: LEB128, canonical, uint64) ----

func readVarint(b []byte) (v uint64, n int, err error) {
	var shift uint
	for i := 0; i < len(b); i++ {
		c := b[i]
		if shift == 63 && c > 1 {
			return 0, 0, ErrVarint // overflow
		}
		if c == 0 && i > 0 {
			return 0, 0, ErrVarint // non-canonical (trailing zero group), as Monero EVARINT_REPRESENT
		}
		v |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return v, i + 1, nil
		}
		shift += 7
		if shift > 63 {
			return 0, 0, ErrVarint
		}
	}
	return 0, 0, ErrTruncated
}

// AppendVarint appends the Monero varint encoding of v.
func AppendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

type reader struct {
	b   []byte
	off int
}

func (r *reader) varint() (uint64, error) {
	v, n, err := readVarint(r.b[r.off:])
	if err != nil {
		return 0, err
	}
	r.off += n
	return v, nil
}

func (r *reader) bytes(n int) ([]byte, error) {
	if n < 0 || len(r.b)-r.off < n {
		return nil, ErrTruncated
	}
	s := r.b[r.off : r.off+n]
	r.off += n
	return s, nil
}

func (r *reader) byte() (byte, error) {
	s, err := r.bytes(1)
	if err != nil {
		return 0, err
	}
	return s[0], nil
}

// ---- block header ----

// MoneroHeader is the block header (major, minor, timestamp, prev_id, nonce).
type MoneroHeader struct {
	MajorVersion uint64
	MinorVersion uint64
	Timestamp    uint64
	PrevID       Hash32
	Nonce        uint32
	Raw          []byte // serialized header bytes
}

// ParseMoneroHeader parses a block header at the start of b and returns it and its length.
func ParseMoneroHeader(b []byte) (*MoneroHeader, int, error) {
	r := &reader{b: b}
	h := &MoneroHeader{}
	var err error
	if h.MajorVersion, err = r.varint(); err != nil {
		return nil, 0, err
	}
	if h.MinorVersion, err = r.varint(); err != nil {
		return nil, 0, err
	}
	if h.Timestamp, err = r.varint(); err != nil {
		return nil, 0, err
	}
	p, err := r.bytes(32)
	if err != nil {
		return nil, 0, err
	}
	copy(h.PrevID[:], p)
	nb, err := r.bytes(4)
	if err != nil {
		return nil, 0, err
	}
	h.Nonce = binary.LittleEndian.Uint32(nb)
	h.Raw = b[:r.off:r.off]
	return h, r.off, nil
}

// ---- miner tx ----

// TxOut is a miner tx output.
type TxOut struct {
	Amount  uint64
	Tag     byte // 0x02 txout_to_key, 0x03 txout_to_tagged_key
	Key     Hash32
	ViewTag byte
}

// MinerTx is a parsed coinbase transaction.
type MinerTx struct {
	Version    uint64
	UnlockTime uint64
	Height     uint64 // txin_gen height
	Outputs    []TxOut
	Extra      []byte
	RctType    byte // version >= 2 only; must be RCTTypeNull (0)
	Raw        []byte
	PrefixLen  int
}

// ParseMinerTx parses a coinbase tx at the start of b and returns it and its serialized length.
func ParseMinerTx(b []byte) (*MinerTx, int, error) {
	r := &reader{b: b}
	tx := &MinerTx{}
	bad := func(what string, err error) (*MinerTx, int, error) {
		if err == nil {
			return nil, 0, fmt.Errorf("%w: %s", ErrMinerTx, what)
		}
		return nil, 0, fmt.Errorf("%w: %s: %v", ErrMinerTx, what, err)
	}
	var err error
	if tx.Version, err = r.varint(); err != nil {
		return bad("version", err)
	}
	if tx.Version != 1 && tx.Version != 2 {
		return bad(fmt.Sprintf("version %d", tx.Version), nil)
	}
	if tx.UnlockTime, err = r.varint(); err != nil {
		return bad("unlock_time", err)
	}
	nin, err := r.varint()
	if err != nil || nin != 1 {
		return bad("vin count must be 1", err)
	}
	if t, err := r.byte(); err != nil || t != txinGenTag {
		return bad("vin[0] must be txin_gen", err)
	}
	if tx.Height, err = r.varint(); err != nil {
		return bad("txin_gen height", err)
	}
	nout, err := r.varint()
	if err != nil || nout > MaxMinerOuts {
		return bad("vout count", err)
	}
	tx.Outputs = make([]TxOut, nout)
	for i := range tx.Outputs {
		o := &tx.Outputs[i]
		if o.Amount, err = r.varint(); err != nil {
			return bad("vout amount", err)
		}
		if o.Tag, err = r.byte(); err != nil {
			return bad("vout target", err)
		}
		if o.Tag != txoutToKeyTag && o.Tag != txoutToTaggedKeyTag {
			return bad(fmt.Sprintf("vout target type %#x", o.Tag), nil)
		}
		k, err := r.bytes(32)
		if err != nil {
			return bad("vout key", err)
		}
		copy(o.Key[:], k)
		if o.Tag == txoutToTaggedKeyTag {
			if o.ViewTag, err = r.byte(); err != nil {
				return bad("vout view tag", err)
			}
		}
	}
	elen, err := r.varint()
	if err != nil || elen > MaxExtraSize {
		return bad("extra size", err)
	}
	if tx.Extra, err = r.bytes(int(elen)); err != nil {
		return bad("extra", err)
	}
	tx.PrefixLen = r.off
	if tx.Version >= 2 {
		if tx.RctType, err = r.byte(); err != nil {
			return bad("rct type", err)
		}
		if tx.RctType != rctTypeNull {
			return bad(fmt.Sprintf("rct type %d (coinbase must be RCTTypeNull)", tx.RctType), nil)
		}
	}
	// version 1: txin_gen carries no signatures, nothing follows the prefix.
	tx.Raw = b[:r.off:r.off]
	return tx, r.off, nil
}

// Hash returns the Monero tx hash. v1: cn_fast_hash(blob). v2: cn_fast_hash(H(prefix) || H(rct base) ||
// H(prunable)), with the prunable hash = null_hash for RCTTypeNull (coinbase).
func (tx *MinerTx) Hash() Hash32 {
	if tx.Version == 1 {
		return Keccak256(tx.Raw)
	}
	var buf [96]byte
	h0 := Keccak256(tx.Raw[:tx.PrefixLen])
	h1 := Keccak256(tx.Raw[tx.PrefixLen:]) // rct base: the single type byte 0x00
	copy(buf[:32], h0[:])
	copy(buf[32:64], h1[:])
	// buf[64:96] = null_hash
	return Keccak256(buf[:])
}

// ---- block ----

// MoneroBlock is a parsed Monero block blob.
type MoneroBlock struct {
	Header   *MoneroHeader
	MinerTx  *MinerTx
	TxHashes []Hash32
	Raw      []byte
}

// ParseMoneroBlock parses a full block blob (header, miner tx, tx hash list); all bytes must be consumed.
func ParseMoneroBlock(blob []byte) (*MoneroBlock, error) {
	h, n, err := ParseMoneroHeader(blob)
	if err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	tx, m, err := ParseMinerTx(blob[n:])
	if err != nil {
		return nil, err
	}
	r := &reader{b: blob, off: n + m}
	cnt, err := r.varint()
	if err != nil {
		return nil, fmt.Errorf("tx count: %w", err)
	}
	if cnt > MaxTxCount || cnt*32 > uint64(len(blob)-r.off) {
		return nil, ErrTooManyTxs
	}
	b := &MoneroBlock{Header: h, MinerTx: tx, TxHashes: make([]Hash32, cnt), Raw: blob}
	for i := range b.TxHashes {
		s, _ := r.bytes(32)
		copy(b.TxHashes[i][:], s)
	}
	if r.off != len(blob) {
		return nil, ErrTrailing
	}
	return b, nil
}

// TxCount is the number of tree leaves: miner tx + listed txs.
func (b *MoneroBlock) TxCount() int { return 1 + len(b.TxHashes) }

// Leaves returns the tree-hash leaves: miner tx hash then the tx hashes.
func (b *MoneroBlock) Leaves() []Hash32 {
	l := make([]Hash32, 0, b.TxCount())
	l = append(l, b.MinerTx.Hash())
	return append(l, b.TxHashes...)
}

// TreeRoot is Monero's tree_hash over Leaves().
func (b *MoneroBlock) TreeRoot() Hash32 { return TreeHash(b.Leaves()) }

// HashingBlob returns header || tree root || varint(tx count): the RandomX input.
func (b *MoneroBlock) HashingBlob() []byte {
	return BuildHashingBlob(b.Header.Raw, b.TreeRoot(), uint64(b.TxCount()))
}

// ID returns the Monero block id (with the block 202612 exception).
func (b *MoneroBlock) ID() Hash32 {
	if Keccak256(b.Raw) == block202612BlobHash {
		return block202612ID
	}
	return BlockIDFromHashingBlob(b.HashingBlob())
}

// BuildHashingBlob concatenates header bytes, the tx tree root and varint(txCount).
func BuildHashingBlob(header []byte, treeRoot Hash32, txCount uint64) []byte {
	out := make([]byte, 0, len(header)+32+10)
	out = append(out, header...)
	out = append(out, treeRoot[:]...)
	return AppendVarint(out, txCount)
}

// BlockIDFromHashingBlob is cn_fast_hash(varint(len(blob)) || blob). It does not apply the 202612 exception,
// which needs the full block blob (see MoneroBlock.ID); that block predates RandomX.
func BlockIDFromHashingBlob(hb []byte) Hash32 {
	buf := AppendVarint(make([]byte, 0, len(hb)+10), uint64(len(hb)))
	return Keccak256(append(buf, hb...))
}

// Historical exception (cryptonote_format_utils.cpp calculate_block_hash): block 202612 was accepted under a
// tree-hash bug; its blob hashes to correct_blob_hash_202612 and its id is fixed to existing_block_id_202612.
var (
	block202612BlobHash = mustHash32("3a8a2b3a29b50fc86ff73dd087ea43c6f0d6b8f936c849194d5c84c737903966")
	block202612ID       = mustHash32("bbd604d2ba11ba27935e006ed39c9bfdd99b76bf4a50654bc1e1e61217962698")
)

func mustHash32(s string) (h Hash32) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		panic("randomx: bad hash constant")
	}
	copy(h[:], b)
	return h
}

// ---- tree hash (crypto/tree-hash.c; same tree as p2pool merkle.cpp) ----

func hashPair(a, b Hash32) Hash32 {
	var buf [64]byte
	copy(buf[:32], a[:])
	copy(buf[32:], b[:])
	return Keccak256(buf[:])
}

// treeCnt is the largest power of two <= count (count >= 3).
func treeCnt(count int) int {
	cnt := 1
	for cnt <= count {
		cnt <<= 1
	}
	return cnt >> 1
}

// TreeHash returns Monero's tree_hash of hashes (empty input: zero hash).
func TreeHash(hashes []Hash32) Hash32 {
	switch len(hashes) {
	case 0:
		return Hash32{}
	case 1:
		return hashes[0]
	case 2:
		return hashPair(hashes[0], hashes[1])
	}
	cnt := treeCnt(len(hashes))
	k := 2*cnt - len(hashes)
	ints := make([]Hash32, cnt)
	copy(ints, hashes[:k])
	for i, j := k, k; j < cnt; i, j = i+2, j+1 {
		ints[j] = hashPair(hashes[i], hashes[i+1])
	}
	for cnt > 1 {
		cnt >>= 1
		for i, j := 0, 0; j < cnt; i, j = i+2, j+1 {
			ints[j] = hashPair(ints[i], ints[i+1])
		}
	}
	return ints[0]
}

// TreeBranch returns the merkle branch (sibling hashes, leaf level first) for hashes[index] and the path
// bitmap in p2pool's convention (bit depth-1-d set when the node is the right child at proof step d).
func TreeBranch(hashes []Hash32, index int) (branch []Hash32, path uint32, err error) {
	count := len(hashes)
	if index < 0 || index >= count {
		return nil, 0, ErrProof
	}
	switch count {
	case 1:
		return nil, 0, nil
	case 2:
		return []Hash32{hashes[index^1]}, uint32(index), nil
	}
	cnt := treeCnt(count)
	k := 2*cnt - count
	level := make([]Hash32, cnt)
	copy(level, hashes[:k])
	for i, j := k, k; j < cnt; i, j = i+2, j+1 {
		level[j] = hashPair(hashes[i], hashes[i+1])
	}
	idx := index
	if index >= k {
		rel := index - k
		branch = append(branch, hashes[k+(rel^1)])
		path = uint32(rel & 1)
		idx = rel>>1 + k
	}
	for len(level) > 1 {
		branch = append(branch, level[idx^1])
		path = path<<1 | uint32(idx&1)
		next := make([]Hash32, len(level)/2)
		for j := range next {
			next[j] = hashPair(level[2*j], level[2*j+1])
		}
		level = next
		idx >>= 1
	}
	return branch, path, nil
}

// CoinbaseBranch returns the tree branch of the miner tx (index 0) of b.
func (b *MoneroBlock) CoinbaseBranch() []Hash32 {
	br, _, _ := TreeBranch(b.Leaves(), 0)
	return br
}

// RootFromBranch recomputes the tree root from leaf hashes[index] of a tree of count leaves and its branch
// (p2pool get_root_from_proof). The branch length must be exactly what (index, count) imply.
func RootFromBranch(leaf Hash32, branch []Hash32, index, count int) (Hash32, error) {
	if count < 1 || count > MaxTxCount || index < 0 || index >= count || len(branch) > MaxBranchDepth {
		return Hash32{}, ErrProof
	}
	h := leaf
	if count == 1 {
		if len(branch) != 0 {
			return Hash32{}, ErrProof
		}
		return h, nil
	}
	join := func(sib Hash32, right bool) Hash32 {
		if right {
			return hashPair(sib, h)
		}
		return hashPair(h, sib)
	}
	if count == 2 {
		if len(branch) != 1 {
			return Hash32{}, ErrProof
		}
		return join(branch[0], index&1 == 1), nil
	}
	cnt := treeCnt(count)
	k := 2*cnt - count
	p := 0
	if index >= k {
		rel := index - k
		if len(branch) == 0 {
			return Hash32{}, ErrProof
		}
		h = join(branch[0], rel&1 == 1)
		index = rel>>1 + k
		p = 1
	}
	for ; cnt >= 2; p, index, cnt = p+1, index>>1, cnt>>1 {
		if p >= len(branch) {
			return Hash32{}, ErrProof
		}
		h = join(branch[p], index&1 == 1)
	}
	if p != len(branch) {
		return Hash32{}, ErrProof
	}
	return h, nil
}

// VerifyTreeBranch checks that leaf at index of a count-leaf tree hashes to root through branch.
func VerifyTreeBranch(leaf Hash32, branch []Hash32, index, count int, root Hash32) bool {
	r, err := RootFromBranch(leaf, branch, index, count)
	return err == nil && r == root
}

// VerifyTreePath checks a branch with an explicit path bitmap (p2pool verify_merkle_proof(h, proof, path,
// root)). It does not bind the leaf to a slot; consensus code should prefer VerifyTreeBranch / VerifyAuxProof.
func VerifyTreePath(leaf Hash32, branch []Hash32, path uint32, root Hash32) bool {
	if len(branch) > MaxBranchDepth {
		return false
	}
	h := leaf
	depth := len(branch)
	for d := range depth {
		if (path>>(depth-d-1))&1 == 1 {
			h = hashPair(branch[d], h)
		} else {
			h = hashPair(h, branch[d])
		}
	}
	return h == root
}

// ---- tx_extra and the merge mining tag ----

// ExtraField is one parsed tx_extra field.
type ExtraField struct {
	Tag  byte
	Data []byte // field payload (pubkey: 32 bytes; nonce/mm/minergate: string bytes; additional: 32*n)
}

// ParseTxExtra parses tx_extra strictly: every byte must belong to a known field (tx_extra.h).
func ParseTxExtra(extra []byte) ([]ExtraField, error) {
	r := &reader{b: extra}
	var out []ExtraField
	for r.off < len(extra) {
		start := r.off
		tag, _ := r.byte()
		switch tag {
		case TxExtraTagPadding:
			n := len(extra) - start // tag byte + zeros up to the end
			if n > txExtraPaddingMaxCount {
				return nil, fmt.Errorf("%w: padding too long", ErrExtra)
			}
			for _, c := range extra[r.off:] {
				if c != 0 {
					return nil, fmt.Errorf("%w: non-zero padding", ErrExtra)
				}
			}
			out = append(out, ExtraField{Tag: tag, Data: extra[r.off:]})
			r.off = len(extra)
		case TxExtraTagPubKey:
			k, err := r.bytes(32)
			if err != nil {
				return nil, fmt.Errorf("%w: pubkey: %v", ErrExtra, err)
			}
			out = append(out, ExtraField{Tag: tag, Data: k})
		case TxExtraNonce, TxExtraMergeMiningTag, TxExtraMysteriousMinergate:
			n, err := r.varint()
			if err != nil || n > uint64(len(extra)) {
				return nil, fmt.Errorf("%w: field %#x size", ErrExtra, tag)
			}
			if tag == TxExtraNonce && n > txExtraNonceMaxCount {
				return nil, fmt.Errorf("%w: nonce too long", ErrExtra)
			}
			d, err := r.bytes(int(n))
			if err != nil {
				return nil, fmt.Errorf("%w: field %#x: %v", ErrExtra, tag, err)
			}
			out = append(out, ExtraField{Tag: tag, Data: d})
		case TxExtraTagAdditionalPubKeys:
			n, err := r.varint()
			if err != nil || n > uint64(len(extra))/32 {
				return nil, fmt.Errorf("%w: additional pubkeys count", ErrExtra)
			}
			d, err := r.bytes(int(n) * 32)
			if err != nil {
				return nil, fmt.Errorf("%w: additional pubkeys: %v", ErrExtra, err)
			}
			out = append(out, ExtraField{Tag: tag, Data: d})
		default:
			return nil, fmt.Errorf("%w: unknown tag %#x at %d", ErrExtra, tag, start)
		}
	}
	return out, nil
}

// MergeMiningTag is TX_EXTRA_MERGE_MINING_TAG: varint depth || merkle_root. P2Pool reuses depth as the
// merkle tree parameters (MergeMiningParams).
type MergeMiningTag struct {
	Depth      uint64
	MerkleRoot Hash32
}

// FindMergeMiningTag returns the unique merge mining tag in a miner tx extra. The extra must parse strictly
// and contain exactly one 0x03 field whose payload is exactly varint(depth) || 32-byte root.
func FindMergeMiningTag(extra []byte) (MergeMiningTag, error) {
	fields, err := ParseTxExtra(extra)
	if err != nil {
		return MergeMiningTag{}, err
	}
	var tag MergeMiningTag
	found := false
	for _, f := range fields {
		if f.Tag != TxExtraMergeMiningTag {
			continue
		}
		if found {
			return MergeMiningTag{}, ErrMultipleMMTags
		}
		d, n, err := readVarint(f.Data)
		if err != nil || len(f.Data)-n != 32 {
			return MergeMiningTag{}, fmt.Errorf("%w: merge mining tag payload", ErrExtra)
		}
		tag.Depth = d
		copy(tag.MerkleRoot[:], f.Data[n:])
		found = true
	}
	if !found {
		return MergeMiningTag{}, ErrNoMMTag
	}
	return tag, nil
}

// MergeMiningParams decodes P2Pool's merkle tree parameters from the tag depth (pool_block.h
// decode_merkle_tree_data): bits 0..2 = N-1, next N bits = n_aux_chains-1, next 32 bits = aux nonce.
// A legacy depth of 0 decodes as one chain, nonce 0 (root = the single aux hash).
func (t MergeMiningTag) MergeMiningParams() (nAuxChains, nonce uint32) {
	k := uint32(t.Depth)
	n := 1 + (k & 7)
	nAuxChains = 1 + ((k >> 3) & ((1 << n) - 1))
	nonce = uint32(t.Depth >> (3 + n))
	return nAuxChains, nonce
}

// EncodeMergeMiningParams is P2Pool's encode_merkle_tree_data (for building templates and tests).
func EncodeMergeMiningParams(nAuxChains, nonce uint32) uint64 {
	nBits := uint32(1)
	for (1<<nBits) < nAuxChains && nBits < 8 {
		nBits++
	}
	return uint64(nBits-1) | uint64(nAuxChains-1)<<3 | uint64(nonce)<<(3+nBits)
}

// AuxSlot is P2Pool's get_aux_slot: SHA256(chainID || nonce LE32 || 'm') low 32 bits LE mod nAuxChains.
func AuxSlot(chainID Hash32, nonce, nAuxChains uint32) uint32 {
	if nAuxChains <= 1 {
		return 0
	}
	var buf [37]byte
	copy(buf[:32], chainID[:])
	binary.LittleEndian.PutUint32(buf[32:], nonce)
	buf[36] = 'm'
	h := sha256.Sum256(buf[:])
	return binary.LittleEndian.Uint32(h[:4]) % nAuxChains
}

// VerifyAuxProof checks that auxHash sits in its deterministic slot of the aux merkle tree committed by tag
// (P2Pool: verify_merkle_proof(aux_hash, proof, get_aux_slot(id, nonce, n), n, root)).
func VerifyAuxProof(tag MergeMiningTag, chainID, auxHash Hash32, proof []Hash32) error {
	n, nonce := tag.MergeMiningParams()
	slot := AuxSlot(chainID, nonce, n)
	if !VerifyTreeBranch(auxHash, proof, int(slot), int(n), tag.MerkleRoot) {
		return fmt.Errorf("%w: aux hash not at slot %d of %d", ErrProof, slot, n)
	}
	return nil
}

// ---- compact parent proof (what an AuxPoW carries instead of the whole block) ----

// ParentHashingBlob rebuilds the RandomX input from a compact Monero parent proof: header bytes, miner tx
// bytes, the miner tx tree branch and the tx count. It parses both strictly and returns the hashing blob and
// the parsed miner tx (for the merge mining tag).
func ParentHashingBlob(header, minerTx []byte, branch []Hash32, txCount uint64) ([]byte, *MinerTx, error) {
	h, n, err := ParseMoneroHeader(header)
	if err != nil {
		return nil, nil, err
	}
	if n != len(header) {
		return nil, nil, fmt.Errorf("header: %w", ErrTrailing)
	}
	tx, m, err := ParseMinerTx(minerTx)
	if err != nil {
		return nil, nil, err
	}
	if m != len(minerTx) {
		return nil, nil, fmt.Errorf("miner tx: %w", ErrTrailing)
	}
	if txCount < 1 || txCount > MaxTxCount {
		return nil, nil, ErrTooManyTxs
	}
	root, err := RootFromBranch(tx.Hash(), branch, 0, int(txCount))
	if err != nil {
		return nil, nil, err
	}
	return BuildHashingBlob(h.Raw, root, txCount), tx, nil
}

// ---- RandomX epoch and difficulty ----

// Monero seed-hash epoch (cryptonote_config.h / rx-slow-hash).
const (
	SeedHashEpochBlocks = 2048
	SeedHashEpochLag    = 64
)

// SeedHeight is Monero's rx_seedheight: the height whose block id is the RandomX key for a block at height.
func SeedHeight(height uint64) uint64 {
	if height <= SeedHashEpochBlocks+SeedHashEpochLag {
		return 0
	}
	return (height - SeedHashEpochLag - 1) &^ (SeedHashEpochBlocks - 1)
}

// hashToInt reads a PoW hash as a little-endian 256-bit integer (Monero / RandomX convention).
func hashToInt(h [32]byte) *big.Int {
	var be [32]byte
	for i := range 32 {
		be[i] = h[31-i]
	}
	return new(big.Int).SetBytes(be[:])
}

// MeetsDifficulty is Monero's check_hash: hash (LE) * difficulty must not exceed 2^256 - 1.
func MeetsDifficulty(h [32]byte, difficulty *big.Int) bool {
	if difficulty.Sign() <= 0 {
		return false
	}
	return new(big.Int).Mul(hashToInt(h), difficulty).BitLen() <= 256
}

// MeetsTarget reports hash (as a little-endian integer) <= target.
func MeetsTarget(h [32]byte, target *big.Int) bool { return hashToInt(h).Cmp(target) <= 0 }
