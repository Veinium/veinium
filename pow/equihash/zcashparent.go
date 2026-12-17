package equihash

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Zcash-family parent blocks for merged mining (Zcash, BitcoinZ, Gemlink, LitecoinZ and other zcashd forks).
//
// Block header, zcashd src/primitives/block.h:50-57 (zcash/zcash @ 558f686599586f55def3db86955d74d3be44605e):
//
//	nVersion u32 | hashPrevBlock [32] | hashMerkleRoot [32] | hashBlockCommitments [32] (pre-NU5:
//	hashFinalSaplingRoot / hashLightClientRoot; same slot) | nTime u32 | nBits u32 | nNonce [32] |
//	nSolution (compactSize length + bytes)
//
// The block hash (PoW hash compared with the target) is sha256d of that full serialization, solution included.
// The Equihash input I is CEquihashInput (block.h:147-166): the same fields without nNonce and nSolution =
// the first 108 bytes; the nonce is absorbed after it (src/pow.cpp:107-123, CheckEquihashSolution).

// Header layout constants.
const (
	ZcashHeaderPrefixLen = 108 // Equihash input: version..bits
	ZcashHeaderFixedLen  = 140 // prefix + 32-byte nonce
	MaxSolutionSize      = 2048
	maxCompactSize       = 0x02000000 // zcashd serialize.h MAX_SIZE
)

// Transaction version group ids (zcashd src/primitives/transaction.h:31,42,54; ZIP 229 for v6).
const (
	OverwinterVersionGroupID = 0x03C48270 // v3
	SaplingVersionGroupID    = 0x892F2085 // v4
	ZIP225VersionGroupID     = 0x26A7270A // v5 (NU5)
	ZIP229VersionGroupID     = 0xD884B698 // v6 (NU6.3)
)

// Parse errors.
var (
	ErrTruncated        = errors.New("zcashparent: truncated data")
	ErrTrailingBytes    = errors.New("zcashparent: trailing bytes")
	ErrNonCanonical     = errors.New("zcashparent: non-canonical compactSize")
	ErrSolutionTooLarge = errors.New("zcashparent: solution too large")
	ErrTxVersion        = errors.New("zcashparent: unsupported transaction version / version group")
	ErrNotCoinbase      = errors.New("zcashparent: parent coinbase must have exactly one input spending the null outpoint")
	ErrMerkleMismatch   = errors.New("zcashparent: coinbase merkle branch does not match the header merkle root")
)

// ZcashHeader is a parsed Zcash-family block header.
type ZcashHeader struct {
	Version          uint32
	PrevBlock        [32]byte
	MerkleRoot       [32]byte
	BlockCommitments [32]byte // hashBlockCommitments / hashFinalSaplingRoot / hashLightClientRoot
	Time             uint32
	Bits             uint32
	Nonce            [32]byte
	Solution         []byte
	Raw              []byte // the full serialized header (140 + compactSize + solution)
}

// Hash is the block hash: sha256d(Raw), internal byte order (display reverses it).
func (h *ZcashHeader) Hash() [32]byte { return sha256d(h.Raw) }

// EquihashInput is the 108-byte header prefix up to (not including) nNonce.
func (h *ZcashHeader) EquihashInput() []byte { return h.Raw[:ZcashHeaderPrefixLen] }

// VerifyPoW checks the Equihash solution with the given parameters and personalization.
func (h *ZcashHeader) VerifyPoW(n, k int, personal [8]byte) error {
	return Verify(n, k, personal, h.EquihashInput(), h.Nonce, h.Solution)
}

// ParseZcashHeader parses exactly one header (no trailing bytes).
func ParseZcashHeader(b []byte) (*ZcashHeader, error) {
	r := &reader{b: b}
	h, err := readZcashHeader(r)
	if err != nil {
		return nil, err
	}
	if r.left() != 0 {
		return nil, ErrTrailingBytes
	}
	return h, nil
}

func readZcashHeader(r *reader) (*ZcashHeader, error) {
	start := r.off
	h := &ZcashHeader{}
	h.Version = r.u32()
	copy(h.PrevBlock[:], r.bytes(32))
	copy(h.MerkleRoot[:], r.bytes(32))
	copy(h.BlockCommitments[:], r.bytes(32))
	h.Time = r.u32()
	h.Bits = r.u32()
	copy(h.Nonce[:], r.bytes(32))
	n := r.compactSize()
	if r.err == nil && n > MaxSolutionSize {
		return nil, fmt.Errorf("%w: %d bytes", ErrSolutionTooLarge, n)
	}
	h.Solution = r.bytes(int(n))
	if r.err != nil {
		return nil, r.err
	}
	h.Raw = r.b[start:r.off:r.off]
	return h, nil
}

// TxIn is a transparent input.
type TxIn struct {
	PrevHash  [32]byte
	PrevIndex uint32
	ScriptSig []byte
	Sequence  uint32
}

// TxOut is a transparent output.
type TxOut struct {
	Value        int64
	ScriptPubKey []byte
}

// ZcashTx is a parsed Zcash transaction (v1..v6). Shielded parts are validated for length and, for v5/v6,
// folded into the txid digest; only their counts are kept.
type ZcashTx struct {
	Overwintered      bool
	Version           uint32 // header & 0x7fffffff
	VersionGroupID    uint32 // overwintered only
	ConsensusBranchID uint32 // v5/v6 only
	LockTime          uint32
	ExpiryHeight      uint32 // v3+
	Inputs            []TxIn
	Outputs           []TxOut
	JoinSplits        int
	SaplingSpends     int
	SaplingOutputs    int
	OrchardActions    int
	IronwoodActions   int
	Raw               []byte
	txid              [32]byte
}

// TxID is the transaction id in internal byte order (the merkle-tree leaf): sha256d(Raw) for v1..v4,
// the ZIP 244 digest for v5 and the ZIP 229 digest for v6.
func (t *ZcashTx) TxID() [32]byte { return t.txid }

// IsCoinbase reports whether the tx has exactly one input spending the null outpoint.
func (t *ZcashTx) IsCoinbase() bool {
	return len(t.Inputs) == 1 && t.Inputs[0].PrevHash == [32]byte{} && t.Inputs[0].PrevIndex == 0xffffffff
}

// ParseZcashTx parses exactly one transaction (no trailing bytes).
func ParseZcashTx(b []byte) (*ZcashTx, error) {
	r := &reader{b: b}
	t, err := readZcashTx(r)
	if err != nil {
		return nil, err
	}
	if r.left() != 0 {
		return nil, ErrTrailingBytes
	}
	return t, nil
}

// ParseZcashBlock parses a full block: header, compactSize tx count, transactions.
func ParseZcashBlock(b []byte) (*ZcashHeader, []*ZcashTx, error) {
	r := &reader{b: b}
	h, err := readZcashHeader(r)
	if err != nil {
		return nil, nil, err
	}
	n := r.compactSize()
	if r.err != nil {
		return nil, nil, r.err
	}
	if n > uint64(r.left()) {
		return nil, nil, ErrTruncated
	}
	txs := make([]*ZcashTx, 0, n)
	for i := uint64(0); i < n; i++ {
		t, err := readZcashTx(r)
		if err != nil {
			return nil, nil, fmt.Errorf("tx %d: %w", i, err)
		}
		txs = append(txs, t)
	}
	if r.left() != 0 {
		return nil, nil, ErrTrailingBytes
	}
	return h, txs, nil
}

func readZcashTx(r *reader) (*ZcashTx, error) {
	start := r.off
	t := &ZcashTx{}
	hdr := r.u32()
	t.Overwintered = hdr>>31 == 1
	t.Version = hdr & 0x7fffffff
	if t.Overwintered {
		t.VersionGroupID = r.u32()
	}
	if r.err != nil {
		return nil, r.err
	}
	switch {
	case !t.Overwintered && (t.Version == 1 || t.Version == 2):
	case t.Overwintered && t.Version == 3 && t.VersionGroupID == OverwinterVersionGroupID:
	case t.Overwintered && t.Version == 4 && t.VersionGroupID == SaplingVersionGroupID:
	case t.Overwintered && t.Version == 5 && t.VersionGroupID == ZIP225VersionGroupID:
		return readTxV5V6(r, t, start)
	case t.Overwintered && t.Version == 6 && t.VersionGroupID == ZIP229VersionGroupID:
		return readTxV5V6(r, t, start)
	default:
		return nil, fmt.Errorf("%w: header %08x group %08x", ErrTxVersion, hdr, t.VersionGroupID)
	}
	// Legacy formats v1..v4, zcashd src/primitives/transaction.h:605-637.
	t.Inputs, t.Outputs = readTransparent(r)
	t.LockTime = r.u32()
	if t.Version >= 3 {
		t.ExpiryHeight = r.u32()
	}
	if t.Version == 4 {
		r.skip(8)                         // valueBalance
		t.SaplingSpends = r.counted(384)  // SpendDescription v4: cv anchor nullifier rk zkproof(192) spendAuthSig(64)
		t.SaplingOutputs = r.counted(948) // OutputDescription v4: cv cmu ephemeralKey enc(580) out(80) zkproof(192)
	}
	if t.Version >= 2 {
		// JSDescription: 8+8+32+2*32+2*32+32+32+2*32 + proof + 2*601; proof is PHGR13 (296) unless
		// fOverwintered && version >= 4 (Groth16, 192): transaction.h:94 (1698 : 1802) and :202.
		jsSize := 1802
		if t.Version >= 4 {
			jsSize = 1698
		}
		t.JoinSplits = r.counted(jsSize)
		if t.JoinSplits > 0 {
			r.skip(32 + 64) // joinSplitPubKey, joinSplitSig
		}
	}
	if t.Version == 4 && t.SaplingSpends+t.SaplingOutputs > 0 {
		r.skip(64) // bindingSig
	}
	if r.err != nil {
		return nil, r.err
	}
	t.Raw = r.b[start:r.off:r.off]
	t.txid = sha256d(t.Raw)
	return t, nil
}

func readTransparent(r *reader) ([]TxIn, []TxOut) {
	nin := r.compactSize()
	if r.err != nil || nin > uint64(r.left())/41 {
		r.fail(ErrTruncated)
		return nil, nil
	}
	ins := make([]TxIn, nin)
	for i := range ins {
		copy(ins[i].PrevHash[:], r.bytes(32))
		ins[i].PrevIndex = r.u32()
		ins[i].ScriptSig = r.varBytes()
		ins[i].Sequence = r.u32()
	}
	nout := r.compactSize()
	if r.err != nil || nout > uint64(r.left())/9 {
		r.fail(ErrTruncated)
		return nil, nil
	}
	outs := make([]TxOut, nout)
	for i := range outs {
		outs[i].Value = int64(r.u64())
		outs[i].ScriptPubKey = r.varBytes()
	}
	return ins, outs
}

// ZcashParent is what consensus needs from a Zcash-family AuxPoW parent.
type ZcashParent struct {
	Header       *ZcashHeader
	HeaderHash   [32]byte // sha256d of the full header: the parent PoW hash and registry identity
	Input        []byte   // Equihash input: header[0:108]
	Nonce        [32]byte
	Solution     []byte
	Coinbase     *ZcashTx
	CoinbaseTxID [32]byte
	ScriptSig    []byte // coinbase input script, where the merged-mining commitment is searched
}

// ParseZcashParent parses a parent header and its coinbase, and checks that the coinbase (merkle index 0)
// hashed up branch equals the header's merkle root. It does not verify the Equihash solution (VerifyPoW),
// because (n, k, personalization) depend on the parent chain.
func ParseZcashParent(header, coinbase []byte, branch [][32]byte) (*ZcashParent, error) {
	h, err := ParseZcashHeader(header)
	if err != nil {
		return nil, fmt.Errorf("parent header: %w", err)
	}
	cb, err := ParseZcashTx(coinbase)
	if err != nil {
		return nil, fmt.Errorf("parent coinbase: %w", err)
	}
	if !cb.IsCoinbase() {
		return nil, ErrNotCoinbase
	}
	id := cb.TxID()
	if MerkleBranchRoot(id, branch, 0) != h.MerkleRoot {
		return nil, ErrMerkleMismatch
	}
	return &ZcashParent{
		Header: h, HeaderHash: h.Hash(), Input: h.EquihashInput(), Nonce: h.Nonce, Solution: h.Solution,
		Coinbase: cb, CoinbaseTxID: id, ScriptSig: cb.Inputs[0].ScriptSig,
	}, nil
}

// VerifyPoW checks the parent's Equihash solution.
func (p *ZcashParent) VerifyPoW(n, k int, personal [8]byte) error {
	return Verify(n, k, personal, p.Input, p.Nonce, p.Solution)
}

// MerkleBranchRoot hashes leaf up a Bitcoin-style merkle branch (sha256d of left||right) at position index.
func MerkleBranchRoot(leaf [32]byte, branch [][32]byte, index uint32) [32]byte {
	h := leaf
	var buf [64]byte
	for _, s := range branch {
		if index&1 == 1 {
			copy(buf[:32], s[:])
			copy(buf[32:], h[:])
		} else {
			copy(buf[:32], h[:])
			copy(buf[32:], s[:])
		}
		h = sha256d(buf[:])
		index >>= 1
	}
	return h
}

// MerkleBranch returns the branch for leaf index in a Bitcoin-style merkle tree (odd levels duplicate the
// last hash) and the root. Used by tools and tests to build the coinbase branch from a block's txids.
func MerkleBranch(leaves [][32]byte, index int) (branch [][32]byte, root [32]byte) {
	if len(leaves) == 0 {
		return nil, root
	}
	level := append([][32]byte(nil), leaves...)
	var buf [64]byte
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		branch = append(branch, level[index^1])
		next := make([][32]byte, len(level)/2)
		for i := range next {
			copy(buf[:32], level[2*i][:])
			copy(buf[32:], level[2*i+1][:])
			next[i] = sha256d(buf[:])
		}
		level = next
		index /= 2
	}
	return branch, level[0]
}

func sha256d(b []byte) [32]byte {
	a := sha256.Sum256(b)
	return sha256.Sum256(a[:])
}

// reader is a bounds-checked little-endian cursor; the first error sticks and later reads return zeros.
type reader struct {
	b   []byte
	off int
	err error
}

func (r *reader) left() int { return len(r.b) - r.off }

func (r *reader) fail(err error) {
	if r.err == nil {
		r.err = err
	}
}

func (r *reader) bytes(n int) []byte {
	if r.err != nil || n < 0 || n > r.left() {
		r.fail(ErrTruncated)
		return make([]byte, max(n, 0))
	}
	s := r.b[r.off : r.off+n : r.off+n]
	r.off += n
	return s
}

func (r *reader) skip(n int) { r.bytes(n) }

func (r *reader) u8() byte    { return r.bytes(1)[0] }
func (r *reader) u32() uint32 { return binary.LittleEndian.Uint32(r.bytes(4)) }
func (r *reader) u64() uint64 { return binary.LittleEndian.Uint64(r.bytes(8)) }

// compactSize reads a canonical Bitcoin compactSize no larger than zcashd's MAX_SIZE.
func (r *reader) compactSize() uint64 {
	c := r.u8()
	var v uint64
	switch {
	case c < 0xfd:
		return uint64(c)
	case c == 0xfd:
		v = uint64(binary.LittleEndian.Uint16(r.bytes(2)))
		if r.err == nil && v < 0xfd {
			r.fail(ErrNonCanonical)
		}
	case c == 0xfe:
		v = uint64(r.u32())
		if r.err == nil && v <= 0xffff {
			r.fail(ErrNonCanonical)
		}
	default:
		v = r.u64()
		if r.err == nil && v <= 0xffffffff {
			r.fail(ErrNonCanonical)
		}
	}
	if r.err == nil && v > maxCompactSize {
		r.fail(fmt.Errorf("zcashparent: compactSize %d too large", v))
	}
	if r.err != nil {
		return 0
	}
	return v
}

func (r *reader) varBytes() []byte {
	n := r.compactSize()
	if r.err != nil {
		return nil
	}
	if n > uint64(r.left()) {
		r.fail(ErrTruncated)
		return nil
	}
	return bytes.Clone(r.bytes(int(n)))
}

// counted reads a compactSize count of fixed-size elements and skips them, returning the count.
func (r *reader) counted(size int) int {
	n := r.compactSize()
	if r.err != nil {
		return 0
	}
	if n > uint64(r.left()/size) {
		r.fail(ErrTruncated)
		return 0
	}
	r.skip(int(n) * size)
	return int(n)
}
