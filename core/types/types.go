// Package types is the shared data contract of Veinium (see SPEC.md §2, §3, §9).
// Serialization follows Bitcoin conventions (little-endian, CompactSize varints).
package types

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
)

// Hash is a 32-byte hash in internal (little-endian) byte order.
type Hash [32]byte

// String returns the display form (byte-reversed hex, Bitcoin convention).
func (h Hash) String() string {
	var r [32]byte
	for i := 0; i < 32; i++ {
		r[i] = h[31-i]
	}
	return hex.EncodeToString(r[:])
}

// HashFromString parses a display-form (byte-reversed) hex hash.
func HashFromString(s string) (Hash, error) {
	var h Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return h, errors.New("bad hash")
	}
	for i := 0; i < 32; i++ {
		h[i] = b[31-i]
	}
	return h, nil
}

func (h Hash) IsZero() bool { return h == Hash{} }

// DoubleSHA256 = sha256(sha256(b)).
func DoubleSHA256(b []byte) Hash {
	a := sha256.Sum256(b)
	return Hash(sha256.Sum256(a[:]))
}

// Header version flags (SPEC §1). The algo registry lives in algos.go.
const (
	VersionAuxPow   = 0x00010000
	versionAlgoMask = 0x0F00
)

// Header is the 80-byte Veinium block header.
type Header struct {
	Version    int32
	PrevBlock  Hash
	MerkleRoot Hash
	Time       uint32
	Bits       uint32
	Nonce      uint32
}

func (h *Header) Algo() int      { return int((uint32(h.Version) & versionAlgoMask) >> 8) }
func (h *Header) IsAuxPow() bool { return uint32(h.Version)&VersionAuxPow != 0 }

// SetAlgo stores the algo id in version bits 8..11.
func (h *Header) SetAlgo(a int) {
	h.Version = int32((uint32(h.Version) &^ versionAlgoMask) | (uint32(a)<<8)&versionAlgoMask)
}

// Bytes serializes the header to exactly 80 bytes.
func (h *Header) Bytes() []byte {
	b := make([]byte, 80)
	binary.LittleEndian.PutUint32(b[0:], uint32(h.Version))
	copy(b[4:36], h.PrevBlock[:])
	copy(b[36:68], h.MerkleRoot[:])
	binary.LittleEndian.PutUint32(b[68:], h.Time)
	binary.LittleEndian.PutUint32(b[72:], h.Bits)
	binary.LittleEndian.PutUint32(b[76:], h.Nonce)
	return b
}

// Hash is the block identity: sha256d(header80).
func (h *Header) Hash() Hash { return DoubleSHA256(h.Bytes()) }

func HeaderFromBytes(b []byte) (Header, error) {
	var h Header
	if len(b) < 80 {
		return h, errors.New("header: short")
	}
	h.Version = int32(binary.LittleEndian.Uint32(b[0:]))
	copy(h.PrevBlock[:], b[4:36])
	copy(h.MerkleRoot[:], b[36:68])
	h.Time = binary.LittleEndian.Uint32(b[68:])
	h.Bits = binary.LittleEndian.Uint32(b[72:])
	h.Nonce = binary.LittleEndian.Uint32(b[76:])
	return h, nil
}

// OutPoint references a transaction output.
type OutPoint struct {
	TxID  Hash
	Index uint32
}

func (o OutPoint) IsNull() bool { return o.TxID.IsZero() && o.Index == 0xFFFFFFFF }

type TxIn struct {
	Prev      OutPoint
	ScriptSig []byte
	Sequence  uint32
}

type TxOut struct {
	Value        int64 // satoshis (1 VNM = 1e8)
	ScriptPubKey []byte
}

type Tx struct {
	Version  int32
	Inputs   []TxIn
	Outputs  []TxOut
	LockTime uint32
}

func (t *Tx) IsCoinbase() bool { return len(t.Inputs) == 1 && t.Inputs[0].Prev.IsNull() }

func (t *Tx) Bytes() []byte {
	var w bytes.Buffer
	t.Serialize(&w)
	return w.Bytes()
}

func (t *Tx) TxID() Hash { return DoubleSHA256(t.Bytes()) }

func (t *Tx) Serialize(w io.Writer) {
	writeU32(w, uint32(t.Version))
	WriteVarInt(w, uint64(len(t.Inputs)))
	for _, in := range t.Inputs {
		w.Write(in.Prev.TxID[:])
		writeU32(w, in.Prev.Index)
		WriteVarBytes(w, in.ScriptSig)
		writeU32(w, in.Sequence)
	}
	WriteVarInt(w, uint64(len(t.Outputs)))
	for _, o := range t.Outputs {
		writeU64(w, uint64(o.Value))
		WriteVarBytes(w, o.ScriptPubKey)
	}
	writeU32(w, t.LockTime)
}

const maxItems = 1 << 20

// capHint bounds the initial allocation for an untrusted element count.
func capHint(n uint64) int {
	if n > 256 {
		return 256
	}
	return int(n)
}

func DeserializeTx(r io.Reader) (*Tx, error) {
	t := &Tx{}
	v, err := readU32(r)
	if err != nil {
		return nil, err
	}
	t.Version = int32(v)
	n, err := ReadVarInt(r)
	if err != nil || n > maxItems {
		return nil, errors.New("tx: bad input count")
	}
	t.Inputs = make([]TxIn, 0, capHint(n))
	for i := uint64(0); i < n; i++ {
		t.Inputs = append(t.Inputs, TxIn{})
		if _, err := io.ReadFull(r, t.Inputs[i].Prev.TxID[:]); err != nil {
			return nil, err
		}
		if t.Inputs[i].Prev.Index, err = readU32(r); err != nil {
			return nil, err
		}
		if t.Inputs[i].ScriptSig, err = ReadVarBytes(r); err != nil {
			return nil, err
		}
		if t.Inputs[i].Sequence, err = readU32(r); err != nil {
			return nil, err
		}
	}
	n, err = ReadVarInt(r)
	if err != nil || n > maxItems {
		return nil, errors.New("tx: bad output count")
	}
	t.Outputs = make([]TxOut, 0, capHint(n))
	for i := uint64(0); i < n; i++ {
		t.Outputs = append(t.Outputs, TxOut{})
		v, err := readU64(r)
		if err != nil {
			return nil, err
		}
		t.Outputs[i].Value = int64(v)
		if t.Outputs[i].ScriptPubKey, err = ReadVarBytes(r); err != nil {
			return nil, err
		}
	}
	if t.LockTime, err = readU32(r); err != nil {
		return nil, err
	}
	return t, nil
}

// AuxPow is the merged-mining proof (SPEC §3).
type AuxPow struct {
	ParentCoinbase []byte // raw parent coinbase tx
	CoinbaseBranch []Hash
	CoinbaseIndex  uint32
	ChainBranch    []Hash
	ChainIndex     uint32
	ParentHeader   []byte // 80 bytes (sha256d/scrypt) or 124 bytes (kawpow)
	ParentChainTag [8]byte
}

func (a *AuxPow) Serialize(w io.Writer) {
	WriteVarBytes(w, a.ParentCoinbase)
	WriteVarInt(w, uint64(len(a.CoinbaseBranch)))
	for _, h := range a.CoinbaseBranch {
		w.Write(h[:])
	}
	writeU32(w, a.CoinbaseIndex)
	WriteVarInt(w, uint64(len(a.ChainBranch)))
	for _, h := range a.ChainBranch {
		w.Write(h[:])
	}
	writeU32(w, a.ChainIndex)
	WriteVarBytes(w, a.ParentHeader)
	w.Write(a.ParentChainTag[:])
}

func (a *AuxPow) Bytes() []byte {
	var b bytes.Buffer
	a.Serialize(&b)
	return b.Bytes()
}

func DeserializeAuxPow(r io.Reader) (*AuxPow, error) {
	a := &AuxPow{}
	var err error
	if a.ParentCoinbase, err = ReadVarBytes(r); err != nil {
		return nil, err
	}
	n, err := ReadVarInt(r)
	if err != nil || n > 64 {
		return nil, errors.New("auxpow: bad coinbase branch")
	}
	a.CoinbaseBranch = make([]Hash, n)
	for i := range a.CoinbaseBranch {
		if _, err := io.ReadFull(r, a.CoinbaseBranch[i][:]); err != nil {
			return nil, err
		}
	}
	if a.CoinbaseIndex, err = readU32(r); err != nil {
		return nil, err
	}
	n, err = ReadVarInt(r)
	if err != nil || n > 30 {
		return nil, errors.New("auxpow: bad chain branch")
	}
	a.ChainBranch = make([]Hash, n)
	for i := range a.ChainBranch {
		if _, err := io.ReadFull(r, a.ChainBranch[i][:]); err != nil {
			return nil, err
		}
	}
	if a.ChainIndex, err = readU32(r); err != nil {
		return nil, err
	}
	if a.ParentHeader, err = ReadVarBytes(r); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(r, a.ParentChainTag[:]); err != nil {
		return nil, err
	}
	return a, nil
}

// Block = header [+ auxpow if VersionAuxPow] + transactions.
type Block struct {
	Header Header
	AuxPow *AuxPow
	Txs    []*Tx
}

func (b *Block) Hash() Hash { return b.Header.Hash() }

func (b *Block) Serialize(w io.Writer) {
	w.Write(b.Header.Bytes())
	if b.Header.IsAuxPow() {
		if b.AuxPow == nil {
			b.AuxPow = &AuxPow{}
		}
		b.AuxPow.Serialize(w)
	}
	WriteVarInt(w, uint64(len(b.Txs)))
	for _, t := range b.Txs {
		t.Serialize(w)
	}
}

func (b *Block) Bytes() []byte {
	var w bytes.Buffer
	b.Serialize(&w)
	return w.Bytes()
}

func DeserializeBlock(r io.Reader) (*Block, error) {
	hb := make([]byte, 80)
	if _, err := io.ReadFull(r, hb); err != nil {
		return nil, err
	}
	h, _ := HeaderFromBytes(hb)
	b := &Block{Header: h}
	if h.IsAuxPow() {
		a, err := DeserializeAuxPow(r)
		if err != nil {
			return nil, err
		}
		b.AuxPow = a
	}
	n, err := ReadVarInt(r)
	if err != nil || n > maxItems {
		return nil, errors.New("block: bad tx count")
	}
	b.Txs = make([]*Tx, 0, capHint(n))
	for i := uint64(0); i < n; i++ {
		t, err := DeserializeTx(r)
		if err != nil {
			return nil, err
		}
		b.Txs = append(b.Txs, t)
	}
	return b, nil
}

// MerkleRoot computes the Bitcoin merkle root of hashes (last element duplicated on odd levels).
func MerkleRoot(hs []Hash) Hash {
	if len(hs) == 0 {
		return Hash{}
	}
	level := append([]Hash(nil), hs...)
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		next := make([]Hash, len(level)/2)
		for i := range next {
			var buf [64]byte
			copy(buf[:32], level[2*i][:])
			copy(buf[32:], level[2*i+1][:])
			next[i] = DoubleSHA256(buf[:])
		}
		level = next
	}
	return level[0]
}

// MerkleBranchRoot applies a merkle branch to leaf at index (Bitcoin/Namecoin CheckMerkleBranch).
func MerkleBranchRoot(leaf Hash, branch []Hash, index uint32) Hash {
	h := leaf
	for _, b := range branch {
		var buf [64]byte
		if index&1 == 1 {
			copy(buf[:32], b[:])
			copy(buf[32:], h[:])
		} else {
			copy(buf[:32], h[:])
			copy(buf[32:], b[:])
		}
		h = DoubleSHA256(buf[:])
		index >>= 1
	}
	return h
}

// TxMerkleRoot of a block's transactions.
func (b *Block) TxMerkleRoot() Hash {
	hs := make([]Hash, len(b.Txs))
	for i, t := range b.Txs {
		hs[i] = t.TxID()
	}
	return MerkleRoot(hs)
}

// ---- varint / helpers

func WriteVarInt(w io.Writer, v uint64) {
	switch {
	case v < 0xfd:
		w.Write([]byte{byte(v)})
	case v <= 0xffff:
		b := []byte{0xfd, 0, 0}
		binary.LittleEndian.PutUint16(b[1:], uint16(v))
		w.Write(b)
	case v <= 0xffffffff:
		b := []byte{0xfe, 0, 0, 0, 0}
		binary.LittleEndian.PutUint32(b[1:], uint32(v))
		w.Write(b)
	default:
		b := make([]byte, 9)
		b[0] = 0xff
		binary.LittleEndian.PutUint64(b[1:], v)
		w.Write(b)
	}
}

func ReadVarInt(r io.Reader) (uint64, error) {
	var p [1]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return 0, err
	}
	switch p[0] {
	case 0xfd:
		var b [2]byte
		_, err := io.ReadFull(r, b[:])
		return uint64(binary.LittleEndian.Uint16(b[:])), err
	case 0xfe:
		var b [4]byte
		_, err := io.ReadFull(r, b[:])
		return uint64(binary.LittleEndian.Uint32(b[:])), err
	case 0xff:
		var b [8]byte
		_, err := io.ReadFull(r, b[:])
		return binary.LittleEndian.Uint64(b[:]), err
	}
	return uint64(p[0]), nil
}

const maxVarBytes = 32 << 20

func WriteVarBytes(w io.Writer, b []byte) {
	WriteVarInt(w, uint64(len(b)))
	w.Write(b)
}

func ReadVarBytes(r io.Reader) ([]byte, error) {
	n, err := ReadVarInt(r)
	if err != nil {
		return nil, err
	}
	if n > maxVarBytes {
		return nil, errors.New("varbytes too long")
	}
	const chunk = 64 << 10
	if n <= chunk {
		// Small field (every script): allocate exactly n. A fixed 64 KiB buffer per call turned a 2 MB block of
		// ~50,000 minimal inputs into ~3 GB of allocations.
		out := make([]byte, n)
		if _, err := io.ReadFull(r, out); err != nil {
			return nil, err
		}
		return out, nil
	}
	// Large field: read in chunks, never allocating more than what the peer actually sent (untrusted length prefix).
	var out []byte
	buf := make([]byte, chunk)
	for rem := n; rem > 0; {
		k := uint64(len(buf))
		if rem < k {
			k = rem
		}
		if _, err := io.ReadFull(r, buf[:k]); err != nil {
			return nil, err
		}
		out = append(out, buf[:k]...)
		rem -= k
	}
	if out == nil {
		out = []byte{}
	}
	return out, nil
}

func writeU32(w io.Writer, v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	w.Write(b[:])
}

func writeU64(w io.Writer, v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	w.Write(b[:])
}

func readU32(r io.Reader) (uint32, error) {
	var b [4]byte
	_, err := io.ReadFull(r, b[:])
	return binary.LittleEndian.Uint32(b[:]), err
}

func readU64(r io.Reader) (uint64, error) {
	var b [8]byte
	_, err := io.ReadFull(r, b[:])
	return binary.LittleEndian.Uint64(b[:]), err
}
