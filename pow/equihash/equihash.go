// Package equihash verifies Equihash proofs of work (Biryukov–Khovratovich, as specified in the Zcash
// protocol specification §7.6.1 "Equihash" and implemented by zcashd's verifier, the Rust crate
// zcash/librustzcash components/equihash, src/verify.rs and src/verify/tree.rs at commit
// 7eab1015eacc0be69afa45f3abbb6063ec79b42a), and parses Zcash-family parent blocks for merged mining
// (zcashparent.go). Pure Go, no cgo.
//
// Veinium algos: 5 = equihash200 = Equihash(200,9), 6 = equihash144 = Equihash(144,5).
package equihash

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Errors returned by Verify. The four rule errors mirror librustzcash's verify::Kind (Collision,
// OutOfOrder, DuplicateIdxs, NonZeroRootHash) and are reported in the same order: the tree is checked in
// post-order and each merge checks collision, then order, then distinctness.
var (
	ErrInvalidParams = errors.New("equihash: invalid parameters")
	ErrSolutionSize  = errors.New("equihash: wrong solution size")
	ErrCollision     = errors.New("equihash: invalid collision length between StepRows")
	ErrOutOfOrder    = errors.New("equihash: index tree incorrectly ordered")
	ErrDuplicateIdx  = errors.New("equihash: duplicate indices")
	ErrNonZeroRoot   = errors.New("equihash: root hash of tree is non-zero")
)

// Personalizations: the first 8 bytes of the 16-byte BLAKE2b personalization; the last 8 are le32(n) || le32(k).
// Each value was read from the coin's official node source (repo @ commit, file:line):
var (
	// Zcash: zcash/zcash @ 558f686599586f55def3db86955d74d3be44605e src/crypto/equihash.cpp:163
	//   memcpy(personalization, "ZcashPoW", 8);
	// and the consensus verifier librustzcash @ 7eab1015eacc0be69afa45f3abbb6063ec79b42a
	//   components/equihash/src/verify.rs:150  Vec::from("ZcashPoW")
	PersonalZcash = [8]byte{'Z', 'c', 'a', 's', 'h', 'P', 'o', 'W'}

	// Horizen: HorizenOfficial/zen @ 3a9268b376ac2098848939b658f161e13e35c7f6 src/crypto/equihash.cpp:39
	//   memcpy(personalization, "ZcashPoW", 8);
	// NOTE: the Horizen mainchain stopped in July 2025 (ZEN migrated to an ERC-20 on Base; the repo is archived),
	// so it cannot be a live parent. Its header has hashScTxsCommitment in the commitments slot
	// (src/primitives/block.h:53) and its transaction format (sidechain v-4 txs) is NOT parsed by zcashparent.go.
	PersonalHorizen = PersonalZcash

	// BitcoinZ: btcz/bitcoinz @ a25305eec6cd18d4f5b61f67c655743503093b1f src/crypto/equihash.cpp:36-39
	//   if(N==144 && K==5) memcpy(personalization, "BitcoinZ", 8); else memcpy(personalization, "ZcashPoW", 8);
	// (n,k) chosen from the solution size, src/pow.cpp:110-116 (100 bytes -> 144,5).
	PersonalBitcoinZ = [8]byte{'B', 'i', 't', 'c', 'o', 'i', 'n', 'Z'}

	// Gemlink (ex-SnowGem): gemlink/gemlink @ 6f5780602989ff78a54c0b3081752cce3430c496
	//   src/consensus/params.h:57  static const EHparameters eh144_5 = {144, 5, 100, "sngemPoW"};
	//   src/crypto/equihash.cpp:163-164  if (N == 144 && K == 5) memcpy(personalization, "sngemPoW", 8);
	// used by CheckEquihashSolution, src/pow.cpp:204-227 (epoch 2 = 144,5 after nTime 1530187171).
	PersonalGemlink = [8]byte{'s', 'n', 'g', 'e', 'm', 'P', 'o', 'W'}

	// LitecoinZ: litecoinz-core/litecoinz @ 9d375679009f60e7e443fd50b305f35f9fd3c14c src/crypto/equihash.cpp:43
	//   memcpy(personalization, "ZcashPoW", 8);   (unconditional; 144,5 since height 95000,
	//   src/chainparams.cpp:122,130). Confirmed on real LTZ blocks in the tests.
	PersonalLitecoinZ = PersonalZcash
)

// Params are validated (n, k) Equihash parameters.
type Params struct{ N, K int }

// NewParams validates (n, k) with librustzcash's rules (params.rs: n % 8 == 0, k >= 3, k < n,
// n % (k+1) == 0) plus the bounds its minimal-encoding code asserts (8 <= n/(k+1), n/(k+1)+1 <= 25,
// minimal.rs:65-66 and :147) and k <= 12 so a solution has at most 4096 indices.
func NewParams(n, k int) (Params, error) {
	if n <= 0 || n > 512 || n%8 != 0 || k < 3 || k >= n || k > 12 || n%(k+1) != 0 {
		return Params{}, fmt.Errorf("%w: (%d,%d)", ErrInvalidParams, n, k)
	}
	if cb := n / (k + 1); cb < 8 || cb+1 > 25 {
		return Params{}, fmt.Errorf("%w: (%d,%d) collision length %d", ErrInvalidParams, n, k, cb)
	}
	return Params{N: n, K: k}, nil
}

// CollisionBitLength is n/(k+1).
func (p Params) CollisionBitLength() int { return p.N / (p.K + 1) }

// CollisionByteLength is ceil(n/(k+1) / 8).
func (p Params) CollisionByteLength() int { return (p.CollisionBitLength() + 7) / 8 }

// SolutionIndices is 2^k.
func (p Params) SolutionIndices() int { return 1 << p.K }

// SolutionSize is the minimal encoding length: 2^k * (n/(k+1)+1) / 8 bytes (1344 for 200,9; 100 for 144,5).
func (p Params) SolutionSize() int { return p.SolutionIndices() * (p.CollisionBitLength() + 1) / 8 }

// IndicesPerHashOutput is 512/n: how many n-bit leaves one BLAKE2b output yields.
func (p Params) IndicesPerHashOutput() int { return 512 / p.N }

// HashOutput is the BLAKE2b digest length (512/n)*n/8.
func (p Params) HashOutput() int { return p.IndicesPerHashOutput() * p.N / 8 }

// hashLength is the expanded row length (k+1) * collisionByteLength.
func (p Params) hashLength() int { return (p.K + 1) * p.CollisionByteLength() }

// SolutionSize returns the minimal solution size for (n, k), or 0 if the parameters are invalid.
func SolutionSize(n, k int) int {
	p, err := NewParams(n, k)
	if err != nil {
		return 0
	}
	return p.SolutionSize()
}

// expandArray is librustzcash minimal.rs expand_array: it splits vin into bitLen-bit big-endian elements and
// writes each right-aligned into (ceil(bitLen/8) + bytePad) bytes.
func expandArray(vin []byte, bitLen, bytePad int) []byte {
	outWidth := (bitLen+7)/8 + bytePad
	out := make([]byte, 8*outWidth*len(vin)/bitLen)
	mask := uint32(1)<<uint(bitLen) - 1
	accBits, acc, j := 0, uint32(0), 0
	for _, b := range vin {
		acc = acc<<8 | uint32(b)
		accBits += 8
		if accBits >= bitLen {
			accBits -= bitLen
			for x := bytePad; x < outWidth; x++ {
				out[j+x] = byte(acc >> uint(accBits+8*(outWidth-x-1)) & (mask >> uint(8*(outWidth-x-1)) & 0xff))
			}
			j += outWidth
		}
	}
	return out
}

// compressArray is the inverse of expandArray (zcashd CompressArray).
func compressArray(vin []byte, outLen, bitLen, bytePad int) []byte {
	inWidth := (bitLen+7)/8 + bytePad
	out := make([]byte, outLen)
	mask := uint32(1)<<uint(bitLen) - 1
	accBits, acc, j := 0, uint32(0), 0
	for i := 0; i < outLen; i++ {
		if accBits < 8 {
			acc <<= uint(bitLen)
			for x := bytePad; x < inWidth; x++ {
				acc |= (uint32(vin[j+x]) & (mask >> uint(8*(inWidth-x-1)) & 0xff)) << uint(8*(inWidth-x-1))
			}
			j += inWidth
			accBits += bitLen
		}
		accBits -= 8
		out[i] = byte(acc >> uint(accBits))
	}
	return out
}

// DecodeSolution returns the 2^k indices of a minimally encoded solution (each n/(k+1)+1 bits, big-endian).
func DecodeSolution(n, k int, solution []byte) ([]uint32, error) {
	p, err := NewParams(n, k)
	if err != nil {
		return nil, err
	}
	return p.decode(solution)
}

func (p Params) decode(solution []byte) ([]uint32, error) {
	if len(solution) != p.SolutionSize() {
		return nil, fmt.Errorf("%w: %d bytes, want %d for (%d,%d)", ErrSolutionSize, len(solution), p.SolutionSize(), p.N, p.K)
	}
	bitLen := p.CollisionBitLength() + 1
	exp := expandArray(solution, bitLen, 4-(bitLen+7)/8)
	idx := make([]uint32, len(exp)/4)
	for i := range idx {
		idx[i] = binary.BigEndian.Uint32(exp[4*i:])
	}
	return idx, nil
}

// EncodeSolution is the minimal encoding of 2^k indices (for tools and tests; inverse of DecodeSolution).
func EncodeSolution(n, k int, indices []uint32) ([]byte, error) {
	p, err := NewParams(n, k)
	if err != nil {
		return nil, err
	}
	if len(indices) != p.SolutionIndices() {
		return nil, fmt.Errorf("%w: %d indices, want %d", ErrSolutionSize, len(indices), p.SolutionIndices())
	}
	bitLen := p.CollisionBitLength() + 1
	buf := make([]byte, 4*len(indices))
	for i, v := range indices {
		if v>>uint(bitLen) != 0 {
			return nil, fmt.Errorf("equihash: index %d does not fit in %d bits", v, bitLen)
		}
		binary.BigEndian.PutUint32(buf[4*i:], v)
	}
	return compressArray(buf, p.SolutionSize(), bitLen, 4-(bitLen+7)/8), nil
}

// Verify checks an Equihash(n,k) solution for input || nonce.
//
// BLAKE2b is initialised with digest length (512/n)*n/8 and personalization personal || le32(n) || le32(k),
// absorbs input || nonce (for a Zcash-family block: the 108-byte header prefix and the 32-byte nNonce), and
// leaf i is bytes [(i mod 512/n)*n/8, +n/8) of BLAKE2b(... || le32(i / (512/n))). The solution must be exactly
// SolutionSize bytes; the 2^k indices form a binary tree where at level r each pair of sibling subtrees must
// collide on the r-th n/(k+1)-bit chunk of their XORs, the left subtree's first index must be lower than the
// right's (ties fall through to the duplicate check), all indices must be distinct, and the XOR of all 2^k
// leaves must be zero.
func Verify(n, k int, personal [8]byte, input []byte, nonce [32]byte, solution []byte) error {
	p, err := NewParams(n, k)
	if err != nil {
		return err
	}
	indices, err := p.decode(solution)
	if err != nil {
		return err
	}
	return p.verifyIndices(personal, input, nonce[:], indices)
}

func (p Params) baseState(personal [8]byte, input, nonce []byte) blake2b {
	var pers [16]byte
	copy(pers[:8], personal[:])
	binary.LittleEndian.PutUint32(pers[8:], uint32(p.N))
	binary.LittleEndian.PutUint32(pers[12:], uint32(p.K))
	st := newBlake2b(p.HashOutput(), &pers)
	st.write(input)
	st.write(nonce)
	return st
}

func (p Params) verifyIndices(personal [8]byte, input, nonce []byte, indices []uint32) error {
	if len(indices) != p.SolutionIndices() {
		return ErrInvalidParams
	}
	base := p.baseState(personal, input, nonce)
	v := verifier{p: p, base: &base, indices: indices, cb: p.CollisionByteLength(), cache: map[uint32][]byte{}}
	// With every index distinct, the per-merge duplicate check can be skipped (librustzcash tree.rs does the same).
	v.allDistinct = true
	seen := make(map[uint32]struct{}, len(indices))
	for _, i := range indices {
		if _, dup := seen[i]; dup {
			v.allDistinct = false
			break
		}
		seen[i] = struct{}{}
	}
	root, err := v.node(0, len(indices))
	if err != nil {
		return err
	}
	// Hashes were trimmed at every level, so the root holds one collision's worth of bytes.
	for _, b := range root[:v.cb] {
		if b != 0 {
			return ErrNonZeroRoot
		}
	}
	return nil
}

type verifier struct {
	p           Params
	base        *blake2b
	indices     []uint32
	cb          int
	allDistinct bool
	cache       map[uint32][]byte // BLAKE2b output per hash block (512/n leaves share one)
}

// leaf returns the expanded row of index i: (k+1) chunks of n/(k+1) bits, each right-aligned in cb bytes.
func (v *verifier) leaf(i uint32) []byte {
	per := uint32(v.p.IndicesPerHashOutput())
	g := i / per
	h, ok := v.cache[g]
	if !ok {
		st := *v.base
		var le [4]byte
		binary.LittleEndian.PutUint32(le[:], g)
		st.write(le[:])
		h = st.sum(nil)
		v.cache[g] = h
	}
	leafBytes := v.p.N / 8
	start := int(i%per) * leafBytes
	return expandArray(h[start:start+leafBytes], v.p.CollisionBitLength(), 0)
}

// node validates the subtree indices[lo:hi] (post-order, same check order as librustzcash) and returns its row.
func (v *verifier) node(lo, hi int) ([]byte, error) {
	if hi-lo == 1 {
		return v.leaf(v.indices[lo]), nil
	}
	mid := (lo + hi) / 2
	a, err := v.node(lo, mid)
	if err != nil {
		return nil, err
	}
	b, err := v.node(mid, hi)
	if err != nil {
		return nil, err
	}
	for i := 0; i < v.cb; i++ {
		if a[i] != b[i] {
			return nil, ErrCollision
		}
	}
	if v.indices[mid] < v.indices[lo] {
		return nil, ErrOutOfOrder
	}
	if !v.allDistinct {
		for _, x := range v.indices[lo:mid] {
			for _, y := range v.indices[mid:hi] {
				if x == y {
					return nil, ErrDuplicateIdx
				}
			}
		}
	}
	out := a[v.cb:]
	for i := range out {
		out[i] ^= b[v.cb+i]
	}
	return out, nil
}
