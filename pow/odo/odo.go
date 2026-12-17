// Package odo implements Odocrypt, DigiByte's FPGA-oriented proof of work (since block 9,112,320, 2019-07-22),
// as a pure-Go transcription of DigiByte-Core/digibyte src/crypto/odocrypt.{h,cpp}, hashodo.h and the XKCP
// KeccakP-800 reference code it uses (src/crypto/KeccakP-800-reference.cpp).
//
//	OdoHash(header80, key):
//	  state[0..100) = header80 | 0x01 | zeros       (KeccakP-800 state size)
//	  state[0..80)  = OdoCrypt(key).Encrypt(state[0..80))
//	  KeccakP800_Permute_12rounds(state)              (the LAST 12 of the 22 Keccak-f[800] rounds)
//	  hash          = state[0..32)                   (compared as a little-endian uint256)
//
//	key = nTime - nTime % 864000                    (DigiByte mainnet nOdoShapechangeInterval = 10 days; nTime is
//	                                                 the header's own timestamp, CBlockHeader::GetPoWAlgoHash)
//
// OdoCrypt(key) is an 84-round 640-bit block cipher whose s-boxes, p-boxes, rotations and round keys are drawn from
// a key-seeded LCG; building one costs ~25k RNG steps, so ciphers are cached per key (a few keys are live at once).
// Original vein code (MIT); the algorithm and constants are DigiByte's (MIT).
package odo

import (
	"encoding/binary"
	"math/bits"
	"sync"
)

// ShapechangeInterval is DigiByte mainnet's nOdoShapechangeInterval (10 days, seconds).
const ShapechangeInterval = 10 * 24 * 60 * 60

// Key returns the Odocrypt key of a DigiByte mainnet header with timestamp t.
func Key(t uint32) uint32 { return t - t%ShapechangeInterval }

const (
	digestSize     = 80
	rounds         = 84
	smallSboxWidth = 6
	largeSboxWidth = 10
	pboxSubrounds  = 6
	pboxM          = 3
	rotationCount  = 6
	wordBits       = 64
	stateSize      = 8 * digestSize / wordBits                          // 10
	smallSboxCount = 8 * digestSize / (smallSboxWidth + largeSboxWidth) // 40
	largeSboxCount = stateSize                                          // 10
	keccakStateLen = 100                                                // KeccakP800_stateSizeInBytes
)

type pbox struct {
	mask     [pboxSubrounds][stateSize / 2]uint64
	rotation [pboxSubrounds - 1][stateSize / 2]int
}

// Cipher is an OdoCrypt instance for one key.
type Cipher struct {
	sbox1     [smallSboxCount][1 << smallSboxWidth]uint8
	sbox2     [largeSboxCount][1 << largeSboxWidth]uint16
	perm      [2]pbox
	rotations [rotationCount]int
	roundKey  [rounds]uint16
}

// odoRandom is DigiByte's OdoRandom: an LCG (Knuth's MMIX constants) that yields the 1st, 3rd, 6th, 10th, ...
// outputs of the standard sequence so that every seed gives a distinct sequence.
type odoRandom struct{ current, multiplicand, addend uint64 }

const (
	lcgMul = 6364136223846793005
	lcgAdd = 1442695040888963407
)

func (r *odoRandom) nextInt() uint32 {
	r.addend += r.multiplicand * lcgAdd
	r.multiplicand *= lcgMul
	r.current = r.current*r.multiplicand + r.addend
	return uint32(r.current >> 32)
}

func (r *odoRandom) nextLong() uint64 {
	hi := uint64(r.nextInt())
	return hi<<32 | uint64(r.nextInt())
}

func (r *odoRandom) next(n int) int { return int((uint64(r.nextInt()) * uint64(n)) >> 32) }

// New builds the OdoCrypt cipher of key.
func New(key uint32) *Cipher {
	c := &Cipher{}
	r := &odoRandom{current: uint64(key), multiplicand: 1}
	for i := range c.sbox1 {
		s := &c.sbox1[i]
		for j := range s {
			s[j] = uint8(j)
		}
		for j := 1; j < len(s); j++ {
			k := r.next(j + 1)
			s[j], s[k] = s[k], s[j]
		}
	}
	for i := range c.sbox2 {
		s := &c.sbox2[i]
		for j := range s {
			s[j] = uint16(j)
		}
		for j := 1; j < len(s); j++ {
			k := r.next(j + 1)
			s[j], s[k] = s[k], s[j]
		}
	}
	for i := range c.perm {
		p := &c.perm[i]
		for j := 0; j < pboxSubrounds; j++ {
			for k := 0; k < stateSize/2; k++ {
				p.mask[j][k] = r.nextLong()
			}
		}
		for j := 0; j < pboxSubrounds-1; j++ {
			for k := 0; k < stateSize/2; k++ {
				p.rotation[j][k] = r.next(63) + 1
			}
		}
	}
	// Rotations: distinct, non-zero, odd sum.
	var bitsPerm [wordBits - 1]int
	for j := range bitsPerm {
		bitsPerm[j] = j
	}
	for j := 1; j < len(bitsPerm); j++ {
		k := r.next(j + 1)
		bitsPerm[j], bitsPerm[k] = bitsPerm[k], bitsPerm[j]
	}
	sum := 0
	for j := 0; j < rotationCount-1; j++ {
		c.rotations[j] = bitsPerm[j] + 1
		sum += c.rotations[j]
	}
	for j := rotationCount - 1; ; j++ {
		if (bitsPerm[j]+1+sum)%2 != 0 {
			c.rotations[rotationCount-1] = bitsPerm[j] + 1
			break
		}
	}
	for i := range c.roundKey {
		c.roundKey[i] = uint16(r.next(1 << stateSize))
	}
	return c
}

func rot(x uint64, r int) uint64 { return bits.RotateLeft64(x, r) }

// Encrypt encrypts the first 80 bytes of plain into cipher (which may alias plain).
func (c *Cipher) Encrypt(cipher, plain []byte) {
	var st [stateSize]uint64
	for i := range st {
		st[i] = binary.LittleEndian.Uint64(plain[8*i:])
	}
	preMix(&st)
	for r := 0; r < rounds; r++ {
		applyPbox(&st, &c.perm[0])
		c.applySboxes(&st)
		applyPbox(&st, &c.perm[1])
		applyRotations(&st, &c.rotations)
		applyRoundKey(&st, c.roundKey[r])
	}
	for i := range st {
		binary.LittleEndian.PutUint64(cipher[8*i:], st[i])
	}
}

// Decrypt is the inverse of Encrypt (used by tests to prove Encrypt is a permutation).
func (c *Cipher) Decrypt(plain, cipher []byte) {
	var inv1 [smallSboxCount][1 << smallSboxWidth]uint8
	var inv2 [largeSboxCount][1 << largeSboxWidth]uint16
	for i := range c.sbox1 {
		for j, v := range c.sbox1[i] {
			inv1[i][v] = uint8(j)
		}
	}
	for i := range c.sbox2 {
		for j, v := range c.sbox2[i] {
			inv2[i][v] = uint16(j)
		}
	}
	inv := &Cipher{sbox1: inv1, sbox2: inv2}
	var st [stateSize]uint64
	for i := range st {
		st[i] = binary.LittleEndian.Uint64(cipher[8*i:])
	}
	for r := rounds - 1; r >= 0; r-- {
		applyRoundKey(&st, c.roundKey[r])
		for i := 0; i < stateSize*wordBits-1; i++ {
			applyRotations(&st, &c.rotations)
		}
		applyInvPbox(&st, &c.perm[1])
		inv.applySboxes(&st)
		applyInvPbox(&st, &c.perm[0])
	}
	preMix(&st)
	for i := range st {
		binary.LittleEndian.PutUint64(plain[8*i:], st[i])
	}
}

func preMix(st *[stateSize]uint64) {
	var total uint64
	for _, w := range st {
		total ^= w
	}
	total ^= total >> 32
	for i := range st {
		st[i] ^= total
	}
}

func (c *Cipher) applySboxes(st *[stateSize]uint64) {
	const mask1 = 1<<smallSboxWidth - 1
	const mask2 = 1<<largeSboxWidth - 1
	small := 0
	for i := 0; i < stateSize; i++ {
		var next uint64
		pos := 0
		for j := 0; j < smallSboxCount/stateSize; j++ {
			next |= uint64(c.sbox1[small][(st[i]>>pos)&mask1]) << pos
			pos += smallSboxWidth
			next |= uint64(c.sbox2[i][(st[i]>>pos)&mask2]) << pos
			pos += largeSboxWidth
			small++
		}
		st[i] = next
	}
}

func applyMaskedSwaps(st *[stateSize]uint64, mask *[stateSize / 2]uint64) {
	for i := 0; i < stateSize/2; i++ {
		swp := mask[i] & (st[2*i] ^ st[2*i+1])
		st[2*i] ^= swp
		st[2*i+1] ^= swp
	}
}

func applyWordShuffle(st *[stateSize]uint64, m int) {
	var next [stateSize]uint64
	for i := 0; i < stateSize; i++ {
		next[m*i%stateSize] = st[i]
	}
	*st = next
}

func applyPboxRotations(st *[stateSize]uint64, rotation *[stateSize / 2]int) {
	for i := 0; i < stateSize/2; i++ {
		st[2*i] = rot(st[2*i], rotation[i])
	}
}

func applyPbox(st *[stateSize]uint64, p *pbox) {
	for i := 0; i < pboxSubrounds-1; i++ {
		applyMaskedSwaps(st, &p.mask[i])
		applyWordShuffle(st, pboxM)
		applyPboxRotations(st, &p.rotation[i])
	}
	applyMaskedSwaps(st, &p.mask[pboxSubrounds-1])
}

func applyInvPbox(st *[stateSize]uint64, p *pbox) {
	const invPboxM = 7
	applyMaskedSwaps(st, &p.mask[pboxSubrounds-1])
	for i := pboxSubrounds - 2; i >= 0; i-- {
		var inv [stateSize / 2]int
		for j := range inv {
			inv[j] = wordBits - p.rotation[i][j]
		}
		applyPboxRotations(st, &inv)
		applyWordShuffle(st, invPboxM)
		applyMaskedSwaps(st, &p.mask[i])
	}
}

// applyRotations: next = state rotated left by one word, then next[i] ^= rot(state[i], r_j) for every rotation.
func applyRotations(st *[stateSize]uint64, rotations *[rotationCount]int) {
	var next [stateSize]uint64
	for i := 0; i < stateSize; i++ {
		next[i] = st[(i+1)%stateSize]
	}
	for i := 0; i < stateSize; i++ {
		for _, r := range rotations {
			next[i] ^= rot(st[i], r)
		}
	}
	*st = next
}

func applyRoundKey(st *[stateSize]uint64, roundKey uint16) {
	for i := 0; i < stateSize; i++ {
		st[i] ^= uint64(roundKey>>uint(i)) & 1
	}
}

// ---- KeccakP-800 (XKCP reference), last nr of the 22 rounds

var keccakRC = [22]uint32{
	0x00000001, 0x00008082, 0x0000808a, 0x80008000, 0x0000808b, 0x80000001, 0x80008081, 0x00008009,
	0x0000008a, 0x00000088, 0x80008009, 0x8000000a, 0x8000808b, 0x0000008b, 0x00008089, 0x00008003,
	0x00008002, 0x00000080, 0x0000800a, 0x8000000a, 0x80008081, 0x00008080,
}

// rho offsets indexed by lane x+5y (XKCP KeccakRhoOffsets).
var keccakRho = [25]int{0, 1, 30, 28, 27, 4, 12, 6, 23, 20, 3, 10, 11, 25, 7, 9, 13, 15, 21, 8, 18, 2, 29, 24, 14}

// keccakP800 applies rounds 22-nr .. 21 of Keccak-p[800] (XKCP KeccakP800OnWords) to a little-endian lane state.
func keccakP800(a *[25]uint32, nr int) {
	var c, d [5]uint32
	var t [25]uint32
	for r := 22 - nr; r < 22; r++ {
		// theta
		for x := 0; x < 5; x++ {
			c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20]
		}
		for x := 0; x < 5; x++ {
			d[x] = bits.RotateLeft32(c[(x+1)%5], 1) ^ c[(x+4)%5]
		}
		for i := 0; i < 25; i++ {
			a[i] ^= d[i%5]
		}
		// rho
		for i := 0; i < 25; i++ {
			a[i] = bits.RotateLeft32(a[i], keccakRho[i])
		}
		// pi: A[y, 2x+3y] = A[x, y]
		t = *a
		for x := 0; x < 5; x++ {
			for y := 0; y < 5; y++ {
				a[y+5*((2*x+3*y)%5)] = t[x+5*y]
			}
		}
		// chi
		for y := 0; y < 25; y += 5 {
			for x := 0; x < 5; x++ {
				c[x] = a[y+x] ^ (^a[y+(x+1)%5] & a[y+(x+2)%5])
			}
			for x := 0; x < 5; x++ {
				a[y+x] = c[x]
			}
		}
		// iota
		a[0] ^= keccakRC[r]
	}
}

// ---- cipher cache

const cacheEntries = 4

var cache = struct {
	sync.Mutex
	keys [cacheEntries]uint32
	c    [cacheEntries]*Cipher
	next int
}{}

// cipherFor returns the (cached) cipher of key. The cache is a tiny ring: live DigiByte headers use one or two keys.
func cipherFor(key uint32) *Cipher {
	cache.Lock()
	for i, c := range cache.c {
		if c != nil && cache.keys[i] == key {
			cache.Unlock()
			return c
		}
	}
	cache.Unlock()
	c := New(key)
	cache.Lock()
	cache.keys[cache.next], cache.c[cache.next] = key, c
	cache.next = (cache.next + 1) % cacheEntries
	cache.Unlock()
	return c
}

// Hash returns DigiByte's HashOdo(data, key) for data of at most 80 bytes (an 80-byte header in practice).
func Hash(data []byte, key uint32) (out [32]byte) {
	if len(data) > digestSize {
		panic("odo: input longer than 80 bytes")
	}
	var buf [keccakStateLen]byte
	copy(buf[:], data)
	buf[len(data)] = 1
	cipherFor(key).Encrypt(buf[:digestSize], buf[:digestSize])
	var a [25]uint32
	for i := range a {
		a[i] = binary.LittleEndian.Uint32(buf[4*i:])
	}
	keccakP800(&a, 12)
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[4*i:], a[i])
	}
	return
}

// HeaderHash is the DigiByte Odocrypt PoW hash of an 80-byte header: Hash(header, Key(nTime)).
func HeaderHash(header []byte) [32]byte {
	return Hash(header, Key(binary.LittleEndian.Uint32(header[68:72])))
}
