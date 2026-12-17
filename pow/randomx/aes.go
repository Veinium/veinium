// Soft AES single rounds (x86 AESENC / AESDEC semantics) and the RandomX AES generators/hash.
// Ported from git.gammaspectra.live/P2Pool/go-randomx internal/aes (BSD-3-Clause, see LICENSE.go-randomx);
// table generation derived from Go's crypto/aes (BSD-3-Clause, The Go Authors, see LICENSE.golang).

package randomx

import (
	"encoding/binary"
	"math/bits"
)

var aesTe, aesTd [4][256]uint32

func init() {
	// FIPS-197 S-box and inverse S-box.
	var sbox, isbox [256]byte
	var p, q uint8 = 1, 1
	for {
		if p&0x80 != 0 {
			p ^= (p << 1) ^ 0x1b
		} else {
			p ^= p << 1
		}
		q ^= q << 1
		q ^= q << 2
		q ^= q << 4
		if q&0x80 != 0 {
			q ^= 0x09
		}
		x := q ^ bits.RotateLeft8(q, 1) ^ bits.RotateLeft8(q, 2) ^ bits.RotateLeft8(q, 3) ^ bits.RotateLeft8(q, 4)
		sbox[p] = x ^ 0x63
		if p == 1 {
			break
		}
	}
	sbox[0] = 0x63
	for i := range 256 {
		isbox[sbox[i]] = byte(i)
	}
	gmul := func(b, c uint32) uint32 {
		var s uint32
		for c != 0 {
			if c&1 != 0 {
				s ^= b
			}
			b <<= 1
			if b&0x100 != 0 {
				b ^= 0x11b
			}
			c >>= 1
		}
		return s
	}
	for i := range 256 {
		s := uint32(sbox[i])
		w := gmul(s, 2) | s<<8 | s<<16 | gmul(s, 3)<<24
		for j := range 4 {
			aesTe[j][i] = w
			w = bits.RotateLeft32(w, 8)
		}
		s = uint32(isbox[i])
		w = gmul(s, 0xe) | gmul(s, 0x9)<<8 | gmul(s, 0xd)<<16 | gmul(s, 0xb)<<24
		for j := range 4 {
			aesTd[j][i] = w
			w = bits.RotateLeft32(w, 8)
		}
	}
}

func aesEnc(s *[4]uint32, k *[4]uint32) {
	s0, s1, s2, s3 := s[0], s[1], s[2], s[3]
	s[0] = k[0] ^ aesTe[0][uint8(s0)] ^ aesTe[1][uint8(s1>>8)] ^ aesTe[2][uint8(s2>>16)] ^ aesTe[3][uint8(s3>>24)]
	s[1] = k[1] ^ aesTe[0][uint8(s1)] ^ aesTe[1][uint8(s2>>8)] ^ aesTe[2][uint8(s3>>16)] ^ aesTe[3][uint8(s0>>24)]
	s[2] = k[2] ^ aesTe[0][uint8(s2)] ^ aesTe[1][uint8(s3>>8)] ^ aesTe[2][uint8(s0>>16)] ^ aesTe[3][uint8(s1>>24)]
	s[3] = k[3] ^ aesTe[0][uint8(s3)] ^ aesTe[1][uint8(s0>>8)] ^ aesTe[2][uint8(s1>>16)] ^ aesTe[3][uint8(s2>>24)]
}

func aesDec(s *[4]uint32, k *[4]uint32) {
	s0, s1, s2, s3 := s[0], s[1], s[2], s[3]
	s[0] = k[0] ^ aesTd[0][uint8(s0)] ^ aesTd[1][uint8(s3>>8)] ^ aesTd[2][uint8(s2>>16)] ^ aesTd[3][uint8(s1>>24)]
	s[1] = k[1] ^ aesTd[0][uint8(s1)] ^ aesTd[1][uint8(s0>>8)] ^ aesTd[2][uint8(s3>>16)] ^ aesTd[3][uint8(s2>>24)]
	s[2] = k[2] ^ aesTd[0][uint8(s2)] ^ aesTd[1][uint8(s1>>8)] ^ aesTd[2][uint8(s0>>16)] ^ aesTd[3][uint8(s3>>24)]
	s[3] = k[3] ^ aesTd[0][uint8(s3)] ^ aesTd[1][uint8(s2>>8)] ^ aesTd[2][uint8(s1>>16)] ^ aesTd[3][uint8(s0>>24)]
}

func loadStates(b []byte) (st [4][4]uint32) {
	for i := range 4 {
		for j := range 4 {
			st[i][j] = binary.LittleEndian.Uint32(b[16*i+4*j:])
		}
	}
	return st
}

func storeStates(b []byte, st *[4][4]uint32) {
	for i := range 4 {
		for j := range 4 {
			binary.LittleEndian.PutUint32(b[16*i+4*j:], st[i][j])
		}
	}
}

// fillAes1Rx4 fills out (len multiple of 64) from the 64-byte state, writing the final state back.
func fillAes1Rx4(state *[64]byte, out []byte) {
	st := loadStates(state[:])
	for p := 0; p < len(out); p += 64 {
		aesDec(&st[0], &aesGen1RKeys[0])
		aesEnc(&st[1], &aesGen1RKeys[1])
		aesDec(&st[2], &aesGen1RKeys[2])
		aesEnc(&st[3], &aesGen1RKeys[3])
		storeStates(out[p:p+64], &st)
	}
	storeStates(state[:], &st)
}

// fillAes4Rx4 fills out (len multiple of 64) with 4 AES rounds per 16 bytes; writes the state back.
func fillAes4Rx4(state *[64]byte, out []byte) {
	st := loadStates(state[:])
	k := &aesGen4RKeys
	for p := 0; p < len(out); p += 64 {
		for r := range 4 {
			aesDec(&st[0], &k[r])
			aesEnc(&st[1], &k[r])
			aesDec(&st[2], &k[r+4])
			aesEnc(&st[3], &k[r+4])
		}
		storeStates(out[p:p+64], &st)
	}
	storeStates(state[:], &st)
}

// hashAes1Rx4 returns the 64-byte AES hash of in (len multiple of 64).
func hashAes1Rx4(in []byte) (out [64]byte) {
	st := aesHash1RState
	for p := 0; p < len(in); p += 64 {
		k := loadStates(in[p : p+64])
		aesEnc(&st[0], &k[0])
		aesDec(&st[1], &k[1])
		aesEnc(&st[2], &k[2])
		aesDec(&st[3], &k[3])
	}
	for x := range 2 {
		aesEnc(&st[0], &aesHash1RXKeys[x])
		aesDec(&st[1], &aesHash1RXKeys[x])
		aesEnc(&st[2], &aesHash1RXKeys[x])
		aesDec(&st[3], &aesHash1RXKeys[x])
	}
	storeStates(out[:], &st)
	return out
}
