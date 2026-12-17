package equihash

import (
	"encoding/binary"
	"math/bits"
)

// Minimal BLAKE2b (RFC 7693) with the parameter-block personalization field.
//
// golang.org/x/crypto/blake2b only exposes New(size, key): it has no salt or personalization parameter and
// its compression function is unexported, so the 64-byte parameter block cannot be set through it. Equihash
// (personal = "ZcashPoW" || le32(n) || le32(k)) and ZIP 244 / ZIP 229 txids (16-byte ASCII personalizations)
// both need it, so this file implements the hash directly. Unkeyed, no salt, sequential mode only
// (fanout = depth = 1). Tested against the RFC 7693 / BLAKE2 reference known answers, the librustzcash Equihash
// vectors and real ZIP 244 / ZIP 229 txids. (Importing x/crypto/blake2b would also pull golang.org/x/sys/cpu,
// which is not in go.sum.)

const blake2bBlockSize = 128

var blake2bIV = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

var blake2bSigma = [12][16]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
}

// blake2b is a value type: copying it (s2 := s) clones the running state, which Equihash uses to
// re-finalize the same input||nonce prefix with different index suffixes.
type blake2b struct {
	h      [8]uint64
	t      uint64 // byte counter (inputs here are far below 2^64 bytes, so the high word stays 0)
	buf    [blake2bBlockSize]byte
	n      int // bytes buffered in buf
	outLen int
}

// newBlake2b returns a state for an outLen-byte digest (1..64) with a 16-byte personalization.
func newBlake2b(outLen int, personal *[16]byte) blake2b {
	if outLen < 1 || outLen > 64 {
		panic("equihash: blake2b output length out of range")
	}
	var s blake2b
	s.outLen = outLen
	s.h = blake2bIV
	// Parameter block word 0: digest length | key length (0) << 8 | fanout (1) << 16 | depth (1) << 24.
	s.h[0] ^= uint64(outLen) | 1<<16 | 1<<24
	// Words 6 and 7: personalization (bytes 48..63 of the parameter block). Salt (words 4, 5) stays zero.
	if personal != nil {
		s.h[6] ^= binary.LittleEndian.Uint64(personal[0:8])
		s.h[7] ^= binary.LittleEndian.Uint64(personal[8:16])
	}
	return s
}

// personal16 packs an ASCII personalization of at most 16 bytes.
func personal16(s string) *[16]byte {
	if len(s) > 16 {
		panic("equihash: personalization longer than 16 bytes")
	}
	var p [16]byte
	copy(p[:], s)
	return &p
}

func (s *blake2b) write(p []byte) {
	for len(p) > 0 {
		// Keep the last block buffered: it must be compressed with the final flag in sum.
		if s.n == blake2bBlockSize {
			s.t += blake2bBlockSize
			s.compress(s.buf[:], false)
			s.n = 0
		}
		c := copy(s.buf[s.n:], p)
		s.n += c
		p = p[c:]
	}
}

func (s *blake2b) sum(out []byte) []byte {
	d := *s // finalizing a copy keeps s usable
	d.t += uint64(d.n)
	for i := d.n; i < blake2bBlockSize; i++ {
		d.buf[i] = 0
	}
	d.compress(d.buf[:], true)
	var full [64]byte
	for i, w := range d.h {
		binary.LittleEndian.PutUint64(full[8*i:], w)
	}
	return append(out, full[:d.outLen]...)
}

func (s *blake2b) compress(block []byte, last bool) {
	var m [16]uint64
	for i := range m {
		m[i] = binary.LittleEndian.Uint64(block[8*i:])
	}
	v := [16]uint64{
		s.h[0], s.h[1], s.h[2], s.h[3], s.h[4], s.h[5], s.h[6], s.h[7],
		blake2bIV[0], blake2bIV[1], blake2bIV[2], blake2bIV[3],
		blake2bIV[4] ^ s.t, blake2bIV[5], blake2bIV[6], blake2bIV[7],
	}
	if last {
		v[14] = ^v[14]
	}
	g := func(a, b, c, d int, x, y uint64) {
		v[a] = v[a] + v[b] + x
		v[d] = bits.RotateLeft64(v[d]^v[a], -32)
		v[c] = v[c] + v[d]
		v[b] = bits.RotateLeft64(v[b]^v[c], -24)
		v[a] = v[a] + v[b] + y
		v[d] = bits.RotateLeft64(v[d]^v[a], -16)
		v[c] = v[c] + v[d]
		v[b] = bits.RotateLeft64(v[b]^v[c], -63)
	}
	for r := 0; r < 12; r++ {
		sg := &blake2bSigma[r]
		g(0, 4, 8, 12, m[sg[0]], m[sg[1]])
		g(1, 5, 9, 13, m[sg[2]], m[sg[3]])
		g(2, 6, 10, 14, m[sg[4]], m[sg[5]])
		g(3, 7, 11, 15, m[sg[6]], m[sg[7]])
		g(0, 5, 10, 15, m[sg[8]], m[sg[9]])
		g(1, 6, 11, 12, m[sg[10]], m[sg[11]])
		g(2, 7, 8, 13, m[sg[12]], m[sg[13]])
		g(3, 4, 9, 14, m[sg[14]], m[sg[15]])
	}
	for i := 0; i < 8; i++ {
		s.h[i] ^= v[i] ^ v[i+8]
	}
}

// blake2b256 is BLAKE2b-256 with a 16-byte ASCII personalization over the concatenated parts (ZIP 244 nodes).
func blake2b256(personal string, parts ...[]byte) [32]byte {
	s := newBlake2b(32, personal16(personal))
	for _, p := range parts {
		s.write(p)
	}
	var out [32]byte
	copy(out[:], s.sum(nil))
	return out
}
