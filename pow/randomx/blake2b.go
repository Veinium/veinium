// Minimal unkeyed BLAKE2b (RFC 7693), pure Go. Local so this package needs no golang.org/x/sys (which
// golang.org/x/crypto/blake2b imports on amd64 and which is not in go.mod). Compression function follows
// golang.org/x/crypto/blake2b blake2b_generic.go (BSD-3-Clause, The Go Authors; see LICENSE.golang).

package randomx

import (
	"encoding/binary"
	"math/bits"
)

const (
	blake2bSize      = 64
	blake2bBlockSize = 128
)

var blake2bIV = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

var blake2bSigma = [10][16]byte{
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
}

type blake2bDigest struct {
	h    [8]uint64
	c    [2]uint64
	buf  [blake2bBlockSize]byte
	n    int
	size int
}

func newBlake2b(size int) *blake2bDigest {
	if size < 1 || size > blake2bSize {
		panic("randomx: bad blake2b size")
	}
	d := &blake2bDigest{size: size}
	d.Reset()
	return d
}

func (d *blake2bDigest) Reset() {
	d.h = blake2bIV
	d.h[0] ^= uint64(d.size) | 1<<16 | 1<<24 // digest length, key length 0, fanout 1, depth 1
	d.c = [2]uint64{}
	d.n = 0
}

func (d *blake2bDigest) Size() int      { return d.size }
func (d *blake2bDigest) BlockSize() int { return blake2bBlockSize }

func (d *blake2bDigest) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if d.n == blake2bBlockSize { // only compress once more data follows: the last block is final
			d.compress(d.buf[:], false)
			d.n = 0
		}
		k := copy(d.buf[d.n:], p)
		d.n += k
		p = p[k:]
	}
	return n, nil
}

// Sum appends the digest to b without changing the state.
func (d *blake2bDigest) Sum(b []byte) []byte {
	dd := *d
	clear(dd.buf[dd.n:])
	dd.compress(dd.buf[:], true)
	var out [blake2bSize]byte
	for i, v := range dd.h {
		binary.LittleEndian.PutUint64(out[8*i:], v)
	}
	return append(b, out[:d.size]...)
}

func (d *blake2bDigest) compress(block []byte, final bool) {
	inc := uint64(blake2bBlockSize)
	if final {
		inc = uint64(d.n)
	}
	d.c[0] += inc
	if d.c[0] < inc {
		d.c[1]++
	}
	var m [16]uint64
	for i := range m {
		m[i] = binary.LittleEndian.Uint64(block[8*i:])
	}
	var v [16]uint64
	copy(v[:8], d.h[:])
	copy(v[8:], blake2bIV[:])
	v[12] ^= d.c[0]
	v[13] ^= d.c[1]
	if final {
		v[14] = ^v[14]
	}
	g := func(a, b, c, dd int, x, y uint64) {
		v[a] += v[b] + x
		v[dd] = bits.RotateLeft64(v[dd]^v[a], -32)
		v[c] += v[dd]
		v[b] = bits.RotateLeft64(v[b]^v[c], -24)
		v[a] += v[b] + y
		v[dd] = bits.RotateLeft64(v[dd]^v[a], -16)
		v[c] += v[dd]
		v[b] = bits.RotateLeft64(v[b]^v[c], -63)
	}
	for r := range 12 {
		s := &blake2bSigma[r%10]
		g(0, 4, 8, 12, m[s[0]], m[s[1]])
		g(1, 5, 9, 13, m[s[2]], m[s[3]])
		g(2, 6, 10, 14, m[s[4]], m[s[5]])
		g(3, 7, 11, 15, m[s[6]], m[s[7]])
		g(0, 5, 10, 15, m[s[8]], m[s[9]])
		g(1, 6, 11, 12, m[s[10]], m[s[11]])
		g(2, 7, 8, 13, m[s[12]], m[s[13]])
		g(3, 4, 9, 14, m[s[14]], m[s[15]])
	}
	for i := range 8 {
		d.h[i] ^= v[i] ^ v[i+8]
	}
}

func blake2bSum512(data []byte) (out [64]byte) {
	d := newBlake2b(64)
	d.Write(data)
	d.Sum(out[:0])
	return out
}

func blake2bSum256(data []byte) (out [32]byte) {
	d := newBlake2b(32)
	d.Write(data)
	d.Sum(out[:0])
	return out
}
