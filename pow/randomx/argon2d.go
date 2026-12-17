// Argon2d memory fill for the RandomX cache (Argon2 v1.3, no final tag extraction).
// Ported from golang.org/x/crypto/argon2 (argon2.go, blake2b.go, blamka_generic.go), Copyright 2017 The Go
// Authors, BSD-3-Clause (see LICENSE.golang). Changes: Argon2d only, caller-provided memory, no goroutines
// (RandomX uses a single lane), the initial hash takes keyLen=0 like tevador/RandomX.

package randomx

import "encoding/binary"

const (
	argonBlockWords = 128 // 1 KiB
	argonSyncPoints = 4
	argonVersion    = 0x13
	argonModeD      = 0
)

type argonBlock = [argonBlockWords]uint64

func argonInitHash(password, salt []byte, time, memory, threads, keyLen uint32) [blake2bSize + 8]byte {
	var (
		h0     [blake2bSize + 8]byte
		params [24]byte
		tmp    [4]byte
	)
	b2 := newBlake2b(blake2bSize)
	binary.LittleEndian.PutUint32(params[0:4], threads)
	binary.LittleEndian.PutUint32(params[4:8], keyLen)
	binary.LittleEndian.PutUint32(params[8:12], memory)
	binary.LittleEndian.PutUint32(params[12:16], time)
	binary.LittleEndian.PutUint32(params[16:20], argonVersion)
	binary.LittleEndian.PutUint32(params[20:24], argonModeD)
	b2.Write(params[:])
	for _, f := range [][]byte{password, salt, nil, nil} { // password, salt, secret, associated data
		binary.LittleEndian.PutUint32(tmp[:], uint32(len(f)))
		b2.Write(tmp[:])
		b2.Write(f)
	}
	b2.Sum(h0[:0])
	return h0
}

// argonBlake2bLong is Argon2's variable-length hash H' (only the 1024-byte output is used here).
func argonBlake2bLong(out []byte, in []byte) {
	var b2 *blake2bDigest
	if n := len(out); n < blake2bSize {
		b2 = newBlake2b(n)
	} else {
		b2 = newBlake2b(blake2bSize)
	}
	var buffer [blake2bSize]byte
	binary.LittleEndian.PutUint32(buffer[:4], uint32(len(out)))
	b2.Write(buffer[:4])
	b2.Write(in)
	if len(out) <= blake2bSize {
		b2.Sum(out[:0])
		return
	}
	outLen := len(out)
	b2.Sum(buffer[:0])
	b2.Reset()
	copy(out, buffer[:32])
	out = out[32:]
	for len(out) > blake2bSize {
		b2.Write(buffer[:])
		b2.Sum(buffer[:0])
		copy(out, buffer[:32])
		out = out[32:]
		b2.Reset()
	}
	if outLen%blake2bSize > 0 {
		r := ((outLen + 31) / 32) - 2
		b2 = newBlake2b(outLen - 32*r)
	}
	b2.Write(buffer[:])
	b2.Sum(out[:0])
}

// argon2dFill fills mem (len = memoryBlocks*128 words, zeroed) with Argon2d(password, salt), one lane.
func argon2dFill(mem []uint64, password, salt []byte, time, memoryBlocks uint32) {
	const threads = 1
	blk := func(i uint32) *argonBlock { return (*argonBlock)(mem[uint64(i)*argonBlockWords:]) }

	h0 := argonInitHash(password, salt, time, memoryBlocks, threads, 0)
	var block0 [1024]byte
	for i := uint32(0); i < 2; i++ {
		binary.LittleEndian.PutUint32(h0[blake2bSize:], i)
		binary.LittleEndian.PutUint32(h0[blake2bSize+4:], 0) // lane
		argonBlake2bLong(block0[:], h0[:])
		b := blk(i)
		for j := range b {
			b[j] = binary.LittleEndian.Uint64(block0[j*8:])
		}
	}

	lanes := memoryBlocks / threads
	segments := lanes / argonSyncPoints
	for n := uint32(0); n < time; n++ {
		for slice := uint32(0); slice < argonSyncPoints; slice++ {
			index := uint32(0)
			if n == 0 && slice == 0 {
				index = 2
			}
			offset := slice*segments + index
			for index < segments {
				prev := offset - 1
				if index == 0 && slice == 0 {
					prev += lanes
				}
				random := blk(prev)[0]
				newOffset := argonIndexAlpha(random, lanes, segments, threads, n, slice, 0, index)
				argonProcessBlockXOR(blk(offset), blk(prev), blk(newOffset))
				index, offset = index+1, offset+1
			}
		}
	}
}

func argonIndexAlpha(rand uint64, lanes, segments, threads, n, slice, lane, index uint32) uint32 {
	refLane := uint32(rand>>32) % threads
	if n == 0 && slice == 0 {
		refLane = lane
	}
	m, s := 3*segments, ((slice+1)%argonSyncPoints)*segments
	if lane == refLane {
		m += index
	}
	if n == 0 {
		m, s = slice*segments, 0
		if slice == 0 || lane == refLane {
			m += index
		}
	}
	if index == 0 || lane == refLane {
		m--
	}
	p := rand & 0xFFFFFFFF
	p = (p * p) >> 32
	p = (p * uint64(m)) >> 32
	return refLane*lanes + uint32((uint64(s)+uint64(m)-(p+1))%uint64(lanes))
}

func argonProcessBlockXOR(out, in1, in2 *argonBlock) {
	var t argonBlock
	for i := range t {
		t[i] = in1[i] ^ in2[i]
	}
	for i := 0; i < argonBlockWords; i += 16 {
		blamka(&t[i+0], &t[i+1], &t[i+2], &t[i+3], &t[i+4], &t[i+5], &t[i+6], &t[i+7],
			&t[i+8], &t[i+9], &t[i+10], &t[i+11], &t[i+12], &t[i+13], &t[i+14], &t[i+15])
	}
	for i := 0; i < argonBlockWords/8; i += 2 {
		blamka(&t[i], &t[i+1], &t[16+i], &t[16+i+1], &t[32+i], &t[32+i+1], &t[48+i], &t[48+i+1],
			&t[64+i], &t[64+i+1], &t[80+i], &t[80+i+1], &t[96+i], &t[96+i+1], &t[112+i], &t[112+i+1])
	}
	for i := range t {
		out[i] ^= in1[i] ^ in2[i] ^ t[i]
	}
}

func bla(a, b uint64) uint64 { return a + b + 2*uint64(uint32(a))*uint64(uint32(b)) }

func rotr64(x uint64, n uint) uint64 { return x>>n | x<<(64-n) }

func blamkaG(a, b, c, d uint64) (uint64, uint64, uint64, uint64) {
	a = bla(a, b)
	d = rotr64(d^a, 32)
	c = bla(c, d)
	b = rotr64(b^c, 24)
	a = bla(a, b)
	d = rotr64(d^a, 16)
	c = bla(c, d)
	b = rotr64(b^c, 63)
	return a, b, c, d
}

func blamka(t00, t01, t02, t03, t04, t05, t06, t07, t08, t09, t10, t11, t12, t13, t14, t15 *uint64) {
	v00, v01, v02, v03 := *t00, *t01, *t02, *t03
	v04, v05, v06, v07 := *t04, *t05, *t06, *t07
	v08, v09, v10, v11 := *t08, *t09, *t10, *t11
	v12, v13, v14, v15 := *t12, *t13, *t14, *t15

	v00, v04, v08, v12 = blamkaG(v00, v04, v08, v12)
	v01, v05, v09, v13 = blamkaG(v01, v05, v09, v13)
	v02, v06, v10, v14 = blamkaG(v02, v06, v10, v14)
	v03, v07, v11, v15 = blamkaG(v03, v07, v11, v15)
	v00, v05, v10, v15 = blamkaG(v00, v05, v10, v15)
	v01, v06, v11, v12 = blamkaG(v01, v06, v11, v12)
	v02, v07, v08, v13 = blamkaG(v02, v07, v08, v13)
	v03, v04, v09, v14 = blamkaG(v03, v04, v09, v14)

	*t00, *t01, *t02, *t03 = v00, v01, v02, v03
	*t04, *t05, *t06, *t07 = v04, v05, v06, v07
	*t08, *t09, *t10, *t11 = v08, v09, v10, v11
	*t12, *t13, *t14, *t15 = v12, v13, v14, v15
}
