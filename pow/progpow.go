package pow

// ProgPoW 0.9.4 with Ravencoin KAWPOW parameters, transcribed from RavenProject/Ravencoin
// src/crypto/ethash/lib/ethash/progpow.cpp (same as RavenCommunity/cpp-kawpow).

import "math/bits"

const (
	progpowPeriod        = 3
	progpowRegs          = 32
	progpowLanes         = 16
	progpowCacheAccesses = 11
	progpowMathOps       = 18
	progpowL1Items       = 16 * 1024 / 4
	progpowDagLoads      = 4 // words per lane per DAG access = 256 bytes / (4 * 16 lanes)
	progpowRounds        = 64
	progpowMaxOperations = progpowMathOps // max(cache accesses, math ops)
)

// ravencoinKawpow are the "RAVENCOINKAWPOW" padding words absorbed into keccak-f800.
var ravencoinKawpow = [15]uint32{
	0x72, 0x41, 0x56, 0x45, 0x4E, 0x43, 0x4F, 0x49, 0x4E, 0x4B, 0x41, 0x57, 0x50, 0x4F, 0x57,
}

var keccakf800RC = [22]uint32{
	0x00000001, 0x00008082, 0x0000808A, 0x80008000, 0x0000808B, 0x80000001,
	0x80008081, 0x00008009, 0x0000008A, 0x00000088, 0x80008009, 0x8000000A,
	0x8000808B, 0x0000008B, 0x00008089, 0x00008003, 0x00008002, 0x00000080,
	0x0000800A, 0x8000000A, 0x80008081, 0x00008080,
}

// rho offsets (Keccak-f1600 offsets mod 32) in pi-lane order, and the pi lane permutation.
var keccakRotc = [24]int{1, 3, 6, 10, 15, 21, 28, 4, 13, 23, 2, 14, 27, 9, 24, 8, 25, 11, 30, 18, 7, 29, 20, 12}
var keccakPiln = [24]int{10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1}

// keccakF800 is the Keccak-f[800] permutation (22 rounds).
func keccakF800(st *[25]uint32) {
	var bc [5]uint32
	for r := 0; r < 22; r++ {
		for i := 0; i < 5; i++ {
			bc[i] = st[i] ^ st[i+5] ^ st[i+10] ^ st[i+15] ^ st[i+20]
		}
		for i := 0; i < 5; i++ {
			t := bc[(i+4)%5] ^ bits.RotateLeft32(bc[(i+1)%5], 1)
			for j := 0; j < 25; j += 5 {
				st[j+i] ^= t
			}
		}
		t := st[1]
		for i := 0; i < 24; i++ {
			j := keccakPiln[i]
			bc[0] = st[j]
			st[j] = bits.RotateLeft32(t, keccakRotc[i])
			t = bc[0]
		}
		for j := 0; j < 25; j += 5 {
			for i := 0; i < 5; i++ {
				bc[i] = st[j+i]
			}
			for i := 0; i < 5; i++ {
				st[j+i] ^= (^bc[(i+1)%5]) & bc[(i+2)%5]
			}
		}
		st[0] ^= keccakf800RC[r]
	}
}

type kiss99 struct{ z, w, jsr, jcong uint32 }

func (k *kiss99) next() uint32 {
	k.z = 36969*(k.z&0xffff) + (k.z >> 16)
	k.w = 18000*(k.w&0xffff) + (k.w >> 16)
	k.jcong = 69069*k.jcong + 1234567
	k.jsr ^= k.jsr << 17
	k.jsr ^= k.jsr >> 13
	k.jsr ^= k.jsr << 5
	return (((k.z << 16) + k.w) ^ k.jcong) + k.jsr
}

type mixRngState struct {
	rng        kiss99
	dstCounter uint32
	srcCounter uint32
	dstSeq     [progpowRegs]uint32
	srcSeq     [progpowRegs]uint32
}

func newMixRngState(seedLo, seedHi uint32) mixRngState {
	var s mixRngState
	z := fnv1a(fnvOffsetBasis, seedLo)
	w := fnv1a(z, seedHi)
	jsr := fnv1a(w, seedLo)
	jcong := fnv1a(jsr, seedHi)
	s.rng = kiss99{z, w, jsr, jcong}
	for i := uint32(0); i < progpowRegs; i++ {
		s.dstSeq[i] = i
		s.srcSeq[i] = i
	}
	for i := uint32(progpowRegs); i > 1; i-- {
		j := s.rng.next() % i
		s.dstSeq[i-1], s.dstSeq[j] = s.dstSeq[j], s.dstSeq[i-1]
		j = s.rng.next() % i
		s.srcSeq[i-1], s.srcSeq[j] = s.srcSeq[j], s.srcSeq[i-1]
	}
	return s
}

func (s *mixRngState) nextDst() uint32 {
	v := s.dstSeq[s.dstCounter%progpowRegs]
	s.dstCounter++
	return v
}

func (s *mixRngState) nextSrc() uint32 {
	v := s.srcSeq[s.srcCounter%progpowRegs]
	s.srcCounter++
	return v
}

func clz32(x uint32) uint32 { return uint32(bits.LeadingZeros32(x)) } // 32 for x == 0

func randomMath(a, b, sel uint32) uint32 {
	switch sel % 11 {
	case 1:
		return a * b
	case 2:
		return uint32((uint64(a) * uint64(b)) >> 32)
	case 3:
		if a < b {
			return a
		}
		return b
	case 4:
		return bits.RotateLeft32(a, int(b&31))
	case 5:
		return bits.RotateLeft32(a, -int(b&31))
	case 6:
		return a & b
	case 7:
		return a | b
	case 8:
		return a ^ b
	case 9:
		return clz32(a) + clz32(b)
	case 10:
		return uint32(bits.OnesCount32(a) + bits.OnesCount32(b))
	}
	return a + b
}

func randomMerge(a *uint32, b, sel uint32) {
	x := int((sel>>16)%31 + 1)
	switch sel % 4 {
	case 0:
		*a = (*a * 33) + b
	case 1:
		*a = (*a ^ b) * 33
	case 2:
		*a = bits.RotateLeft32(*a, x) ^ b
	case 3:
		*a = bits.RotateLeft32(*a, -x) ^ b
	}
}

type mixArray [progpowLanes][progpowRegs]uint32

func initMix(seed0, seed1 uint32) mixArray {
	var mix mixArray
	z := fnv1a(fnvOffsetBasis, seed0)
	w := fnv1a(z, seed1)
	for l := uint32(0); l < progpowLanes; l++ {
		jsr := fnv1a(w, l)
		jcong := fnv1a(jsr, l)
		rng := kiss99{z, w, jsr, jcong}
		for i := range mix[l] {
			mix[l][i] = rng.next()
		}
	}
	return mix
}

// progpowRound runs round r. state is passed by value: every round starts from the same program state
// (as in the reference implementation).
func progpowRound(ctx *epochContext, k *k512, r uint32, mix *mixArray, state mixRngState) {
	numItems := ctx.fullItems / 2
	itemIndex := mix[r%progpowLanes][0] % numItems
	var item [64]uint32
	ctx.datasetItem2048(k, itemIndex, &item)

	for i := 0; i < progpowMaxOperations; i++ {
		if i < progpowCacheAccesses {
			src := state.nextSrc()
			dst := state.nextDst()
			sel := state.rng.next()
			for l := 0; l < progpowLanes; l++ {
				off := mix[l][src] % progpowL1Items
				randomMerge(&mix[l][dst], ctx.l1[off], sel)
			}
		}
		if i < progpowMathOps {
			srcRnd := state.rng.next() % (progpowRegs * (progpowRegs - 1))
			src1 := srcRnd % progpowRegs
			src2 := srcRnd / progpowRegs
			if src2 >= src1 {
				src2++
			}
			sel1 := state.rng.next()
			dst := state.nextDst()
			sel2 := state.rng.next()
			for l := 0; l < progpowLanes; l++ {
				data := randomMath(mix[l][src1], mix[l][src2], sel1)
				randomMerge(&mix[l][dst], data, sel2)
			}
		}
	}

	var dsts, sels [progpowDagLoads]uint32
	for i := 0; i < progpowDagLoads; i++ {
		if i == 0 {
			dsts[i] = 0
		} else {
			dsts[i] = state.nextDst()
		}
		sels[i] = state.rng.next()
	}
	for l := uint32(0); l < progpowLanes; l++ {
		off := ((l ^ r) % progpowLanes) * progpowDagLoads
		for i := uint32(0); i < progpowDagLoads; i++ {
			randomMerge(&mix[l][dsts[i]], item[off+i], sels[i])
		}
	}
}

// progpowHashMix returns the 8 LE words of the ProgPoW mix hash.
func progpowHashMix(ctx *epochContext, blockNumber uint32, seed0, seed1 uint32) [8]uint32 {
	return progpowHashMixPeriod(ctx, blockNumber, progpowPeriod, seed0, seed1)
}

// progpowHashMixPeriod is progpowHashMix with another ProgPoW period (FiroPoW: 1, the program changes every block).
func progpowHashMixPeriod(ctx *epochContext, blockNumber, period uint32, seed0, seed1 uint32) [8]uint32 {
	mix := initMix(seed0, seed1)
	number := uint64(blockNumber / period)
	state := newMixRngState(uint32(number), uint32(number>>32))
	k := newK512()
	for r := uint32(0); r < progpowRounds; r++ {
		progpowRound(ctx, k, r, &mix, state)
	}
	var laneHash [progpowLanes]uint32
	for l := 0; l < progpowLanes; l++ {
		laneHash[l] = fnvOffsetBasis
		for i := 0; i < progpowRegs; i++ {
			laneHash[l] = fnv1a(laneHash[l], mix[l][i])
		}
	}
	var out [8]uint32
	for i := range out {
		out[i] = fnvOffsetBasis
	}
	for l := 0; l < progpowLanes; l++ {
		out[l%8] = fnv1a(out[l%8], laneHash[l])
	}
	return out
}

// kawpowSeed runs the initial keccak-f800 over header_hash (8 words) | nonce (2 words) | padding.
func kawpowSeed(headerWords *[8]uint32, nonce uint64) [8]uint32 {
	var st [25]uint32
	copy(st[:8], headerWords[:])
	st[8] = uint32(nonce)
	st[9] = uint32(nonce >> 32)
	copy(st[10:], ravencoinKawpow[:])
	keccakF800(&st)
	var s2 [8]uint32
	copy(s2[:], st[:8])
	return s2
}

// kawpowFinal runs the final keccak-f800 over seed state (8 words) | mix (8 words) | padding.
func kawpowFinal(state2 *[8]uint32, mixWords *[8]uint32) [8]uint32 {
	var st [25]uint32
	copy(st[:8], state2[:])
	copy(st[8:16], mixWords[:])
	copy(st[16:], ravencoinKawpow[:9])
	keccakF800(&st)
	var out [8]uint32
	copy(out[:], st[:8])
	return out
}
