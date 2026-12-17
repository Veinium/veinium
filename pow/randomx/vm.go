// RandomX v1 virtual machine, light mode, portable interpreter.
// Ported from git.gammaspectra.live/P2Pool/go-randomx vm.go, vm_instruction.go, vm_bytecode_purego.go and
// math.go (BSD-3-Clause, Copyright (c) 2019 DERO Foundation, Copyright (c) 2025 WeebDataHoarder; see
// LICENSE.go-randomx), cross-checked against tevador/RandomX src/vm_interpreted.cpp and
// src/bytecode_machine.cpp. Non-default FPU rounding modes are emulated with exact residues (no FPU control
// word changes), an approach go-randomx derives from randomx.js (l1mey112).

package randomx

import (
	"encoding/binary"
	"math"
	"math/bits"
)

// VM instruction types in frequency-table order (tevador configuration.h RANDOMX_FREQ_*).
const (
	iIADD_RS = iota
	iIADD_M
	iISUB_R
	iISUB_M
	iIMUL_R
	iIMUL_M
	iIMULH_R
	iIMULH_M
	iISMULH_R
	iISMULH_M
	iIMUL_RCP
	iINEG_R
	iIXOR_R
	iIXOR_M
	iIROR_R
	iIROL_R
	iISWAP_R
	iFSWAP_R
	iFADD_R
	iFADD_M
	iFSUB_R
	iFSUB_M
	iFSCAL_R
	iFMUL_R
	iFDIV_M
	iFSQRT_R
	iCBRANCH
	iCFROUND
	iISTORE
	iNOP
)

var instrFreq = [...]int{
	iIADD_RS: 16, iIADD_M: 7, iISUB_R: 16, iISUB_M: 7, iIMUL_R: 16, iIMUL_M: 4, iIMULH_R: 4, iIMULH_M: 1,
	iISMULH_R: 4, iISMULH_M: 1, iIMUL_RCP: 8, iINEG_R: 2, iIXOR_R: 15, iIXOR_M: 5, iIROR_R: 8, iIROL_R: 2,
	iISWAP_R: 4, iFSWAP_R: 4, iFADD_R: 16, iFADD_M: 5, iFSUB_R: 16, iFSUB_M: 5, iFSCAL_R: 6, iFMUL_R: 32,
	iFDIV_M: 4, iFSQRT_R: 6, iCBRANCH: 25, iCFROUND: 1, iISTORE: 16, iNOP: 0,
}

var opcodeTable = func() (t [256]uint8) {
	n := 0
	for op, f := range instrFreq {
		for range f {
			t[n] = uint8(op)
			n++
		}
	}
	if n != 256 {
		panic("randomx: frequency table does not sum to 256")
	}
	return t
}()

// Bytecode operations.
const (
	bNOP = iota
	bIADD_RS
	bIADD_M
	bISUB_R
	bISUB_I
	bISUB_M
	bIMUL_R
	bIMUL_I
	bIMUL_M
	bIMULH_R
	bIMULH_M
	bISMULH_R
	bISMULH_M
	bINEG_R
	bIXOR_R
	bIXOR_I
	bIXOR_M
	bIROR_R
	bIROR_I
	bIROL_R
	bIROL_I
	bISWAP_R
	bFSWAP_F
	bFSWAP_E
	bFADD_R
	bFADD_M
	bFSUB_R
	bFSUB_M
	bFSCAL_R
	bFMUL_R
	bFDIV_M
	bFSQRT_R
	bCBRANCH
	bCFROUND
	bISTORE
)

type bytecode struct {
	op      uint8
	dst     uint8
	src     uint8
	shift   uint8 // IADD_RS shift, rotate amount, CFROUND rotate
	memReg  bool  // memory operand uses r[src] (false: imm only)
	memMask uint32
	imm     uint64
	target  int // CBRANCH target (pc before the jump destination)
}

// compile decodes the 256 program instructions (tevador BytecodeMachine::compileInstruction).
func compile(prog []byte, code *[programSize]bytecode) {
	var regUsage [8]int
	for i := range regUsage {
		regUsage[i] = -1
	}
	for i := range programSize {
		b := prog[8*i : 8*i+8]
		in := &code[i]
		*in = bytecode{}
		dst := b[1] & 7
		src := b[2] & 7
		mod := b[3]
		imm32 := binary.LittleEndian.Uint32(b[4:])
		imm := signExtend2sCompl(imm32)
		in.dst, in.src, in.imm = dst, src, imm

		memOperand := func() { // integer M ops: L1/L2 via r[src], or L3 absolute when src == dst
			if src != dst {
				in.memReg = true
				if mod%4 != 0 {
					in.memMask = scratchpadL1Mask
				} else {
					in.memMask = scratchpadL2Mask
				}
			} else {
				in.memMask = scratchpadL3Mask
			}
		}

		switch opcodeTable[b[0]] {
		case iIADD_RS:
			in.op = bIADD_RS
			in.shift = (mod >> 2) % 4
			if dst != registerNeedsDisplacement {
				in.imm = 0
			}
			regUsage[dst] = i
		case iIADD_M:
			in.op = bIADD_M
			memOperand()
			regUsage[dst] = i
		case iISUB_R:
			in.op = bISUB_R
			if src == dst {
				in.op = bISUB_I
			}
			regUsage[dst] = i
		case iISUB_M:
			in.op = bISUB_M
			memOperand()
			regUsage[dst] = i
		case iIMUL_R:
			in.op = bIMUL_R
			if src == dst {
				in.op = bIMUL_I
			}
			regUsage[dst] = i
		case iIMUL_M:
			in.op = bIMUL_M
			memOperand()
			regUsage[dst] = i
		case iIMULH_R:
			in.op = bIMULH_R
			regUsage[dst] = i
		case iIMULH_M:
			in.op = bIMULH_M
			memOperand()
			regUsage[dst] = i
		case iISMULH_R:
			in.op = bISMULH_R
			regUsage[dst] = i
		case iISMULH_M:
			in.op = bISMULH_M
			memOperand()
			regUsage[dst] = i
		case iIMUL_RCP:
			if !isZeroOrPowerOf2(imm32) {
				in.op = bIMUL_I
				in.imm = reciprocal(imm32)
				regUsage[dst] = i
			} else {
				in.op = bNOP
			}
		case iINEG_R:
			in.op = bINEG_R
			regUsage[dst] = i
		case iIXOR_R:
			in.op = bIXOR_R
			if src == dst {
				in.op = bIXOR_I
			}
			regUsage[dst] = i
		case iIXOR_M:
			in.op = bIXOR_M
			memOperand()
			regUsage[dst] = i
		case iIROR_R:
			in.op = bIROR_R
			if src == dst {
				in.op = bIROR_I
				in.shift = uint8(imm32 & 63)
			}
			regUsage[dst] = i
		case iIROL_R:
			in.op = bIROL_R
			if src == dst {
				in.op = bIROL_I
				in.shift = uint8(imm32 & 63)
			}
			regUsage[dst] = i
		case iISWAP_R:
			if src != dst {
				in.op = bISWAP_R
				regUsage[dst] = i
				regUsage[src] = i
			} else {
				in.op = bNOP
			}
		case iFSWAP_R:
			if dst < 4 {
				in.op = bFSWAP_F
			} else {
				in.op = bFSWAP_E
			}
			in.dst = dst % 4
		case iFADD_R:
			in.op, in.dst, in.src = bFADD_R, dst%4, src%4
		case iFADD_M, iFSUB_M, iFDIV_M:
			switch opcodeTable[b[0]] {
			case iFADD_M:
				in.op = bFADD_M
			case iFSUB_M:
				in.op = bFSUB_M
			default:
				in.op = bFDIV_M
			}
			in.dst = dst % 4
			in.memReg = true
			if mod%4 != 0 {
				in.memMask = scratchpadL1Mask
			} else {
				in.memMask = scratchpadL2Mask
			}
		case iFSUB_R:
			in.op, in.dst, in.src = bFSUB_R, dst%4, src%4
		case iFSCAL_R:
			in.op, in.dst = bFSCAL_R, dst%4
		case iFMUL_R:
			in.op, in.dst, in.src = bFMUL_R, dst%4, src%4
		case iFSQRT_R:
			in.op, in.dst = bFSQRT_R, dst%4
		case iCBRANCH:
			in.op = bCBRANCH
			in.target = regUsage[dst]
			shift := uint32(mod>>4) + jumpOffset
			c := imm32 | (1 << shift)
			if jumpOffset > 0 || shift > 0 {
				c &^= 1 << (shift - 1)
			}
			in.imm = signExtend2sCompl(c)
			in.memMask = conditionMask << shift
			for j := range regUsage {
				regUsage[j] = i
			}
		case iCFROUND:
			in.op = bCFROUND
			in.shift = uint8(imm32 & 63)
		case iISTORE:
			in.op = bISTORE
			if mod>>4 < storeL3Condition {
				if mod%4 != 0 {
					in.memMask = scratchpadL1Mask
				} else {
					in.memMask = scratchpadL2Mask
				}
			} else {
				in.memMask = scratchpadL3Mask
			}
		default:
			in.op = bNOP
		}
	}
}

type vmState struct {
	pad   []byte // 2 MiB scratchpad
	prog  [128 + 8*programSize]byte
	code  [programSize]bytecode
	r     [8]uint64
	f, e  [4][2]float64
	a     [4][2]float64
	eMask [2]uint64
	fprc  uint32
}

func newVMState() *vmState { return &vmState{pad: make([]byte, scratchpadL3)} }

func (s *vmState) load64(addr uint32) uint64 { return binary.LittleEndian.Uint64(s.pad[addr:]) }

func (s *vmState) loadF(addr uint32) (float64, float64) {
	return float64(int32(binary.LittleEndian.Uint32(s.pad[addr:]))),
		float64(int32(binary.LittleEndian.Uint32(s.pad[addr+4:])))
}

func (in *bytecode) addr(r *[8]uint64) uint32 {
	var base uint64
	if in.memReg {
		base = r[in.src]
	}
	return uint32(base+in.imm) & in.memMask
}

// execute runs the compiled program once (tevador executeBytecode).
func (s *vmState) execute() {
	r := &s.r
	for pc := 0; pc < programSize; pc++ {
		in := &s.code[pc]
		switch in.op {
		case bNOP:
		case bIADD_RS:
			r[in.dst] += (r[in.src] << in.shift) + in.imm
		case bIADD_M:
			r[in.dst] += s.load64(in.addr(r))
		case bISUB_R:
			r[in.dst] -= r[in.src]
		case bISUB_I:
			r[in.dst] -= in.imm
		case bISUB_M:
			r[in.dst] -= s.load64(in.addr(r))
		case bIMUL_R:
			r[in.dst] *= r[in.src]
		case bIMUL_I:
			r[in.dst] *= in.imm
		case bIMUL_M:
			r[in.dst] *= s.load64(in.addr(r))
		case bIMULH_R:
			r[in.dst], _ = bits.Mul64(r[in.dst], r[in.src])
		case bIMULH_M:
			r[in.dst], _ = bits.Mul64(r[in.dst], s.load64(in.addr(r)))
		case bISMULH_R:
			r[in.dst] = smulh(int64(r[in.dst]), int64(r[in.src]))
		case bISMULH_M:
			r[in.dst] = smulh(int64(r[in.dst]), int64(s.load64(in.addr(r))))
		case bINEG_R:
			r[in.dst] = -r[in.dst]
		case bIXOR_R:
			r[in.dst] ^= r[in.src]
		case bIXOR_I:
			r[in.dst] ^= in.imm
		case bIXOR_M:
			r[in.dst] ^= s.load64(in.addr(r))
		case bIROR_R:
			r[in.dst] = bits.RotateLeft64(r[in.dst], -int(r[in.src]&63))
		case bIROR_I:
			r[in.dst] = bits.RotateLeft64(r[in.dst], -int(in.shift))
		case bIROL_R:
			r[in.dst] = bits.RotateLeft64(r[in.dst], int(r[in.src]&63))
		case bIROL_I:
			r[in.dst] = bits.RotateLeft64(r[in.dst], int(in.shift))
		case bISWAP_R:
			r[in.dst], r[in.src] = r[in.src], r[in.dst]
		case bFSWAP_F:
			s.f[in.dst][0], s.f[in.dst][1] = s.f[in.dst][1], s.f[in.dst][0]
		case bFSWAP_E:
			s.e[in.dst][0], s.e[in.dst][1] = s.e[in.dst][1], s.e[in.dst][0]
		case bFADD_R:
			s.f[in.dst][0] = fadd(s.f[in.dst][0], s.a[in.src][0], s.fprc)
			s.f[in.dst][1] = fadd(s.f[in.dst][1], s.a[in.src][1], s.fprc)
		case bFADD_M:
			lo, hi := s.loadF(in.addr(r))
			s.f[in.dst][0] = fadd(s.f[in.dst][0], lo, s.fprc)
			s.f[in.dst][1] = fadd(s.f[in.dst][1], hi, s.fprc)
		case bFSUB_R:
			s.f[in.dst][0] = fadd(s.f[in.dst][0], -s.a[in.src][0], s.fprc)
			s.f[in.dst][1] = fadd(s.f[in.dst][1], -s.a[in.src][1], s.fprc)
		case bFSUB_M:
			lo, hi := s.loadF(in.addr(r))
			s.f[in.dst][0] = fadd(s.f[in.dst][0], -lo, s.fprc)
			s.f[in.dst][1] = fadd(s.f[in.dst][1], -hi, s.fprc)
		case bFSCAL_R:
			s.f[in.dst][0] = math.Float64frombits(math.Float64bits(s.f[in.dst][0]) ^ 0x80F0000000000000)
			s.f[in.dst][1] = math.Float64frombits(math.Float64bits(s.f[in.dst][1]) ^ 0x80F0000000000000)
		case bFMUL_R:
			s.e[in.dst][0] = fmul(s.e[in.dst][0], s.a[in.src][0], s.fprc)
			s.e[in.dst][1] = fmul(s.e[in.dst][1], s.a[in.src][1], s.fprc)
		case bFDIV_M:
			lo, hi := s.loadF(in.addr(r))
			lo = maskRegisterExponentMantissa(lo, s.eMask[0])
			hi = maskRegisterExponentMantissa(hi, s.eMask[1])
			s.e[in.dst][0] = fdiv(s.e[in.dst][0], lo, s.fprc)
			s.e[in.dst][1] = fdiv(s.e[in.dst][1], hi, s.fprc)
		case bFSQRT_R:
			s.e[in.dst][0] = fsqrt(s.e[in.dst][0], s.fprc)
			s.e[in.dst][1] = fsqrt(s.e[in.dst][1], s.fprc)
		case bCBRANCH:
			r[in.dst] += in.imm
			if r[in.dst]&uint64(in.memMask) == 0 {
				pc = in.target
			}
		case bCFROUND:
			s.fprc = uint32(bits.RotateLeft64(r[in.src], -int(in.shift)) % 4)
		case bISTORE:
			binary.LittleEndian.PutUint64(s.pad[uint32(r[in.dst]+in.imm)&in.memMask:], r[in.src])
		}
	}
}

// Floating point. RandomX rounding modes: 0 nearest-even, 1 toward -inf, 2 toward +inf, 3 toward zero.
// Go always computes round-to-nearest; the other modes are derived from the sign of the exact residue.
// float64(...) conversions forbid FMA fusion by the compiler (Go spec: explicit conversion rounds).

const (
	mantissaMask        = (uint64(1) << 52) - 1
	dynamicMantissaMask = (uint64(1) << (52 + 4)) - 1
	mask22bit           = (uint64(1) << 22) - 1
)

func maskRegisterExponentMantissa(f float64, mode uint64) float64 {
	return math.Float64frombits((math.Float64bits(f) & dynamicMantissaMask) | mode)
}

func smallPositiveFloatBits(entropy uint64) float64 {
	exponent := entropy >> 59 // 0..31
	mantissa := entropy & mantissaMask
	exponent += 1023
	exponent &= 0x7FF
	return math.Float64frombits(exponent<<52 | mantissa)
}

func floatMask(entropy uint64) uint64 {
	exponent := uint64(0x300) | (entropy>>(64-4))<<4
	return (entropy & mask22bit) | exponent<<52
}

func roundWithResidue(c, res float64, mode uint32) float64 {
	switch mode {
	case 1: // toward -inf: exact < c  =>  next down
		if res < 0 {
			return nextDown(c)
		}
	case 2: // toward +inf
		if res > 0 {
			return nextUp(c)
		}
	case 3: // toward zero
		if (res > 0 && c < 0) || (res < 0 && c > 0) {
			return math.Float64frombits(math.Float64bits(c) - 1)
		}
	}
	return c
}

func nextDown(c float64) float64 {
	b := math.Float64bits(c)
	if c > 0 {
		return math.Float64frombits(b - 1)
	}
	return math.Float64frombits(b + 1)
}

func nextUp(c float64) float64 {
	b := math.Float64bits(c)
	if c < 0 {
		return math.Float64frombits(b - 1)
	}
	return math.Float64frombits(b + 1)
}

func fadd(a, b float64, mode uint32) float64 {
	c := float64(a + b)
	if mode == 0 {
		return c
	}
	// TwoSum residue: (a + b) - c exactly.
	res := float64(a-float64(c-b)) + float64(b-float64(c-a))
	return roundWithResidue(c, res, mode)
}

func fmul(a, b float64, mode uint32) float64 {
	c := float64(a * b)
	if mode == 0 {
		return c
	}
	return roundWithResidue(c, math.FMA(a, b, -c), mode)
}

func fdiv(a, b float64, mode uint32) float64 {
	c := float64(a / b)
	if mode == 0 {
		return c
	}
	// sign(a/b - c) = sign(a - c*b) for b > 0 (the divisor is always positive here).
	return roundWithResidue(c, -math.FMA(c, b, -a), mode)
}

func fsqrt(a float64, mode uint32) float64 {
	c := math.Sqrt(a)
	if mode == 0 {
		return c
	}
	return roundWithResidue(c, -math.FMA(c, c, -a), mode)
}

// run generates and executes one program (tevador InterpretedVm::run), light mode over cache c.
func (s *vmState) run(c *cache, seed *[64]byte) {
	fillAes4Rx4(seed, s.prog[:])
	var entropy [16]uint64
	for i := range entropy {
		entropy[i] = binary.LittleEndian.Uint64(s.prog[8*i:])
	}
	compile(s.prog[128:], &s.code)

	for i := range 4 {
		s.a[i][0] = smallPositiveFloatBits(entropy[2*i])
		s.a[i][1] = smallPositiveFloatBits(entropy[2*i+1])
	}
	ma := uint32(entropy[8]) & cacheLineAlignMask
	mx := uint32(entropy[10])
	addressRegisters := entropy[12]
	var readReg [4]int
	for i := range readReg {
		readReg[i] = 2*i + int(addressRegisters&1)
		addressRegisters >>= 1
	}
	datasetOffset := (entropy[13] % (datasetExtraItems + 1)) * cacheLineSize
	s.eMask[0] = floatMask(entropy[14])
	s.eMask[1] = floatMask(entropy[15])

	s.r = [8]uint64{}
	spAddr0, spAddr1 := uint64(mx), uint64(ma)
	var rl [8]uint64
	for ic := 0; ic < programIterations; ic++ {
		spMix := s.r[readReg[0]] ^ s.r[readReg[1]]
		spAddr0 ^= spMix
		spAddr0 &= scratchpadL3Mask64
		spAddr1 ^= spMix >> 32
		spAddr1 &= scratchpadL3Mask64

		for i := range 8 {
			s.r[i] ^= s.load64(uint32(spAddr0) + 8*uint32(i))
		}
		for i := range 4 {
			s.f[i][0], s.f[i][1] = s.loadF(uint32(spAddr1) + 8*uint32(i))
		}
		for i := range 4 {
			lo, hi := s.loadF(uint32(spAddr1) + 8*uint32(4+i))
			s.e[i][0] = maskRegisterExponentMantissa(lo, s.eMask[0])
			s.e[i][1] = maskRegisterExponentMantissa(hi, s.eMask[1])
		}

		s.execute()

		mx ^= uint32(s.r[readReg[2]] ^ s.r[readReg[3]])
		mx &= cacheLineAlignMask
		c.initDatasetItem(&rl, (datasetOffset+uint64(ma))/cacheLineSize)
		for i := range 8 {
			s.r[i] ^= rl[i]
		}
		mx, ma = ma, mx

		for i := range 8 {
			binary.LittleEndian.PutUint64(s.pad[spAddr1+8*uint64(i):], s.r[i])
		}
		for i := range 4 {
			lo := math.Float64bits(s.f[i][0]) ^ math.Float64bits(s.e[i][0])
			hi := math.Float64bits(s.f[i][1]) ^ math.Float64bits(s.e[i][1])
			s.f[i][0], s.f[i][1] = math.Float64frombits(lo), math.Float64frombits(hi)
			binary.LittleEndian.PutUint64(s.pad[spAddr0+16*uint64(i):], lo)
			binary.LittleEndian.PutUint64(s.pad[spAddr0+16*uint64(i)+8:], hi)
		}
		spAddr0, spAddr1 = 0, 0
	}
}

// registerFile serialises r, f, e, a (tevador RegisterFile, 256 bytes).
func (s *vmState) registerFile(out *[256]byte) {
	for i := range 8 {
		binary.LittleEndian.PutUint64(out[8*i:], s.r[i])
	}
	for i := range 4 {
		binary.LittleEndian.PutUint64(out[64+16*i:], math.Float64bits(s.f[i][0]))
		binary.LittleEndian.PutUint64(out[64+16*i+8:], math.Float64bits(s.f[i][1]))
		binary.LittleEndian.PutUint64(out[128+16*i:], math.Float64bits(s.e[i][0]))
		binary.LittleEndian.PutUint64(out[128+16*i+8:], math.Float64bits(s.e[i][1]))
		binary.LittleEndian.PutUint64(out[192+16*i:], math.Float64bits(s.a[i][0]))
		binary.LittleEndian.PutUint64(out[192+16*i+8:], math.Float64bits(s.a[i][1]))
	}
}

// hash computes RandomX(input) with cache c (tevador randomx_calculate_hash).
func (s *vmState) hash(c *cache, input []byte) [HashSize]byte {
	seed := blake2bSum512(input)
	fillAes1Rx4(&seed, s.pad)
	s.fprc = 0
	var rf [256]byte
	for chain := 0; chain < programCount-1; chain++ {
		s.run(c, &seed)
		s.registerFile(&rf)
		seed = blake2bSum512(rf[:])
	}
	s.run(c, &seed)
	s.registerFile(&rf)
	aHash := hashAes1Rx4(s.pad)
	copy(rf[192:], aHash[:])
	return blake2bSum256(rf[:])
}
