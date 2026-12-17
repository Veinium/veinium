// SuperscalarHash program generator and interpreter.
// Ported from git.gammaspectra.live/P2Pool/go-randomx superscalar.go, superscalar_instruction.go,
// superscalar_exec.go and internal/blake2 (BSD-3-Clause, Copyright (c) 2019 DERO Foundation,
// Copyright (c) 2025 WeebDataHoarder; see LICENSE.go-randomx), which follow tevador/RandomX
// src/superscalar.cpp. Identifiers made unexported; JIT and inline-VM paths removed.

package randomx

import (
	"encoding/binary"
	"math/bits"
)

// blakeGenerator is tevador's Blake2Generator: Blake2b-512 stream seeded by (seed[:60], nonce).
type blakeGenerator struct {
	state [blake2bSize]byte
	i     int
}

func newBlakeGenerator(seed []byte, nonce uint32) *blakeGenerator {
	g := &blakeGenerator{i: blake2bSize}
	copy(g.state[:60], seed)
	binary.LittleEndian.PutUint32(g.state[60:], nonce)
	return g
}

func (g *blakeGenerator) getByte() byte {
	if g.i+1 > len(g.state) {
		g.state = blake2bSum512(g.state[:])
		g.i = 0
	}
	v := g.state[g.i]
	g.i++
	return v
}

func (g *blakeGenerator) getUint32() uint32 {
	if g.i+4 > len(g.state) {
		g.state = blake2bSum512(g.state[:])
		g.i = 0
	}
	v := binary.LittleEndian.Uint32(g.state[g.i:])
	g.i += 4
	return v
}

type executionPort byte

const (
	portNull executionPort = 0
	portP0   executionPort = 1
	portP1   executionPort = 2
	portP5   executionPort = 4
	portP01                = portP0 | portP1
	portP05                = portP0 | portP5
	portP015               = portP0 | portP1 | portP5
)

type macroOp struct {
	size      int
	latency   int
	uop1      executionPort
	uop2      executionPort
	dependent bool
}

func (m *macroOp) isSimple() bool     { return m.uop2 == portNull }
func (m *macroOp) isEliminated() bool { return m.uop1 == portNull }

var (
	mopAddRR    = macroOp{3, 1, portP015, portNull, false}
	mopSubRR    = macroOp{3, 1, portP015, portNull, false}
	mopXorRR    = macroOp{3, 1, portP015, portNull, false}
	mopImulR    = macroOp{3, 4, portP1, portP5, false}
	mopMulR     = macroOp{3, 4, portP1, portP5, false}
	mopMovRR    = macroOp{3, 0, portNull, portNull, false}
	mopImulRDep = macroOp{3, 3, portP1, portNull, true}
	mopLeaSIB   = macroOp{4, 1, portP01, portNull, false}
	mopImulRR   = macroOp{4, 3, portP1, portNull, false}
	mopRorRI    = macroOp{4, 1, portP05, portNull, false}
	mopAddRI    = macroOp{7, 1, portP015, portNull, false}
	mopXorRI    = macroOp{7, 1, portP015, portNull, false}
	mopMovRI64  = macroOp{10, 1, portP015, portNull, false}
	_           = mopAddRR
)

const (
	ssISUB_R   = 0
	ssIXOR_R   = 1
	ssIADD_RS  = 2
	ssIMUL_R   = 3
	ssIROR_C   = 4
	ssIADD_C7  = 5
	ssIXOR_C7  = 6
	ssIADD_C8  = 7
	ssIXOR_C8  = 8
	ssIADD_C9  = 9
	ssIXOR_C9  = 10
	ssIMULH_R  = 11
	ssISMULH_R = 12
	ssIMUL_RCP = 13
	ssNOP      = 0xFE
)

type ssInstrInfo struct {
	opcode   byte
	uop      macroOp
	srcOp    int
	resultOp int
	dstOp    int
	uops     []macroOp
}

func (ins *ssInstrInfo) uopCount() int {
	if len(ins.uops) != 0 {
		return len(ins.uops)
	}
	if ins.opcode == ssNOP {
		return 0
	}
	return 1
}

var (
	infoISUB_R   = ssInstrInfo{opcode: ssISUB_R, uop: mopSubRR, srcOp: 0}
	infoIXOR_R   = ssInstrInfo{opcode: ssIXOR_R, uop: mopXorRR, srcOp: 0}
	infoIADD_RS  = ssInstrInfo{opcode: ssIADD_RS, uop: mopLeaSIB, srcOp: 0}
	infoIMUL_R   = ssInstrInfo{opcode: ssIMUL_R, uop: mopImulRR, srcOp: 0}
	infoIROR_C   = ssInstrInfo{opcode: ssIROR_C, uop: mopRorRI, srcOp: -1}
	infoIADD_C7  = ssInstrInfo{opcode: ssIADD_C7, uop: mopAddRI, srcOp: -1}
	infoIXOR_C7  = ssInstrInfo{opcode: ssIXOR_C7, uop: mopXorRI, srcOp: -1}
	infoIADD_C8  = ssInstrInfo{opcode: ssIADD_C8, uop: mopAddRI, srcOp: -1}
	infoIXOR_C8  = ssInstrInfo{opcode: ssIXOR_C8, uop: mopXorRI, srcOp: -1}
	infoIADD_C9  = ssInstrInfo{opcode: ssIADD_C9, uop: mopAddRI, srcOp: -1}
	infoIXOR_C9  = ssInstrInfo{opcode: ssIXOR_C9, uop: mopXorRI, srcOp: -1}
	infoIMULH_R  = ssInstrInfo{opcode: ssIMULH_R, uops: []macroOp{mopMovRR, mopMulR, mopMovRR}, resultOp: 1, dstOp: 0, srcOp: 1}
	infoISMULH_R = ssInstrInfo{opcode: ssISMULH_R, uops: []macroOp{mopMovRR, mopImulR, mopMovRR}, resultOp: 1, dstOp: 0, srcOp: 1}
	infoIMUL_RCP = ssInstrInfo{opcode: ssIMUL_RCP, uops: []macroOp{mopMovRI64, mopImulRDep}, resultOp: 1, dstOp: 1, srcOp: -1}
	infoNOP      = ssInstrInfo{opcode: ssNOP}
)

var (
	slot3  = []*ssInstrInfo{&infoISUB_R, &infoIXOR_R}
	slot3L = []*ssInstrInfo{&infoISUB_R, &infoIXOR_R, &infoIMULH_R, &infoISMULH_R}
	slot4  = []*ssInstrInfo{&infoIROR_C, &infoIADD_RS}
	slot7  = []*ssInstrInfo{&infoIXOR_C7, &infoIADD_C7}
	slot8  = []*ssInstrInfo{&infoIXOR_C8, &infoIADD_C8}
	slot9  = []*ssInstrInfo{&infoIXOR_C9, &infoIADD_C9}
	slot10 = []*ssInstrInfo{&infoIMUL_RCP}
)

type decoderType int

const (
	decoder484 decoderType = iota
	decoder7333
	decoder3733
	decoder493
	decoder4444
	decoder3310
)

var decoderSlots = [][]int{{4, 8, 4}, {7, 3, 3, 3}, {3, 7, 3, 3}, {4, 9, 3}, {4, 4, 4, 4}, {3, 3, 10}}

func (d decoderType) size() int { return len(decoderSlots[d]) }

func fetchNextDecoder(ins *ssInstrInfo, cycle, mulCount int, gen *blakeGenerator) decoderType {
	if ins.opcode == ssIMULH_R || ins.opcode == ssISMULH_R {
		return decoder3310
	}
	if mulCount < cycle+1 {
		return decoder4444
	}
	if ins.opcode == ssIMUL_RCP {
		if gen.getByte()&1 == 1 {
			return decoder484
		}
		return decoder493
	}
	switch gen.getByte() & 3 {
	case 0:
		return decoder484
	case 1:
		return decoder7333
	case 2:
		return decoder3733
	default:
		return decoder493
	}
}

type ssInstruction struct {
	opcode           byte
	dst              uint8
	src              uint8
	mod              byte
	imm32            uint32
	imm64            uint64
	opGroup          int
	opGroupPar       int32
	groupParIsSource bool
	canReuse         bool
	info             *ssInstrInfo
}

func (s *ssInstruction) reset() {
	s.opcode = 99
	s.src = 0xff
	s.dst = 0xff
	s.canReuse = false
	s.groupParIsSource = false
}

func (s *ssInstruction) create(info *ssInstrInfo, gen *blakeGenerator) {
	s.reset()
	s.info = info
	s.opGroupPar = -1
	s.opcode = info.opcode
	switch info.opcode {
	case ssISUB_R:
		s.mod, s.imm32 = 0, 0
		s.opGroup = ssIADD_RS
		s.groupParIsSource = true
	case ssIXOR_R:
		s.mod, s.imm32 = 0, 0
		s.opGroup = ssIXOR_R
		s.groupParIsSource = true
	case ssIADD_RS:
		s.mod = gen.getByte()
		s.imm32 = uint32((s.mod >> 2) % 4)
		s.opGroup = ssIADD_RS
		s.groupParIsSource = true
	case ssIMUL_R:
		s.mod, s.imm32 = 0, 0
		s.opGroup = ssIMUL_R
		s.groupParIsSource = true
	case ssIROR_C:
		s.mod = 0
		for s.imm32 = 0; s.imm32 == 0; {
			s.imm32 = uint32(gen.getByte() & 63)
		}
		s.opGroup = ssIROR_C
		s.opGroupPar = -1
	case ssIADD_C7, ssIADD_C8, ssIADD_C9:
		s.mod = 0
		s.imm32 = gen.getUint32()
		s.opGroup = ssIADD_C7
		s.opGroupPar = -1
	case ssIXOR_C7, ssIXOR_C8, ssIXOR_C9:
		s.mod = 0
		s.imm32 = gen.getUint32()
		s.opGroup = ssIXOR_C7
		s.opGroupPar = -1
	case ssIMULH_R:
		s.canReuse = true
		s.mod, s.imm32 = 0, 0
		s.opGroup = ssIMULH_R
		s.opGroupPar = int32(gen.getUint32())
	case ssISMULH_R:
		s.canReuse = true
		s.mod, s.imm32 = 0, 0
		s.opGroup = ssISMULH_R
		s.opGroupPar = int32(gen.getUint32())
	case ssIMUL_RCP:
		s.mod = 0
		for {
			s.imm32 = gen.getUint32()
			if !isZeroOrPowerOf2(s.imm32) {
				break
			}
		}
		s.imm64 = reciprocal(s.imm32)
		s.opGroup = ssIMUL_RCP
	default:
		panic("randomx: bad superscalar opcode")
	}
}

func (s *ssInstruction) createForSlot(gen *blakeGenerator, slotSize int, dec decoderType, last bool) {
	switch slotSize {
	case 3:
		if last {
			s.create(slot3L[gen.getByte()&3], gen)
		} else {
			s.create(slot3[gen.getByte()&1], gen)
		}
	case 4:
		if dec == decoder4444 && !last {
			s.create(&infoIMUL_R, gen)
		} else {
			s.create(slot4[gen.getByte()&1], gen)
		}
	case 7:
		s.create(slot7[gen.getByte()&1], gen)
	case 8:
		s.create(slot8[gen.getByte()&1], gen)
	case 9:
		s.create(slot9[gen.getByte()&1], gen)
	case 10:
		s.create(slot10[0], gen)
	default:
		panic("randomx: bad superscalar slot")
	}
}

type ssRegister struct {
	latency     int
	lastOpGroup int
	lastOpPar   int32
}

const (
	registerNeedsDisplacement = 5 // x86 r13
	lookForwardCycles         = 4
	maxThrowawayCount         = 256
)

func selectRegister(avail []uint8, gen *blakeGenerator, reg *uint8) bool {
	if len(avail) == 0 {
		return false
	}
	index := 0
	if len(avail) > 1 {
		index = int(gen.getUint32() % uint32(len(avail)))
	}
	*reg = avail[index]
	return true
}

func (s *ssInstruction) selectSource(cycle int, regs *[8]ssRegister, gen *blakeGenerator) bool {
	avail := make([]uint8, 0, 8)
	for i := range regs {
		if regs[i].latency <= cycle {
			avail = append(avail, uint8(i))
		}
	}
	if len(avail) == 2 && s.opcode == ssIADD_RS {
		if avail[0] == registerNeedsDisplacement || avail[1] == registerNeedsDisplacement {
			s.src = registerNeedsDisplacement
			s.opGroupPar = int32(s.src)
			return true
		}
	}
	if selectRegister(avail, gen, &s.src) {
		if s.groupParIsSource {
			s.opGroupPar = int32(s.src)
		}
		return true
	}
	return false
}

func (s *ssInstruction) selectDestination(cycle int, allowChainedMul bool, regs *[8]ssRegister, gen *blakeGenerator) bool {
	avail := make([]uint8, 0, 8)
	for i := range regs {
		if regs[i].latency <= cycle && (s.canReuse || uint8(i) != s.src) &&
			(allowChainedMul || s.opGroup != ssIMUL_R || regs[i].lastOpGroup != ssIMUL_R) &&
			(regs[i].lastOpGroup != s.opGroup || regs[i].lastOpPar != s.opGroupPar) &&
			(s.opcode != ssIADD_RS || i != registerNeedsDisplacement) {
			avail = append(avail, uint8(i))
		}
	}
	return selectRegister(avail, gen, &s.dst)
}

func scheduleUop(uop executionPort, portBusy [][3]int, cycle int, commit bool) int {
	for ; cycle < len(portBusy); cycle++ {
		if uop&portP5 != 0 && portBusy[cycle][2] == 0 {
			if commit {
				portBusy[cycle][2] = int(uop)
			}
			return cycle
		}
		if uop&portP0 != 0 && portBusy[cycle][0] == 0 {
			if commit {
				portBusy[cycle][0] = int(uop)
			}
			return cycle
		}
		if uop&portP1 != 0 && portBusy[cycle][1] == 0 {
			if commit {
				portBusy[cycle][1] = int(uop)
			}
			return cycle
		}
	}
	return -1
}

func scheduleMop(mop *macroOp, portBusy [][3]int, cycle, depCycle int, commit bool) int {
	if mop.dependent {
		cycle = max(cycle, depCycle)
	}
	if mop.isEliminated() {
		return cycle
	}
	if mop.isSimple() {
		return scheduleUop(mop.uop1, portBusy, cycle, commit)
	}
	for ; cycle < len(portBusy); cycle++ {
		c1 := scheduleUop(mop.uop1, portBusy, cycle, false)
		c2 := scheduleUop(mop.uop2, portBusy, cycle, false)
		if c1 >= 0 && c1 == c2 {
			if commit {
				scheduleUop(mop.uop1, portBusy, cycle, true)
				scheduleUop(mop.uop2, portBusy, cycle, true)
			}
			return c1
		}
	}
	return -1
}

// ssOp is one executable SuperscalarHash instruction.
type ssOp struct {
	op       uint8
	dst, src uint8
	imm      uint64
}

const (
	xISUB_R = iota
	xIXOR_R
	xIADD_RS
	xIMUL_R
	xIROR_C
	xIADD_C
	xIXOR_C
	xIMULH_R
	xISMULH_R
	xIMUL_RCP
)

// ssProgram is a generated SuperscalarHash program plus its address register.
type ssProgram struct {
	ops        []ssOp
	addressReg uint8
	instrCount int
}

// generateSuperscalar builds one SuperscalarHash program (tevador generateSuperscalar).
func generateSuperscalar(gen *blakeGenerator) ssProgram {
	cycleMapSize := superscalarLatency + 4
	portBusy := make([][3]int, cycleMapSize)
	var regs [8]ssRegister

	cycle, depCycle, mulCount := 0, 0, 0
	portsSaturated := false
	programSize := 0
	macroOpIndex := 0
	throwAwayCount := 0
	maxSize := 3*superscalarLatency + 2

	program := make([]ssInstruction, 0, maxSize)
	sins := &ssInstruction{info: &infoNOP}

	for decodeCycle := 0; decodeCycle < superscalarLatency && !portsSaturated && programSize < maxSize; decodeCycle++ {
		dec := fetchNextDecoder(sins.info, decodeCycle, mulCount, gen)
		bufferIndex := 0
		for bufferIndex < dec.size() {
			topCycle := cycle
			if macroOpIndex >= sins.info.uopCount() {
				if portsSaturated || programSize >= maxSize {
					break
				}
				sins.createForSlot(gen, decoderSlots[dec][bufferIndex], dec, len(decoderSlots[dec]) == bufferIndex+1)
				macroOpIndex = 0
			}
			mop := sins.info.uop
			if sins.info.uopCount() != 1 {
				mop = sins.info.uops[macroOpIndex]
			}
			scheduleCycle := scheduleMop(&mop, portBusy, cycle, depCycle, false)
			if scheduleCycle < 0 {
				portsSaturated = true
				break
			}
			if macroOpIndex == sins.info.srcOp {
				forward := 0
				for ; forward < lookForwardCycles && !sins.selectSource(scheduleCycle, &regs, gen); forward++ {
					scheduleCycle++
					cycle++
				}
				if forward == lookForwardCycles {
					if throwAwayCount < maxThrowawayCount {
						throwAwayCount++
						macroOpIndex = sins.info.uopCount()
						continue
					}
					sins.info = &infoNOP
					break
				}
			}
			if macroOpIndex == sins.info.dstOp {
				forward := 0
				for ; forward < lookForwardCycles && !sins.selectDestination(scheduleCycle, throwAwayCount > 0, &regs, gen); forward++ {
					scheduleCycle++
					cycle++
				}
				if forward == lookForwardCycles {
					if throwAwayCount < maxThrowawayCount {
						throwAwayCount++
						macroOpIndex = sins.info.uopCount()
						continue
					}
					sins.info = &infoNOP
					break
				}
			}
			throwAwayCount = 0
			scheduleCycle = scheduleMop(&mop, portBusy, scheduleCycle, scheduleCycle, true)
			if scheduleCycle < 0 {
				portsSaturated = true
				break
			}
			depCycle = scheduleCycle + mop.latency
			if macroOpIndex == sins.info.resultOp {
				r := &regs[sins.dst]
				r.latency = depCycle
				r.lastOpGroup = sins.opGroup
				r.lastOpPar = sins.opGroupPar
			}
			bufferIndex++
			macroOpIndex++
			if scheduleCycle >= superscalarLatency {
				portsSaturated = true
			}
			cycle = topCycle
			if macroOpIndex >= sins.info.uopCount() {
				if sins.src == 0xff {
					sins.src = sins.dst
				}
				program = append(program, *sins)
				programSize++
				switch sins.opcode {
				case ssIMUL_R, ssIMULH_R, ssISMULH_R, ssIMUL_RCP:
					mulCount++
				}
			}
		}
		cycle++
	}

	// Address register = the register with the longest ASIC latency (first one on ties).
	var asicLatencies [8]int
	for i := range program {
		lastDst := asicLatencies[program[i].dst] + 1
		lastSrc := 0
		if program[i].dst != program[i].src {
			lastSrc = asicLatencies[program[i].src] + 1
		}
		asicLatencies[program[i].dst] = max(lastDst, lastSrc)
	}
	maxLat, addressReg := 0, 0
	for i, l := range asicLatencies {
		if l > maxLat {
			maxLat, addressReg = l, i
		}
	}

	p := ssProgram{addressReg: uint8(addressReg), instrCount: len(program), ops: make([]ssOp, 0, len(program))}
	for i := range program {
		s := &program[i]
		o := ssOp{dst: s.dst & 7, src: s.src & 7}
		switch s.opcode {
		case ssISUB_R:
			o.op = xISUB_R
		case ssIXOR_R:
			o.op = xIXOR_R
		case ssIADD_RS:
			o.op, o.imm = xIADD_RS, uint64(s.imm32)
		case ssIMUL_R:
			o.op = xIMUL_R
		case ssIROR_C:
			o.op, o.imm = xIROR_C, uint64(s.imm32)
		case ssIADD_C7, ssIADD_C8, ssIADD_C9:
			o.op, o.imm = xIADD_C, signExtend2sCompl(s.imm32)
		case ssIXOR_C7, ssIXOR_C8, ssIXOR_C9:
			o.op, o.imm = xIXOR_C, signExtend2sCompl(s.imm32)
		case ssIMULH_R:
			o.op = xIMULH_R
		case ssISMULH_R:
			o.op = xISMULH_R
		case ssIMUL_RCP:
			o.op, o.imm = xIMUL_RCP, s.imm64
		default:
			continue
		}
		p.ops = append(p.ops, o)
	}
	return p
}

// execute runs the program on the register line.
func (p *ssProgram) execute(r *[8]uint64) {
	for _, in := range p.ops {
		switch in.op {
		case xISUB_R:
			r[in.dst] -= r[in.src]
		case xIXOR_R:
			r[in.dst] ^= r[in.src]
		case xIADD_RS:
			r[in.dst] += r[in.src] << in.imm
		case xIMUL_R:
			r[in.dst] *= r[in.src]
		case xIROR_C:
			r[in.dst] = bits.RotateLeft64(r[in.dst], -int(in.imm))
		case xIADD_C:
			r[in.dst] += in.imm
		case xIXOR_C:
			r[in.dst] ^= in.imm
		case xIMULH_R:
			r[in.dst], _ = bits.Mul64(r[in.dst], r[in.src])
		case xISMULH_R:
			r[in.dst] = smulh(int64(r[in.dst]), int64(r[in.src]))
		case xIMUL_RCP:
			r[in.dst] *= in.imm
		}
	}
}

func isZeroOrPowerOf2(x uint32) bool { return x&(x-1) == 0 }

func signExtend2sCompl(x uint32) uint64 { return uint64(int64(int32(x))) }

// reciprocal returns 2^x / divisor for the highest x such that the result fits in 64 bits
// (divisor must not be 0 or a power of 2).
func reciprocal(divisor uint32) uint64 {
	const p2exp63 = uint64(1) << 63
	q := p2exp63 / uint64(divisor)
	r := p2exp63 % uint64(divisor)
	shift := bits.Len32(divisor)
	return (q << shift) + ((r << shift) / uint64(divisor))
}

// smulh is the high 64 bits of the signed 128-bit product.
func smulh(a, b int64) uint64 {
	hi, _ := bits.Mul64(uint64(a), uint64(b))
	t1 := (a >> 63) & b
	t2 := (b >> 63) & a
	return uint64(int64(hi) - t1 - t2)
}
