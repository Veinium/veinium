package types

import "math/bits"

// Algorithm ids (SPEC §1). The id is stored in header version bits 8..11, so at most 16 ids can ever exist;
// ids >= NumAlgos are invalid. Which algos are allowed on a network, and from which height, is a consensus
// parameter (consensus.Params.AlgoActivation), not a property of the registry.
const (
	AlgoSHA256D     = 0
	AlgoScrypt      = 1
	AlgoKawPow      = 2
	AlgoX11         = 3
	AlgoGroestl     = 4
	AlgoEquihash200 = 5
	AlgoEquihash144 = 6
	AlgoRandomX     = 7
	AlgoSHA512256D  = 8
	AlgoSkein       = 9
	AlgoQubit       = 10
	AlgoOdocrypt    = 11
	AlgoFiroPow     = 12
	NumAlgos        = 13

	// MaxAlgoID is the largest id the header version can carry (4 bits).
	MaxAlgoID = 15
)

// Hardware families.
const (
	FamilyASIC = 0
	FamilyGPU  = 1
	FamilyCPU  = 2
	// NumFamilies is the number of hardware families.
	NumFamilies = 3
)

// ParentFormat is the byte format of the parent proof of work carried by an AuxPoW (SPEC §3): it decides how
// AuxPow.ParentHeader and AuxPow.ParentCoinbase are parsed and how the parent PoW hash is computed.
type ParentFormat uint8

const (
	// ParentBitcoin80: 80-byte Bitcoin-style header, Bitcoin coinbase/merkle tree (sha256d, scrypt, x11, groestl,
	// sha512256d, skein, qubit, odocrypt).
	ParentBitcoin80 ParentFormat = iota
	// ParentKawPow: 80-byte Ravencoin header | nHeight u32 | nNonce64 u64 | mixHash[32] (124 bytes). Also the
	// FiroPoW parent format (Firo serializes ProgPoW headers exactly like Ravencoin).
	ParentKawPow
	// ParentZcash: Zcash-family header (140 bytes + CompactSize + Equihash solution), per-coin personalization.
	ParentZcash
	// ParentMonero: RandomX seed hash + Monero hashing blob, miner tx and tree-hash branch.
	ParentMonero
)

func (f ParentFormat) String() string {
	switch f {
	case ParentBitcoin80:
		return "bitcoin80"
	case ParentKawPow:
		return "kawpow"
	case ParentZcash:
		return "zcash"
	case ParentMonero:
		return "monero"
	}
	return "unknown"
}

// AlgoInfo describes one proof-of-work algorithm (static registry, identical on every network).
type AlgoInfo struct {
	ID     int
	Name   string
	Family int
	// Parent is the AuxPoW parent PoW format.
	Parent ParentFormat
	// Direct reports whether the algo can be mined directly over the 80-byte Veinium header (getblocktemplate).
	// Only bitcoin80-family algos can; the others are merged-mined only (createauxblock).
	Direct bool
	// EquihashN/EquihashK are the Equihash parameters (ParentZcash algos only).
	EquihashN, EquihashK int
}

// Algos is the algorithm registry, indexed by id.
var Algos = [NumAlgos]AlgoInfo{
	{ID: AlgoSHA256D, Name: "sha256d", Family: FamilyASIC, Parent: ParentBitcoin80, Direct: true},
	{ID: AlgoScrypt, Name: "scrypt", Family: FamilyASIC, Parent: ParentBitcoin80, Direct: true},
	{ID: AlgoKawPow, Name: "kawpow", Family: FamilyGPU, Parent: ParentKawPow},
	{ID: AlgoX11, Name: "x11", Family: FamilyASIC, Parent: ParentBitcoin80, Direct: true},
	{ID: AlgoGroestl, Name: "groestl", Family: FamilyGPU, Parent: ParentBitcoin80, Direct: true},
	{ID: AlgoEquihash200, Name: "equihash200", Family: FamilyASIC, Parent: ParentZcash, EquihashN: 200, EquihashK: 9},
	{ID: AlgoEquihash144, Name: "equihash144", Family: FamilyGPU, Parent: ParentZcash, EquihashN: 144, EquihashK: 5},
	{ID: AlgoRandomX, Name: "randomx", Family: FamilyCPU, Parent: ParentMonero},
	// 2026-12-16 additions (testnet/regtest activation; mainnet later by activation height). Families are
	// conservative: an algo with known ASICs counts as ASIC even when GPUs/FPGAs still mine it.
	{ID: AlgoSHA512256D, Name: "sha512256d", Family: FamilyASIC, Parent: ParentBitcoin80, Direct: true}, // Radiant
	{ID: AlgoSkein, Name: "skein", Family: FamilyASIC, Parent: ParentBitcoin80, Direct: true},           // DigiByte, Myriad
	{ID: AlgoQubit, Name: "qubit", Family: FamilyASIC, Parent: ParentBitcoin80, Direct: true},           // DigiByte, Myriad
	{ID: AlgoOdocrypt, Name: "odocrypt", Family: FamilyGPU, Parent: ParentBitcoin80, Direct: true},      // DigiByte (FPGA/GPU)
	{ID: AlgoFiroPow, Name: "firopow", Family: FamilyGPU, Parent: ParentKawPow},                         // Firo
}

// ValidAlgo reports whether algo is a registered id.
func ValidAlgo(algo int) bool { return algo >= 0 && algo < NumAlgos }

// Algo returns the registry entry of algo (ok false for an unknown id).
func Algo(algo int) (AlgoInfo, bool) {
	if !ValidAlgo(algo) {
		return AlgoInfo{ID: algo, Name: "unknown", Family: -1}, false
	}
	return Algos[algo], true
}

// AlgoFamily maps an algo id to its hardware family (-1 if unknown).
func AlgoFamily(algo int) int {
	if !ValidAlgo(algo) {
		return -1
	}
	return Algos[algo].Family
}

// AlgoName returns the algo name ("unknown" for an unknown id).
func AlgoName(algo int) string {
	if !ValidAlgo(algo) {
		return "unknown"
	}
	return Algos[algo].Name
}

// AlgoFromName parses an algo name (exact, lower case).
func AlgoFromName(s string) (int, bool) {
	for _, a := range Algos {
		if a.Name == s {
			return a.ID, true
		}
	}
	return -1, false
}

// AlgoParentFormat returns the AuxPoW parent format of algo.
func AlgoParentFormat(algo int) ParentFormat {
	if !ValidAlgo(algo) {
		return ParentFormat(255)
	}
	return Algos[algo].Parent
}

// AlgoDirect reports whether algo can be mined directly over the 80-byte header.
func AlgoDirect(algo int) bool { return ValidAlgo(algo) && Algos[algo].Direct }

// FamilyName returns "asic", "gpu", "cpu" (or "unknown").
func FamilyName(f int) string {
	switch f {
	case FamilyASIC:
		return "asic"
	case FamilyGPU:
		return "gpu"
	case FamilyCPU:
		return "cpu"
	}
	return "unknown"
}

// AlgoMask is a set of algo ids (bit a = algo a).
type AlgoMask uint16

// AllAlgos is the set of every registered algo.
const AllAlgos AlgoMask = 1<<NumAlgos - 1

// MaskOf returns the set of the given algos (unknown ids are ignored).
func MaskOf(algos ...int) AlgoMask {
	var m AlgoMask
	for _, a := range algos {
		if ValidAlgo(a) {
			m |= 1 << uint(a)
		}
	}
	return m
}

// Has reports whether algo is in the set.
func (m AlgoMask) Has(algo int) bool { return ValidAlgo(algo) && m&(1<<uint(algo)) != 0 }

// Count is the number of algos in the set.
func (m AlgoMask) Count() int { return bits.OnesCount16(uint16(m & AllAlgos)) }

// List returns the algos of the set in id order.
func (m AlgoMask) List() []int {
	out := make([]int, 0, m.Count())
	for a := 0; a < NumAlgos; a++ {
		if m.Has(a) {
			out = append(out, a)
		}
	}
	return out
}

// Names returns the algo names of the set in id order.
func (m AlgoMask) Names() []string {
	out := make([]string, 0, m.Count())
	for _, a := range m.List() {
		out = append(out, AlgoName(a))
	}
	return out
}
