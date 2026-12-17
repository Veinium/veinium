// Package randomx is a pure-Go (no cgo, no assembly) RandomX v1 verifier in light mode, bit-exact with
// tevador/RandomX for the Monero parameters, plus a Monero block-blob parser (moneroparent.go) for
// merged-mining proofs.
//
// The algorithm code is ported from git.gammaspectra.live/P2Pool/go-randomx (BSD-3-Clause, Copyright (c)
// 2025 WeebDataHoarder, DERO Foundation; see LICENSE.go-randomx), reduced to its portable interpreter path,
// with constants and control flow checked against tevador/RandomX (BSD-3-Clause, Copyright (c) 2018-2019
// tevador). The Argon2d fill is ported from golang.org/x/crypto/argon2 (BSD-3-Clause, The Go Authors; see
// LICENSE.golang). See DESIGN.md.
package randomx

// RandomX v1 parameters as used by Monero since 2019-11-30 (tevador/RandomX src/configuration.h).
const (
	argonMemoryBlocks = 262144 // 256 MiB of 1 KiB Argon2 blocks
	argonIterations   = 3
	argonLanes        = 1
	argonSalt         = "RandomX\x03"

	cacheAccesses      = 8
	superscalarLatency = 170

	datasetBaseSize  = 2147483648
	datasetExtraSize = 33554368

	programSize       = 256
	programIterations = 2048
	programCount      = 8

	scratchpadL3 = 2097152
	scratchpadL2 = 262144
	scratchpadL1 = 16384

	jumpBits   = 8
	jumpOffset = 8

	cacheLineSize = 64
	cacheSize     = argonMemoryBlocks * 1024 // bytes

	// HashSize is the size of a RandomX hash.
	HashSize = 32
)

// Derived masks.
const (
	scratchpadL1Mask   = (scratchpadL1/8 - 1) * 8
	scratchpadL2Mask   = (scratchpadL2/8 - 1) * 8
	scratchpadL3Mask   = (scratchpadL3/8 - 1) * 8
	scratchpadL3Mask64 = (scratchpadL3/64 - 1) * 64
	cacheLineAlignMask = (datasetBaseSize - 1) &^ (cacheLineSize - 1)
	datasetExtraItems  = datasetExtraSize / cacheLineSize
	conditionMask      = (1 << jumpBits) - 1
	storeL3Condition   = 14
	cacheMask          = cacheSize/cacheLineSize - 1
)

// AES keys and states (tevador/RandomX src/aes_hash.cpp). tevador lists each key as rx_set_int_vec_i128(i3, i2,
// i1, i0), highest word first; here each key is stored word 0 first (little-endian lane order).
var (
	// AesHash1R state0..3 = Blake2b-512("RandomX AesHash1R state")
	aesHash1RState = [4][4]uint32{
		{0x92b52c0d, 0x9fa856de, 0xcc82db47, 0xd7983aad},
		{0x338d996e, 0x15c7b798, 0xf59e125a, 0xace78057},
		{0x6a770017, 0xae62c7d0, 0x5079506b, 0xe8a07ce4},
		{0x630a240c, 0x07ad828d, 0x79a10005, 0x7e994948},
	}
	// AesHash1R xkey0, xkey1 = Blake2b-256("RandomX AesHash1R xkeys")
	aesHash1RXKeys = [2][4]uint32{
		{0xf6fa8389, 0x8b24949f, 0x90dc56bf, 0x06890201},
		{0x61b263d1, 0x51f4e03c, 0xee1043c6, 0xed18f99b},
	}
	// AesGenerator1R key0..3 = Blake2b-512("RandomX AesGenerator1R keys")
	aesGen1RKeys = [4][4]uint32{
		{0x6daca553, 0x62716609, 0xdbb5552b, 0xb4f44917},
		{0x6d7caf07, 0x846a710d, 0x1725d378, 0x0da1dc4e},
		{0x3f1262f1, 0x9f947ec6, 0xf4c0794f, 0x3e20e345},
		{0x6aef8135, 0xb1ba317c, 0x16314c88, 0x49169154},
	}
	// AesGenerator4R key0..3 = Blake2b-512("RandomX AesGenerator4R keys 0-3"), key4..7 = "... keys 4-7"
	aesGen4RKeys = [8][4]uint32{
		{0x6421aadd, 0xd1833ddb, 0x2f546d2b, 0x99e5d23f},
		{0xb20e3450, 0xb6913f55, 0x06f79d53, 0xa5dfcde5},
		{0x5c3ed904, 0x515e7baf, 0x0aa4679f, 0x171c02bf},
		{0x85623763, 0xe78f5d08, 0xcd673785, 0xd8ded291},
		{0xb5826f73, 0xe3d6a7a6, 0x3d518b6d, 0x229effb4},
		{0xc7566bf3, 0x9c10b3d9, 0xe9024d4e, 0xb272b7d2},
		{0xf273c9e7, 0xf765a38b, 0x2ba9660a, 0xf63befa7},
		{0x7a7cd609, 0x915839de, 0x0c06d1fd, 0xc0b0762d},
	}
)

// SuperscalarHash register initialisation constants (tevador/RandomX src/dataset.cpp).
var superscalarConst = [8]uint64{
	6364136223846793005,
	9298411001130361340,
	12065312585734608966,
	9306329213124626780,
	5281919268842080866,
	10536153434571861004,
	3398623926847679864,
	9549104520008361294,
}
