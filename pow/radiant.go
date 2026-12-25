package pow

import (
	"crypto/sha512"

	"github.com/Veinium/veinium/core/types"
)

// SHA512256d is Radiant's proof of work (RadiantBlockchain/radiant-node and Radiant-Core, src/hash.h CHash512_256,
// BlockHashCalculator::CalculateBlockHashFromHeader_sha512_256): SHA-512/256 (FIPS 180-4) applied twice to the
// 80-byte Bitcoin-style header. The 32 output bytes are the internal (little-endian) uint256, so String() prints the
// Radiant block hash and the PoW comparison is the Bitcoin one. Radiant txids and merkle nodes stay sha256d.
func SHA512256d(data []byte) types.Hash {
	a := sha512.Sum512_256(data)
	return types.Hash(sha512.Sum512_256(a[:]))
}
