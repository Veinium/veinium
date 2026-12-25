// Package pow: proof-of-work hash functions (SPEC §1, §3.4).
//
// CONTRACT (other packages depend on these signatures):
//
//	Hash(algo int, header []byte) (types.Hash, error)
//	  sha256d / scrypt / x11 / groestl: header = 80 bytes (x11 = Dash X11, groestl = Groestlcoin
//	  Groestl-512 x2 truncated to 32 bytes); returns the PoW hash in internal byte order (compare as a
//	  little-endian 256-bit integer against the target, Bitcoin convention).
//	  kawpow: header = 124 bytes (KawPowHeaderLen):
//	      [0:80)    80-byte Ravencoin-style header: version|prevBlock|merkleRoot|time|bits|nonce32
//	                (nonce32 at [76:80) is NOT part of Ravencoin's KAWPOW serialization and is ignored)
//	      [80:84)   nHeight  uint32 LE
//	      [84:92)   nNonce64 uint64 LE
//	      [92:124)  mixHash  [32]  in Ravencoin serialized (uint256 internal) order
//	  It recomputes the mix from the light cache, returns an error if it differs from the supplied
//	  mixHash, and returns the final KawPow hash in internal byte order. See kawpow.go for byte orders.
//	sha512256d / skein / qubit / odocrypt: header = 80 bytes (Radiant SHA-512/256 x2, DigiByte Skein, Qubit and
//	  Odocrypt with the key taken from the header's own nTime, see pow/dgb and pow/odo).
//	firopow: header = 124 bytes, same layout as kawpow (Firo ProgPoW header with a zero nNonce32), see firopow.go.
//
//	KawPowHeaderHash(header []byte) types.Hash
//	  Ravencoin CBlockHeader::GetKAWPOWHeaderHash(): sha256d(version|prev|merkle|time|bits|nHeight)
//	  (76 bytes; WITHOUT nonce32/nNonce64/mixHash but WITH nHeight). Because nHeight is required the input
//	  is the 124-byte kawpow layout above (at least the first 84 bytes); see kawpow.go.
//
//	KawPowCompute(header80 []byte, height uint32, nonce64 uint64) (mix, final types.Hash, err error)
//	  helper for merged-mining tools (matches tools/mm.KawPowCompute).
//
//	Verify(algo int, header []byte, target *big.Int) (bool, error)
//	  hash interpreted as a little-endian 256-bit integer must be <= target.
package pow

import (
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/scrypt"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow/dgb"
	"github.com/Veinium/veinium/pow/groestl"
	"github.com/Veinium/veinium/pow/odo"
	"github.com/Veinium/veinium/pow/x11"
)

// HeaderLen is the length of a sha256d / scrypt PoW header.
const HeaderLen = 80

var (
	ErrUnknownAlgo  = errors.New("pow: unknown algorithm")
	ErrHeaderLength = errors.New("pow: wrong header length")
	ErrMixMismatch  = errors.New("pow: kawpow mix hash mismatch")
	// ErrNotSupported: the algo exists in the registry but its hash is not wired into Hash (verified through its
	// own parent format instead, or not implemented yet).
	ErrNotSupported = errors.New("pow: algorithm not yet supported by pow.Hash")
)

// Hash computes the PoW hash of header for algo (see package doc).
func Hash(algo int, header []byte) (types.Hash, error) {
	switch algo {
	case types.AlgoSHA256D:
		if len(header) != HeaderLen {
			return types.Hash{}, fmt.Errorf("%w: sha256d needs %d bytes, got %d", ErrHeaderLength, HeaderLen, len(header))
		}
		return types.DoubleSHA256(header), nil
	case types.AlgoScrypt:
		if len(header) != HeaderLen {
			return types.Hash{}, fmt.Errorf("%w: scrypt needs %d bytes, got %d", ErrHeaderLength, HeaderLen, len(header))
		}
		return scryptHash(header)
	case types.AlgoKawPow:
		return kawpowHash(header)
	case types.AlgoX11:
		if len(header) != HeaderLen {
			return types.Hash{}, fmt.Errorf("%w: x11 needs %d bytes, got %d", ErrHeaderLength, HeaderLen, len(header))
		}
		return types.Hash(x11.Sum(header)), nil
	case types.AlgoGroestl:
		if len(header) != HeaderLen {
			return types.Hash{}, fmt.Errorf("%w: groestl needs %d bytes, got %d", ErrHeaderLength, HeaderLen, len(header))
		}
		return types.Hash(groestl.GroestlcoinHash(header)), nil
	case types.AlgoSHA512256D, types.AlgoSkein, types.AlgoQubit, types.AlgoOdocrypt:
		if len(header) != HeaderLen {
			return types.Hash{}, fmt.Errorf("%w: %s needs %d bytes, got %d", ErrHeaderLength, types.AlgoName(algo), HeaderLen, len(header))
		}
		switch algo {
		case types.AlgoSHA512256D:
			return SHA512256d(header), nil
		case types.AlgoSkein:
			return types.Hash(dgb.Skein(header)), nil
		case types.AlgoQubit:
			return types.Hash(dgb.Qubit(header)), nil
		}
		return types.Hash(odo.HeaderHash(header)), nil
	case types.AlgoFiroPow:
		return firopowHash(header)
	case types.AlgoEquihash200, types.AlgoEquihash144, types.AlgoRandomX:
		return types.Hash{}, fmt.Errorf("%w: %s", ErrNotSupported, types.AlgoName(algo))
	}
	return types.Hash{}, fmt.Errorf("%w: %d", ErrUnknownAlgo, algo)
}

// scryptHash = Litecoin PoW: scrypt(N=1024, r=1, p=1, dkLen=32), password = salt = header80.
// The 32 output bytes are taken as-is as the internal (little-endian) hash, like Litecoin's uint256.
func scryptHash(header []byte) (types.Hash, error) {
	k, err := scrypt.Key(header, header, 1024, 1, 1, 32)
	if err != nil {
		return types.Hash{}, err
	}
	var h types.Hash
	copy(h[:], k)
	return h, nil
}

// HashToBig interprets an internal-order hash as a little-endian 256-bit unsigned integer.
func HashToBig(h types.Hash) *big.Int {
	var be [32]byte
	for i := 0; i < 32; i++ {
		be[i] = h[31-i]
	}
	return new(big.Int).SetBytes(be[:])
}

// Verify reports whether the PoW hash of header (little-endian integer) is <= target.
// Errors (wrong length, unknown algo, kawpow mix mismatch) are returned as (false, err).
// For kawpow and firopow the cheap final-hash check against the target is done first, so headers that cannot meet
// the target are rejected without building/using the light cache.
func Verify(algo int, header []byte, target *big.Int) (bool, error) {
	if target == nil || target.Sign() < 0 {
		return false, errors.New("pow: invalid target")
	}
	if algo == types.AlgoKawPow || algo == types.AlgoFiroPow {
		finalNoVerify := KawPowFinalNoVerify
		if algo == types.AlgoFiroPow {
			finalNoVerify = FiroPowFinalNoVerify
		}
		final, err := finalNoVerify(header)
		if err != nil {
			return false, err
		}
		if HashToBig(final).Cmp(target) > 0 {
			return false, nil
		}
	}
	h, err := Hash(algo, header)
	if err != nil {
		return false, err
	}
	return HashToBig(h).Cmp(target) <= 0, nil
}
