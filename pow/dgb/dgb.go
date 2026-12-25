// Package dgb implements the DigiByte multi-algo proof-of-work hashes that Veinium accepts from DigiByte (and
// Myriadcoin) parents: Skein and Qubit. Odocrypt lives in vein/pow/odo.
//
// Definitions (DigiByte-Core/digibyte, src/crypto/hashskein.h and hashqubit.h, CBlockHeader::GetPoWAlgoHash):
//
//	skein = SHA-256(Skein-512-512(header80))                                  (32 bytes)
//	qubit = first 32 bytes of ECHO-512(SIMD-512(SHAvite-3-512(CubeHash-512(Luffa-512(header80)))))
//
// The sphlib primitives are the ones X11 uses (vein/pow/x11/..., verified against the SHA-3 competition KATs).
// Both hashes are compared to the target as a little-endian uint256 (Bitcoin convention), like X11.
// Original vein code (MIT).
package dgb

import (
	"crypto/sha256"

	"github.com/Veinium/veinium/pow/x11/cubehash"
	"github.com/Veinium/veinium/pow/x11/echo"
	"github.com/Veinium/veinium/pow/x11/luffa"
	"github.com/Veinium/veinium/pow/x11/shavite"
	"github.com/Veinium/veinium/pow/x11/simd"
	"github.com/Veinium/veinium/pow/x11/skein"
)

// Skein returns the DigiByte Skein PoW hash of data: SHA-256(Skein-512-512(data)).
func Skein(data []byte) [32]byte {
	var a [64]byte
	var d skein.Digest
	d.Reset()
	d.Write(data)
	d.Close(a[:], 0, 0)
	return sha256.Sum256(a[:])
}

// Qubit returns the DigiByte Qubit PoW hash of data: Luffa-512, CubeHash-512, SHAvite-3-512, SIMD-512, ECHO-512
// chained over 64-byte outputs, truncated to the first 32 bytes.
func Qubit(data []byte) (out [32]byte) {
	var a, b [64]byte
	{
		var d luffa.Digest
		d.Reset()
		d.Write(data)
		d.Close(a[:], 0, 0)
	}
	{
		var d cubehash.Digest
		d.Reset()
		d.Write(a[:])
		d.Close(b[:], 0, 0)
	}
	{
		var d shavite.Digest
		d.Reset()
		d.Write(b[:])
		d.Close(a[:], 0, 0)
	}
	{
		var d simd.Digest
		d.Reset()
		d.Write(a[:])
		d.Close(b[:], 0, 0)
	}
	{
		var d echo.Digest
		d.Reset()
		d.Write(b[:])
		d.Close(a[:], 0, 0)
	}
	copy(out[:], a[:32])
	return
}
