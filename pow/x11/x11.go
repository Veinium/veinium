// Package x11 implements the Dash X11 proof-of-work hash: the chain
// BLAKE-512, BMW-512, Groestl-512, Skein-512, JH-512, Keccak-512, Luffa-512,
// CubeHash-512, SHAvite-3-512, SIMD-512, ECHO-512, truncated to 32 bytes.
//
// Definition (dashpay/dash, src/hash_x11.h, HashX11): each step feeds the 64-byte
// output of the previous one into the next sphlib 3.0 primitive and the result is
// the first 32 bytes of the ECHO-512 output, compared to the target as a
// little-endian uint256 (block explorers print it byte-reversed).
//
// The primitives live in the sub-packages (ported from go-x11, ISC, itself a port
// of sphlib 3.0, MIT; see LICENSE-go-x11 and LICENSE-sphlib). Groestl-512 is
// shared with vein/pow/groestl. This file is original vein code (MIT).
package x11

import (
	"github.com/Veinium/veinium/pow/groestl"
	"github.com/Veinium/veinium/pow/x11/blake"
	"github.com/Veinium/veinium/pow/x11/bmw"
	"github.com/Veinium/veinium/pow/x11/cubehash"
	"github.com/Veinium/veinium/pow/x11/echo"
	"github.com/Veinium/veinium/pow/x11/jh"
	"github.com/Veinium/veinium/pow/x11/keccak"
	"github.com/Veinium/veinium/pow/x11/luffa"
	"github.com/Veinium/veinium/pow/x11/shavite"
	"github.com/Veinium/veinium/pow/x11/simd"
	"github.com/Veinium/veinium/pow/x11/skein"
)

// Sum returns the X11 hash of data. It allocates nothing on the heap and is
// safe for concurrent use.
func Sum(data []byte) (out [32]byte) {
	var a, b [64]byte

	{
		var d blake.Digest
		d.Reset()
		d.Write(data)
		d.Close(a[:], 0, 0)
	}
	{
		var d bmw.Digest
		d.Reset()
		d.Write(a[:])
		d.Close(b[:], 0, 0)
	}
	{
		var d groestl.Digest
		d.Reset()
		d.Write(b[:])
		d.Close(a[:], 0, 0)
	}
	{
		var d skein.Digest
		d.Reset()
		d.Write(a[:])
		d.Close(b[:], 0, 0)
	}
	{
		var d jh.Digest
		d.Reset()
		d.Write(b[:])
		d.Close(a[:], 0, 0)
	}
	{
		var d keccak.Digest
		d.Reset()
		d.Write(a[:])
		d.Close(b[:], 0, 0)
	}
	{
		var d luffa.Digest
		d.Reset()
		d.Write(b[:])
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
