// Package hash defines the streaming digest interface shared by the X11 primitives.
//
// Ported from gitlab.com/nitya-sattva/go-x11 v0.0.0-20161218191547-fe7663eb78fd (hash/hash.go, hash/digest.go),
// Copyright (c) 2016 The Dash Developers, ISC licence, itself a Go port of
// sphlib 3.0 (Copyright (c) 2007-2010 Projet RNRT SAPHIR, MIT licence).
// Full licence texts: pow/x11/LICENSE-go-x11 and pow/x11/LICENSE-sphlib.
// Changes for vein: package path, exported concrete Digest type, Sum512 helper.
package hash

import "io"

type Hash interface {
	// Write (via the embedded io.Writer interface) adds more
	// data to the running hash. It never returns an error.
	io.Writer

	// Reset resets the Hash to its initial state.
	Reset()

	// Sum appends the current hash to dst and returns the result
	// as a slice. It does not change the underlying hash state.
	Sum(dst []byte) []byte

	// Size returns the number of bytes Sum will return.
	Size() int

	// BlockSize returns the hash's underlying block size.
	// The Write method must be able to accept any amount
	// of data, but it may operate more efficiently if
	// all writes are a multiple of the block size.
	BlockSize() int
}

type Digest interface {
	// See hash.Hash
	Hash

	// Close the digest by writing the last bits and storing the hash
	// in dst. This prepares the digest for reuse, calls Hash.Reset.
	Close(dst []byte, bits uint8, bcnt uint8) error
}
