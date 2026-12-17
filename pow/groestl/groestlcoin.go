// Groestlcoin proof-of-work hash.
//
// Definition (groestlcoin/groestlcoin, src/groestlcoin-hash.cpp, MIT):
//
//	uint256 HashGroestl(const ConstBuf& cbuf) {
//	    sph_groestl512(&ctx_gr[0], cbuf.P, cbuf.Size);  sph_groestl512_close(&ctx_gr[0], &hash[0]);
//	    sph_groestl512(&ctx_gr[1], &hash[0], 64);         sph_groestl512_close(&ctx_gr[1], &hash[2]);
//	    return hash[2];   // first 32 bytes of the second Groestl-512 output
//	}
//
// and CBlockHeader::GetHash() (src/primitives/block.cpp) is GroestlHashWriter over
// the 80-byte serialized header, i.e. the same double Groestl-512 truncated to 32
// bytes. The 32 bytes are compared to the target as a little-endian uint256, like
// Bitcoin; block explorers print them byte-reversed.

package groestl

// GroestlcoinHash returns the first 32 bytes of Groestl-512(Groestl-512(data)).
// For an 80-byte block header this is the Groestlcoin block hash / PoW hash.
func GroestlcoinHash(data []byte) (out [32]byte) {
	var d Digest
	var h [64]byte
	d.Reset()
	d.Write(data)
	d.Close(h[:], 0, 0)
	d.Write(h[:])
	d.Close(h[:], 0, 0)
	copy(out[:], h[:32])
	return
}
