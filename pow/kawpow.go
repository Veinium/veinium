package pow

// KAWPOW (Ravencoin) light verification.
//
// HEADER LAYOUT (124 bytes, SPEC §3 ParentHeader for kawpow):
//
//	[0:4)     nVersion        int32 LE
//	[4:36)    hashPrevBlock   32 bytes, internal order (as serialized by Ravencoin)
//	[36:68)   hashMerkleRoot  32 bytes, internal order
//	[68:72)   nTime           uint32 LE
//	[72:76)   nBits           uint32 LE
//	[76:80)   nNonce (32-bit) ignored: Ravencoin does not serialize nNonce for KAWPOW blocks; put 0 here
//	[80:84)   nHeight         uint32 LE
//	[84:92)   nNonce64        uint64 LE
//	[92:124)  mix_hash        32 bytes, Ravencoin serialized order (uint256 internal = byte-reversed display)
//
// A real Ravencoin KAWPOW header (120 bytes on the wire) is: bytes [0:76) | nHeight | nNonce64 | mix_hash.
// The Veinium 124-byte layout is that header with 4 bytes (nNonce32) inserted at offset 76.
//
// BYTE ORDERS (cf. Ravencoin src/hash.cpp KAWPOWHash):
//
//	header_hash  = sha256d(bytes [0:76) || nHeight LE)  = GetKAWPOWHeaderHash() (uint256, internal order).
//	               Ravencoin passes to_hash256(GetHex()) to progpow, i.e. the ethash header_hash bytes are
//	               the internal bytes REVERSED (= the displayed hex, e.g. getblock "headerhash").
//	mix_hash     : ethash mix bytes = reverse(header[92:124)); the displayed getblock "mixhash" is the hex of
//	               the ethash mix bytes.
//	final hash   : ethash final bytes F. Ravencoin's uint256 = uint256S(to_hex(F)), so the Ravencoin block hash
//	               DISPLAY string == hex(F), and its internal bytes = reverse(F). Hash() returns reverse(F),
//	               so types.Hash.String() prints exactly the Ravencoin block hash, and comparing the
//	               returned hash as a little-endian integer against a target is the same comparison
//	               Ravencoin does (ethash compares F as a big-endian integer).

import (
	"encoding/binary"
	"fmt"

	"github.com/Veinium/veinium/core/types"
)

// KawPowHeaderLen is the length of a Veinium kawpow PoW header (see layout above).
const KawPowHeaderLen = 124

func reverse32(in []byte) (out [32]byte) {
	for i := 0; i < 32; i++ {
		out[i] = in[31-i]
	}
	return
}

func bytesToWords8(b *[32]byte) (w [8]uint32) {
	for i := 0; i < 8; i++ {
		w[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	return
}

func words8ToBytes(w *[8]uint32) (b [32]byte) {
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(b[4*i:], w[i])
	}
	return
}

// KawPowHeaderHash returns Ravencoin's GetKAWPOWHeaderHash() in internal byte order:
// sha256d(version|prevBlock|merkleRoot|time|bits|nHeight) (76 bytes). Its String() equals the "headerhash"
// field of ravend getblock.
//
// Contract change: the original contract took only header80, but Ravencoin's KAWPOW header hash commits to
// nHeight and NOT to any nonce, so the input must be the kawpow layout (at least the first 84 bytes:
// header80 | nHeight). nNonce32 at [76:80) is ignored. Returns the zero hash if len(header) < 84.
func KawPowHeaderHash(header []byte) types.Hash {
	if len(header) < 84 {
		return types.Hash{}
	}
	var in [80]byte
	copy(in[:76], header[:76])   // version|prev|merkle|time|bits
	copy(in[76:], header[80:84]) // nHeight
	return types.DoubleSHA256(in[:])
}

// kawpowCompute computes (ethash-order) mix words and final words for header hash / height / nonce.
func kawpowCompute(hh types.Hash, height uint32, nonce64 uint64) (mixW, finalW [8]uint32, err error) {
	ctx, err := getEpochContext(int(height / kawpowEpochLength))
	if err != nil {
		return mixW, finalW, err
	}
	hb := reverse32(hh[:])
	hw := bytesToWords8(&hb)
	s2 := kawpowSeed(&hw, nonce64)
	mixW = progpowHashMix(ctx, height, s2[0], s2[1])
	finalW = kawpowFinal(&s2, &mixW)
	return mixW, finalW, nil
}

func wordsToInternal(w *[8]uint32) types.Hash {
	b := words8ToBytes(w)
	return types.Hash(reverse32(b[:]))
}

// KawPowCompute computes the mix hash and final hash for an 80-byte header (layout [0:80) above),
// height and 64-bit nonce. Both results are in internal order: mix is exactly what goes into
// header[92:124), final is what Hash() returns. Signature matches tools/mm.KawPowCompute.
func KawPowCompute(header80 []byte, height uint32, nonce64 uint64) (mix, final types.Hash, err error) {
	if len(header80) < 80 {
		return mix, final, fmt.Errorf("%w: kawpow header80 needs 80 bytes, got %d", ErrHeaderLength, len(header80))
	}
	var hdr [84]byte
	copy(hdr[:80], header80[:80])
	binary.LittleEndian.PutUint32(hdr[80:], height)
	mw, fw, err := kawpowCompute(KawPowHeaderHash(hdr[:]), height, nonce64)
	if err != nil {
		return mix, final, err
	}
	return wordsToInternal(&mw), wordsToInternal(&fw), nil
}

// KawPowFinalNoVerify computes the final hash from the SUPPLIED mix hash without touching the DAG/light cache
// (Ravencoin progpow::hash_no_verify / KAWPOWHash_OnlyMix). Cheap; does NOT prove work by itself.
func KawPowFinalNoVerify(header []byte) (types.Hash, error) {
	if len(header) != KawPowHeaderLen {
		return types.Hash{}, fmt.Errorf("%w: kawpow needs %d bytes, got %d", ErrHeaderLength, KawPowHeaderLen, len(header))
	}
	hh := KawPowHeaderHash(header)
	hb := reverse32(hh[:])
	hw := bytesToWords8(&hb)
	nonce := binary.LittleEndian.Uint64(header[84:92])
	s2 := kawpowSeed(&hw, nonce)
	mb := reverse32(header[92:124])
	mw := bytesToWords8(&mb)
	fw := kawpowFinal(&s2, &mw)
	return wordsToInternal(&fw), nil
}

// kawpowHash: full light verification of a 124-byte header (see Hash).
func kawpowHash(header []byte) (types.Hash, error) {
	if len(header) != KawPowHeaderLen {
		return types.Hash{}, fmt.Errorf("%w: kawpow needs %d bytes, got %d", ErrHeaderLength, KawPowHeaderLen, len(header))
	}
	height := binary.LittleEndian.Uint32(header[80:84])
	nonce := binary.LittleEndian.Uint64(header[84:92])
	mw, fw, err := kawpowCompute(KawPowHeaderHash(header), height, nonce)
	if err != nil {
		return types.Hash{}, err
	}
	var supplied types.Hash // internal order, same as wordsToInternal(mix)
	copy(supplied[:], header[92:124])
	if wordsToInternal(&mw) != supplied {
		return types.Hash{}, ErrMixMismatch
	}
	return wordsToInternal(&fw), nil
}
