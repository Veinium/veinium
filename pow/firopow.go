package pow

// FiroPoW (Firo, since 2021-10-26): ProgPoW 0.9.4 retuned by Firo, transcribed from firoorg/firo
// src/crypto/progpow (lib/ethash/progpow.cpp, lib/ethash/ethash.cpp, include/ethash/ethash.h, progpow.hpp) and
// src/crypto/progpow.cpp (byte orders). Differences from KAWPOW (everything else is shared code):
//
//	epoch length         1300 blocks (KAWPOW 7500)
//	ProgPoW period       1 block (KAWPOW 3)
//	full dataset         1.5 GiB + epoch * 8 MiB (KAWPOW 1 GiB + epoch * 8 MiB); light cache identical
//	seed keccak-f800     header_hash | nonce64 | 0x00000001 at word 10 | 0x80008081 at word 18 (KAWPOW pads
//	                     words 10..24 with "RAVENCOINKAWPOW")
//	final keccak-f800    seed[0..8) | mix[8..16) | 0x00000001 at word 17 | 0x80008081 at word 24
//	epoch clamp          Firo mainnet caps the DAG (consensus.nMaxPPEpoch / nTerminalPPEpoch, applied by
//	                     ethash_clamp_memory_usage in init.cpp): from epoch 927 (height 1,205,100 =
//	                     SPARK_NAME_TRANSFER_MAINNET_START_BLOCK, 2025-11-19) on, every block uses epoch 650.
//	                     ProgPoW's own block number (program seed, period 1) is still the real height.
//
// HEADER LAYOUT: the 124-byte Veinium kawpow layout (see kawpow.go): Firo serializes a ProgPoW header exactly like
// Ravencoin (version|prev|merkle|time|bits|nHeight|nNonce64|mix_hash, 120 bytes), so the Veinium layout is that
// header with a zero nNonce32 inserted at offset 76. header_hash = sha256d(version|prev|merkle|time|bits|nHeight)
// (Firo CBlockHeader::GetProgPowHeaderHash, = KawPowHeaderHash); progpow::hash receives it byte-reversed
// (U256ToH256) and the final hash comes back byte-reversed (H256ToU256), exactly as for KAWPOW. The Firo block
// hash (GetHash) is sha256d of the 120-byte serialized header.

import (
	"encoding/binary"
	"fmt"

	"github.com/Veinium/veinium/core/types"
)

const (
	// FiroPowEpochLength is the FiroPoW epoch length (ETHASH_EPOCH_LENGTH in Firo's ethash.h).
	FiroPowEpochLength  = 1300
	firopowPeriod       = 1
	firopowFullInitSize = (1 << 30) + (1 << 29)
	firopowCacheEntries = 2
)

// Firo mainnet epoch clamp (firoorg/firo src/chainparams.cpp: nMaxPPEpoch = SPARK_NAME_TRANSFER_MAINNET_START_BLOCK
// / 1300 - 1, nTerminalPPEpoch = 650; src/firo_params.h: SPARK_NAME_TRANSFER_MAINNET_START_BLOCK = 1205100).
const (
	FiroPowMaxEpoch      = 1205100/FiroPowEpochLength - 1 // 926
	FiroPowTerminalEpoch = 650
	// FiroPowTerminalHeight: from this Firo height every block is verified with FiroPowTerminalEpoch.
	FiroPowTerminalHeight = (FiroPowMaxEpoch + 1) * FiroPowEpochLength // 1205100
	// FiroPowMaxHeight: Firo passes the height to ProgPoW as a C int; larger values are rejected.
	FiroPowMaxHeight = 1<<31 - 1
)

// FiroPowEpoch is the epoch whose light cache verifies a Firo block at height (ethash::get_epoch_number with the
// mainnet clamp): height/1300 up to epoch 926, epoch 650 afterwards. So every epoch is in [0, 926].
func FiroPowEpoch(height uint32) int {
	e := int(height / FiroPowEpochLength)
	if e > FiroPowMaxEpoch {
		return FiroPowTerminalEpoch
	}
	return e
}

var firoCtxCache = newCtxLRU(firopowCacheEntries, firopowFullInitSize)

func getFiroEpochContext(height uint32) (*epochContext, error) {
	if height > FiroPowMaxHeight {
		return nil, fmt.Errorf("pow: firopow height %d above %d", height, FiroPowMaxHeight)
	}
	return firoCtxCache.get(FiroPowEpoch(height)), nil
}

// firopowSeed: keccak-f800 over header_hash (8 words) | nonce (2 words) | standard keccak padding.
func firopowSeed(headerWords *[8]uint32, nonce uint64) [8]uint32 {
	var st [25]uint32
	copy(st[:8], headerWords[:])
	st[8] = uint32(nonce)
	st[9] = uint32(nonce >> 32)
	st[10] = 0x00000001
	st[18] = 0x80008081
	keccakF800(&st)
	var s2 [8]uint32
	copy(s2[:], st[:8])
	return s2
}

// firopowFinal: keccak-f800 over seed (8 words) | mix (8 words) | standard keccak padding.
func firopowFinal(seed *[8]uint32, mixWords *[8]uint32) [8]uint32 {
	var st [25]uint32
	copy(st[:8], seed[:])
	copy(st[8:16], mixWords[:])
	st[17] = 0x00000001
	st[24] = 0x80008081
	keccakF800(&st)
	var out [8]uint32
	copy(out[:], st[:8])
	return out
}

// firopowComputeWords computes the ethash-order mix and final words for an ethash-order header hash.
func firopowComputeWords(hb *[32]byte, height uint32, nonce64 uint64) (mixW, finalW [8]uint32, err error) {
	ctx, err := getFiroEpochContext(height)
	if err != nil {
		return mixW, finalW, err
	}
	hw := bytesToWords8(hb)
	s2 := firopowSeed(&hw, nonce64)
	mixW = progpowHashMixPeriod(ctx, height, firopowPeriod, s2[0], s2[1])
	finalW = firopowFinal(&s2, &mixW)
	return mixW, finalW, nil
}

// FiroPowCompute computes the mix hash and final hash (internal order, like KawPowCompute) for an 80-byte header
// (nNonce32 at [76:80) ignored), height and 64-bit nonce.
func FiroPowCompute(header80 []byte, height uint32, nonce64 uint64) (mix, final types.Hash, err error) {
	if len(header80) < 80 {
		return mix, final, fmt.Errorf("%w: firopow header80 needs 80 bytes, got %d", ErrHeaderLength, len(header80))
	}
	var hdr [84]byte
	copy(hdr[:80], header80[:80])
	binary.LittleEndian.PutUint32(hdr[80:], height)
	hh := KawPowHeaderHash(hdr[:])
	hb := reverse32(hh[:])
	mw, fw, err := firopowComputeWords(&hb, height, nonce64)
	if err != nil {
		return mix, final, err
	}
	return wordsToInternal(&mw), wordsToInternal(&fw), nil
}

// FiroPowFinalNoVerify computes the final hash from the SUPPLIED mix hash without touching the light cache (Firo
// progpow_hash_light). Cheap; does NOT prove work by itself.
func FiroPowFinalNoVerify(header []byte) (types.Hash, error) {
	if len(header) != KawPowHeaderLen {
		return types.Hash{}, fmt.Errorf("%w: firopow needs %d bytes, got %d", ErrHeaderLength, KawPowHeaderLen, len(header))
	}
	hh := KawPowHeaderHash(header)
	hb := reverse32(hh[:])
	hw := bytesToWords8(&hb)
	s2 := firopowSeed(&hw, binary.LittleEndian.Uint64(header[84:92]))
	mb := reverse32(header[92:124])
	mw := bytesToWords8(&mb)
	fw := firopowFinal(&s2, &mw)
	return wordsToInternal(&fw), nil
}

// firopowHash: full light verification of a 124-byte header: the mix is recomputed from the light cache and must
// equal the supplied one (Firo's progpow::verify).
func firopowHash(header []byte) (types.Hash, error) {
	if len(header) != KawPowHeaderLen {
		return types.Hash{}, fmt.Errorf("%w: firopow needs %d bytes, got %d", ErrHeaderLength, KawPowHeaderLen, len(header))
	}
	height := binary.LittleEndian.Uint32(header[80:84])
	nonce := binary.LittleEndian.Uint64(header[84:92])
	hh := KawPowHeaderHash(header)
	hb := reverse32(hh[:])
	mw, fw, err := firopowComputeWords(&hb, height, nonce)
	if err != nil {
		return types.Hash{}, err
	}
	var supplied types.Hash
	copy(supplied[:], header[92:124])
	if wordsToInternal(&mw) != supplied {
		return types.Hash{}, ErrMixMismatch
	}
	return wordsToInternal(&fw), nil
}

// FiroBlockHash is the Firo block hash (CBlockHeader::GetHash) of a 124-byte Veinium kawpow-layout header: sha256d
// of the 120-byte Firo serialization (the header without the nNonce32 slot at [76:80)).
func FiroBlockHash(header []byte) types.Hash {
	if len(header) != KawPowHeaderLen {
		return types.Hash{}
	}
	var w [120]byte
	copy(w[:76], header[:76])
	copy(w[76:], header[80:124])
	return types.DoubleSHA256(w[:])
}
