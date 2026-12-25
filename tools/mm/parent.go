package mm

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/scrypt"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow/groestl"
	"github.com/Veinium/veinium/pow/x11"
)

// TxLeaf is the parent merkle leaf of a raw parent transaction: sha256d (Bitcoin, Litecoin, Ravencoin, Dash)
// except Groestlcoin, whose txids are single SHA-256 (internal merkle nodes stay sha256d).
func TxLeaf(algo int, raw []byte) types.Hash {
	if algo == types.AlgoGroestl {
		return sha256.Sum256(raw)
	}
	return types.DoubleSHA256(raw)
}

// Parent header sizes.
const (
	BitcoinHeaderLen = 80
	KawPowHeaderLen  = 124 // 80-byte Ravencoin header | nHeight u32 | nNonce64 u64 | mixHash[32]
)

// KawPowCompute computes (mixHash, final hash) for a Ravencoin KawPow header (first 80 bytes), height and
// 64-bit nonce. It is wired to the pow package in kawpow_pow.go; nil means kawpow parents are unavailable.
var KawPowCompute func(header80 []byte, height uint32, nonce64 uint64) (mix, final types.Hash, err error)

// FiroPowCompute is KawPowCompute for Firo (FiroPoW) parents (kawpow_pow.go).
var FiroPowCompute func(header80 []byte, height uint32, nonce64 uint64) (mix, final types.Hash, err error)

// powHash and firoBlockHash are wired to the pow package in kawpow_pow.go (sha512256d, skein, qubit, odocrypt
// parents; Firo block identity).
var (
	powHash       func(algo int, header []byte) (types.Hash, error)
	firoBlockHash func(header []byte) types.Hash
)

// ProgPowCompute returns the kawpow-format compute function of algo (kawpow or firopow), nil if unavailable.
func ProgPowCompute(algo int) func(header80 []byte, height uint32, nonce64 uint64) (mix, final types.Hash, err error) {
	if algo == types.AlgoFiroPow {
		return FiroPowCompute
	}
	return KawPowCompute
}

// ParentPoWHash computes the parent PoW hash the way Veinium validates it (SPEC §3.4) for sha256d / scrypt / x11 /
// groestl (80-byte headers).
// kawpow headers are hashed through KawPowCompute (mix recomputed; error if the embedded mix differs).
func ParentPoWHash(algo int, hdr []byte) (types.Hash, error) {
	switch algo {
	case types.AlgoSHA256D:
		if len(hdr) != BitcoinHeaderLen {
			return types.Hash{}, errors.New("sha256d parent header must be 80 bytes")
		}
		return types.DoubleSHA256(hdr), nil
	case types.AlgoScrypt:
		if len(hdr) != BitcoinHeaderLen {
			return types.Hash{}, errors.New("scrypt parent header must be 80 bytes")
		}
		k, err := scrypt.Key(hdr, hdr, 1024, 1, 1, 32)
		if err != nil {
			return types.Hash{}, err
		}
		var h types.Hash
		copy(h[:], k)
		return h, nil
	case types.AlgoX11, types.AlgoGroestl:
		if len(hdr) != BitcoinHeaderLen {
			return types.Hash{}, fmt.Errorf("%s parent header must be 80 bytes", types.AlgoName(algo))
		}
		if algo == types.AlgoX11 {
			return x11.Sum(hdr), nil
		}
		return groestl.GroestlcoinHash(hdr), nil
	case types.AlgoSHA512256D, types.AlgoSkein, types.AlgoQubit, types.AlgoOdocrypt:
		if len(hdr) != BitcoinHeaderLen {
			return types.Hash{}, fmt.Errorf("%s parent header must be 80 bytes", types.AlgoName(algo))
		}
		if powHash == nil {
			return types.Hash{}, errors.New("pow package not wired")
		}
		return powHash(algo, hdr)
	case types.AlgoKawPow, types.AlgoFiroPow:
		if len(hdr) != KawPowHeaderLen {
			return types.Hash{}, fmt.Errorf("%s parent header must be 124 bytes", types.AlgoName(algo))
		}
		compute := ProgPowCompute(algo)
		if compute == nil {
			return types.Hash{}, fmt.Errorf("%s not available (pow package not wired)", types.AlgoName(algo))
		}
		height := binary.LittleEndian.Uint32(hdr[80:])
		nonce := binary.LittleEndian.Uint64(hdr[84:])
		mix, final, err := compute(hdr[:80], height, nonce)
		if err != nil {
			return types.Hash{}, err
		}
		var got types.Hash
		copy(got[:], hdr[92:124])
		if got != mix {
			return types.Hash{}, errors.New("kawpow mix mismatch")
		}
		return final, nil
	}
	return types.Hash{}, fmt.Errorf("no merged-mining simulator parent for algo %d", algo)
}

// ParentHeaderHash is the parent block identity: sha256d of the first 80 bytes (Bitcoin family) — for kawpow
// parents the registry identity is also derived from the 80-byte part plus nonce/mix, so we hash all bytes.
func ParentHeaderHash(hdr []byte) types.Hash { return types.DoubleSHA256(hdr) }

// ParentBlockHash is the registry identity Veinium records (consensus.ParentInfo): the X11 / Groestl / SHA-512/256d
// hash for Dash-, Groestlcoin- and Radiant-family parents (their block hash is their PoW hash), Firo's sha256d of
// its 120-byte header for firopow parents, sha256d of the header otherwise.
func ParentBlockHash(algo int, hdr []byte) types.Hash {
	if (algo == types.AlgoX11 || algo == types.AlgoGroestl || algo == types.AlgoSHA512256D) && len(hdr) == BitcoinHeaderLen {
		h, _ := ParentPoWHash(algo, hdr)
		return h
	}
	if algo == types.AlgoFiroPow && len(hdr) == KawPowHeaderLen && firoBlockHash != nil {
		return firoBlockHash(hdr)
	}
	return ParentHeaderHash(hdr)
}

// ParentChain simulates one parent chain (e.g. a BTC-like, LTC-like or RVN-like chain).
type ParentChain struct {
	Name string
	Tag  [8]byte
	Algo int
	Bits uint32 // the parent's own (cosmetic) difficulty bits

	mu      sync.Mutex
	height  int64      // height of the tip
	tip     types.Hash // tip header hash
	history map[int64]ParentBlock
}

// ParentBlock is a parent header that was used for an accepted Veinium block (or that the parent "found").
type ParentBlock struct {
	Height int64
	Hash   types.Hash
	Prev   types.Hash
}

// TagFromString packs up to 8 bytes, NUL padded.
func TagFromString(s string) [8]byte {
	var t [8]byte
	copy(t[:], s)
	return t
}

// NewParentChain creates a parent chain whose tip is at startHeight with a pseudo-random tip hash.
func NewParentChain(name string, algo int, startHeight int64) *ParentChain {
	p := &ParentChain{Name: name, Tag: TagFromString(name), Algo: algo, Bits: 0x1d00ffff,
		height: startHeight, history: map[int64]ParentBlock{}}
	p.tip = types.DoubleSHA256([]byte(fmt.Sprintf("parent-tip-%s-%d-%x", name, startHeight, RandomExtraNonce(8))))
	p.history[startHeight] = ParentBlock{Height: startHeight, Hash: p.tip}
	return p
}

// Next returns (height, prevHash) for the next parent block to build on.
func (p *ParentChain) Next() (int64, types.Hash) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.height + 1, p.tip
}

// Height returns the current parent tip height.
func (p *ParentChain) Height() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.height
}

// Advance makes the given header the new parent tip if it extends the current tip (returns false if stale).
func (p *ParentChain) Advance(height int64, prev, hash types.Hash) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if height != p.height+1 || prev != p.tip {
		return false
	}
	p.height, p.tip = height, hash
	p.history[height] = ParentBlock{Height: height, Hash: hash, Prev: prev}
	return true
}

// AdvanceEmpty simulates a parent block found by someone else (no Veinium block attached).
func (p *ParentChain) AdvanceEmpty() {
	p.mu.Lock()
	defer p.mu.Unlock()
	h := types.DoubleSHA256(append(p.tip[:], []byte(fmt.Sprintf("other-%d", p.height+1))...))
	p.history[p.height+1] = ParentBlock{Height: p.height + 1, Hash: h, Prev: p.tip}
	p.height, p.tip = p.height+1, h
}

// Block returns the recorded parent block at height.
func (p *ParentChain) Block(height int64) (ParentBlock, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.history[height]
	return b, ok
}

// Rewind moves the tip back by depth blocks (the start of a parent reorg). It returns the fork point height.
func (p *ParentChain) Rewind(depth int64) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fork := p.height - depth
	b, ok := p.history[fork]
	if !ok {
		return 0, fmt.Errorf("parent %s: no recorded block at fork height %d", p.Name, fork)
	}
	p.height, p.tip = fork, b.Hash
	return fork, nil
}
