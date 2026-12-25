package consensus

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow"
)

// MergedMiningMagic precedes the aux chain merkle root in the parent coinbase (Namecoin pchMergedMiningHeader).
var MergedMiningMagic = []byte{0xfa, 0xbe, 0x6d, 0x6d}

// AuxCommitmentSize = magic(4) + root(32) + merkleSize(4) + merkleNonce(4).
const AuxCommitmentSize = 44

// Kawpow parent header layout (SPEC §3): 80-byte Ravencoin header | nHeight u32 | nNonce64 u64 | mixHash[32].
const (
	ParentHeaderLenStd    = 80
	ParentHeaderLenKawPow = 124
)

// Sentinel errors for AuxPoW validation (wrapped with details).
var (
	ErrAuxMissing       = errors.New("auxpow: missing")
	ErrAuxNonceNotZero  = errors.New("auxpow: Veinium header nonce must be 0")
	ErrAuxCoinbaseIndex = errors.New("auxpow: coinbase index must be 0")
	ErrAuxBranchTooLong = errors.New("auxpow: chain merkle branch too long")
	ErrAuxParentHeader  = errors.New("auxpow: bad parent header length")
	ErrAuxCoinbase      = errors.New("auxpow: bad parent coinbase")
	ErrAuxParentMerkle  = errors.New("auxpow: coinbase merkle branch does not match parent merkle root")
	ErrAuxNoMagic       = errors.New("auxpow: merged mining magic missing")
	ErrAuxMultipleMagic = errors.New("auxpow: multiple merged mining magics")
	ErrAuxRootMismatch  = errors.New("auxpow: chain merkle root not right after magic")
	ErrAuxNoSizeNonce   = errors.New("auxpow: missing merkle size and nonce")
	ErrAuxMerkleSize    = errors.New("auxpow: merkle size does not match chain branch")
	ErrAuxChainIndex    = errors.New("auxpow: wrong chain index")
	ErrAuxParentPow     = errors.New("auxpow: parent pow does not meet Veinium target")
	ErrAuxDirectKawPow  = errors.New("pow: this algo can only be merged-mined (auxpow)")
	// ErrCoinbaseAuxMagic: a Veinium coinbase input script contains the merged-mining magic. A direct Veinium block
	// is an 80-byte header with a coinbase, the very shape of a bitcoin80 AuxPoW parent: with a commitment in its
	// coinbase it would be valid by its own hash AND serve as the parent of the aux block below it, so one proof
	// of work would pay for two Veinium blocks (two rewards, twice the chain work). The commitment is only ever
	// read from the parent coinbase input script, so a Veinium coinbase that cannot hold the magic cannot be a
	// parent. (Namecoin-family chains close the same hole with a chain id in the version field; real parents use
	// those bits freely here, version rolling and DigiByte algo bits included, hence this rule instead.)
	ErrCoinbaseAuxMagic = errors.New("coinbase: input script contains the merged-mining magic")
	ErrAuxDataOnDirect  = errors.New("pow: auxpow data on a non-auxpow block")
	ErrHighHash         = errors.New("pow: hash above target")
	ErrAuxKawPowNonce32 = errors.New("auxpow: kawpow parent nonce32 (bytes 76..80) must be 0")
	ErrAuxKawPowEpoch   = errors.New("auxpow: kawpow parent epoch out of range")
	// ErrAuxFormatUnsupported: the parent PoW format of the algo is not implemented by this node yet.
	ErrAuxFormatUnsupported = errors.New("auxpow: parent format not yet supported")
)

// ExpectedChainIndex is Namecoin's getExpectedIndex with the merkle size (2^height) instead of the height:
// rand = nonce*1103515245+12345; rand += chainID; rand = rand*1103515245+12345; slot = rand % size (uint32 math).
func ExpectedChainIndex(nonce, chainID, size uint32) uint32 {
	r := nonce
	r = r*1103515245 + 12345
	r += chainID
	r = r*1103515245 + 12345
	if size == 0 {
		return 0
	}
	return r % size
}

// BuildAuxCommitment returns magic || chainRoot (byte-reversed, i.e. display order, as Namecoin) ||
// merkleSize LE || merkleNonce LE: the 44 bytes a pool puts in the parent coinbase scriptSig.
func BuildAuxCommitment(chainRoot types.Hash, merkleSize, nonce uint32) []byte {
	out := make([]byte, 0, AuxCommitmentSize)
	out = append(out, MergedMiningMagic...)
	for i := 31; i >= 0; i-- {
		out = append(out, chainRoot[i])
	}
	out = binary.LittleEndian.AppendUint32(out, merkleSize)
	out = binary.LittleEndian.AppendUint32(out, nonce)
	return out
}

// ParentHeaderLen is the required ParentHeader length for an algo (0 = variable length: zcash, monero formats).
func ParentHeaderLen(algo int) int {
	switch types.AlgoParentFormat(algo) {
	case types.ParentBitcoin80:
		return ParentHeaderLenStd
	case types.ParentKawPow:
		return ParentHeaderLenKawPow
	}
	return 0
}

// AuxIDs identifies Veinium inside a parent's aux merkle tree: the Namecoin-style chain id (bitcoin80, kawpow,
// zcash: slot = ExpectedChainIndex) and the 32-byte P2Pool unique id for Monero parents (slot = AuxSlot), which is
// the network's genesis hash in internal byte order.
type AuxIDs struct {
	ChainID       uint32
	MoneroChainID types.Hash
}

// AuxIDs returns the network's merged-mining identifiers.
func (p *Params) AuxIDs() AuxIDs { return AuxIDs{ChainID: p.ChainID, MoneroChainID: p.GenesisHash} }

// ParentVerifier verifies the parent side of an AuxPoW for one parent PoW format (SPEC §3). checkAuxPow applies
// the format-independent rules (coinbase index 0, chain branch length) and then CheckLink, then CheckPow: the
// expensive parent PoW always runs last.
type ParentVerifier interface {
	// Format is the parent format this verifier implements.
	Format() types.ParentFormat
	// CheckLink checks the parent header/coinbase structure, that the parent coinbase is committed by the parent
	// header (format-specific merkle tree), that the coinbase carries exactly one merged-mining commitment, and that
	// blockHash sits in Veinium's deterministic slot of the committed aux tree.
	CheckLink(algo int, aux *types.AuxPow, blockHash types.Hash, ids AuxIDs) error
	// CheckPow checks the parent proof of work against the Veinium target (ErrAuxParentPow if it does not meet it).
	CheckPow(algo int, aux *types.AuxPow, target *big.Int) error
	// Info returns registry data (SPEC §8): parent block identity, parent prev hash and height (-1 unknown).
	Info(algo int, aux *types.AuxPow) (hash, prev types.Hash, height int64)
}

var parentVerifiers = map[types.ParentFormat]ParentVerifier{
	types.ParentBitcoin80: bitcoin80Parent{},
	types.ParentKawPow:    kawpowParent{},
	types.ParentZcash:     zcashParent{},
	types.ParentMonero:    moneroParent{},
}

// ParentVerifierFor returns the parent verifier of algo.
func ParentVerifierFor(algo int) (ParentVerifier, error) {
	if !types.ValidAlgo(algo) {
		return nil, ErrBadAlgo
	}
	v, ok := parentVerifiers[types.AlgoParentFormat(algo)]
	if !ok {
		return nil, ErrAuxFormatUnsupported
	}
	return v, nil
}

// CheckAuxPow validates the AuxPoW of block b (SPEC §3).
func CheckAuxPow(b *types.Block, p *Params) error {
	return CheckAuxPowHeader(&b.Header, b.AuxPow, p)
}

// CheckAuxPowHeader validates aux for header h (SPEC §3 steps 1-5). Called for headers-first sync too.
func CheckAuxPowHeader(h *types.Header, aux *types.AuxPow, p *Params) error {
	if !h.IsAuxPow() || aux == nil {
		return ErrAuxMissing
	}
	if h.Nonce != 0 {
		return ErrAuxNonceNotZero
	}
	algo := h.Algo()
	target, err := targetForAlgo(h.Bits, algo, p)
	if err != nil {
		return err
	}
	return checkAuxPow(h.Hash(), algo, target, aux, p.AuxIDs())
}

func checkAuxPow(blockHash types.Hash, algo int, target *big.Int, aux *types.AuxPow, ids AuxIDs) error {
	v, err := checkAuxLink(blockHash, algo, aux, ids)
	if err != nil {
		return err
	}
	return v.CheckPow(algo, aux, target)
}

func checkAuxLink(blockHash types.Hash, algo int, aux *types.AuxPow, ids AuxIDs) (ParentVerifier, error) {
	v, err := ParentVerifierFor(algo)
	if err != nil {
		return nil, err
	}
	if aux.CoinbaseIndex != 0 {
		return nil, ErrAuxCoinbaseIndex
	}
	if len(aux.ChainBranch) > MaxAuxChainBranch {
		return nil, ErrAuxBranchTooLong
	}
	if err := v.CheckLink(algo, aux, blockHash, ids); err != nil {
		return nil, err
	}
	return v, nil
}

// CheckAuxPowLink runs every AuxPoW rule of CheckAuxPowHeader except the parent proof of work: header flags, bits
// within the algo's powLimit, parent header/coinbase structure, merkle links and the merged-mining commitment. It is
// cheap (no light cache, no Equihash, no RandomX) and lets the node apply DoS policy before the expensive check.
func CheckAuxPowLink(h *types.Header, aux *types.AuxPow, p *Params) error {
	if !h.IsAuxPow() || aux == nil {
		return ErrAuxMissing
	}
	if h.Nonce != 0 {
		return ErrAuxNonceNotZero
	}
	algo := h.Algo()
	if _, err := targetForAlgo(h.Bits, algo, p); err != nil {
		return err
	}
	_, err := checkAuxLink(h.Hash(), algo, aux, p.AuxIDs())
	return err
}

// checkNamecoinCommitment is the Namecoin-style commitment shared by bitcoin80, kawpow and zcash parents: the
// chain branch (index ChainIndex) takes blockHash to the aux root R; script must contain magic || R || size ||
// nonce exactly once, size == 2^len(ChainBranch) and ChainIndex == ExpectedChainIndex(nonce, chainID, size).
func checkNamecoinCommitment(script []byte, aux *types.AuxPow, blockHash types.Hash, chainID uint32) error {
	root := types.MerkleBranchRoot(blockHash, aux.ChainBranch, aux.ChainIndex)
	size, nonce, err := findCommitment(script, root)
	if err != nil {
		return err
	}
	if size != uint32(1)<<uint(len(aux.ChainBranch)) {
		return ErrAuxMerkleSize
	}
	if aux.ChainIndex != ExpectedChainIndex(nonce, chainID, size) {
		return ErrAuxChainIndex
	}
	return nil
}

// findCommitment locates the merged-mining commitment in a coinbase script: exactly one magic, immediately followed
// by chainRoot (display order), merkle size and nonce (SPEC §3 step 3).
func findCommitment(script []byte, chainRoot types.Hash) (size, nonce uint32, err error) {
	pos := bytes.Index(script, MergedMiningMagic)
	if pos < 0 {
		return 0, 0, ErrAuxNoMagic
	}
	if bytes.Contains(script[pos+1:], MergedMiningMagic) {
		return 0, 0, ErrAuxMultipleMagic
	}
	c := BuildAuxCommitment(chainRoot, 0, 0)[4:36] // reversed root
	rest := script[pos+len(MergedMiningMagic):]
	if !bytes.HasPrefix(rest, c) {
		return 0, 0, ErrAuxRootMismatch
	}
	rest = rest[32:]
	if len(rest) < 8 {
		return 0, 0, ErrAuxNoSizeNonce
	}
	return binary.LittleEndian.Uint32(rest[0:4]), binary.LittleEndian.Uint32(rest[4:8]), nil
}

// parseParentCoinbase parses a Bitcoin-family parent coinbase (non-witness serialization) and returns its first
// input script. It must be exactly one transaction with at least one input. Dash DIP2 special transactions
// (version >= 3 with a non-zero type in the upper 16 bits: the coinbase is type 5 CbTx) carry an extra payload
// (CompactSize length + bytes) after the lock time; it is accepted and must end the data exactly.
func parseParentCoinbase(raw []byte) ([]byte, error) {
	rd := bytes.NewReader(raw)
	cb, err := types.DeserializeTx(rd)
	if err != nil || len(cb.Inputs) == 0 {
		return nil, ErrAuxCoinbase
	}
	if rd.Len() != 0 {
		v := uint32(cb.Version)
		if v>>16 == 0 || v&0xffff < 3 {
			return nil, ErrAuxCoinbase
		}
		if _, err := types.ReadVarBytes(rd); err != nil || rd.Len() != 0 {
			return nil, ErrAuxCoinbase
		}
	}
	return cb.Inputs[0].ScriptSig, nil
}

// ParentTxLeaf is the merkle leaf (txid) of a Bitcoin-family parent coinbase: sha256d(tx), except Groestlcoin
// (algo groestl) whose txids are a single SHA-256 (its merkle tree nodes are sha256d, checked on real GRS blocks).
func ParentTxLeaf(algo int, raw []byte) types.Hash {
	if algo == types.AlgoGroestl {
		return types.Hash(sha256.Sum256(raw))
	}
	return types.DoubleSHA256(raw)
}

// checkStdLink is the bitcoin80/kawpow link: coinbase txid --CoinbaseBranch (index 0)--> merkle root at bytes
// 36..68 of the parent header, then the Namecoin commitment in the coinbase input script.
func checkStdLink(algo int, aux *types.AuxPow, blockHash types.Hash, ids AuxIDs) error {
	if want := ParentHeaderLen(algo); len(aux.ParentHeader) != want {
		return fmt.Errorf("%w: %d for %s", ErrAuxParentHeader, len(aux.ParentHeader), types.AlgoName(algo))
	}
	script, err := parseParentCoinbase(aux.ParentCoinbase)
	if err != nil {
		return err
	}
	var parentRoot types.Hash
	copy(parentRoot[:], aux.ParentHeader[36:68])
	if types.MerkleBranchRoot(ParentTxLeaf(algo, aux.ParentCoinbase), aux.CoinbaseBranch, 0) != parentRoot {
		return ErrAuxParentMerkle
	}
	return checkNamecoinCommitment(script, aux, blockHash, ids.ChainID)
}

func checkParentPow(algo int, header []byte, target *big.Int) error {
	ok, err := powVerify(algo, header, target)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuxParentPow, err)
	}
	if !ok {
		return ErrAuxParentPow
	}
	return nil
}

// stdParentInfo: parent prev hash at bytes 4..36, height from the BIP34 push of the parent coinbase.
func stdParentInfo(aux *types.AuxPow) (prev types.Hash, height int64) {
	height = -1
	copy(prev[:], aux.ParentHeader[4:36])
	if script, err := parseParentCoinbase(aux.ParentCoinbase); err == nil {
		if h, ok := ParseBIP34Height(script); ok {
			height = h
		}
	}
	return
}

// ---- bitcoin80: sha256d, scrypt, x11, groestl

type bitcoin80Parent struct{}

func (bitcoin80Parent) Format() types.ParentFormat { return types.ParentBitcoin80 }

func (bitcoin80Parent) CheckLink(algo int, aux *types.AuxPow, blockHash types.Hash, ids AuxIDs) error {
	return checkStdLink(algo, aux, blockHash, ids)
}

func (bitcoin80Parent) CheckPow(algo int, aux *types.AuxPow, target *big.Int) error {
	return checkParentPow(algo, aux.ParentHeader, target)
}

// Info: the identity is the parent's real block hash: sha256d(header) for sha256d and scrypt (Litecoin family) and for
// DigiByte/Myriad skein, qubit and odocrypt parents, X11(header) for Dash-family x11 parents, GroestlcoinHash(header)
// for groestl parents, SHA-512/256d(header) for Radiant (sha512256d) parents.
func (bitcoin80Parent) Info(algo int, aux *types.AuxPow) (hash, prev types.Hash, height int64) {
	height = -1
	if len(aux.ParentHeader) < ParentHeaderLenStd {
		return
	}
	switch algo {
	case types.AlgoX11, types.AlgoGroestl, types.AlgoSHA512256D:
		if len(aux.ParentHeader) == ParentHeaderLenStd {
			if h, err := pow.Hash(algo, aux.ParentHeader); err == nil {
				hash = h
				break
			}
		}
		hash = types.DoubleSHA256(aux.ParentHeader)
	default:
		hash = types.DoubleSHA256(aux.ParentHeader)
	}
	prev, height = stdParentInfo(aux)
	return
}

// ---- kawpow: Ravencoin-family 124-byte header

type kawpowParent struct{}

func (kawpowParent) Format() types.ParentFormat { return types.ParentKawPow }

func (kawpowParent) CheckLink(algo int, aux *types.AuxPow, blockHash types.Hash, ids AuxIDs) error {
	return checkStdLink(algo, aux, blockHash, ids)
}

// CheckPow: KAWPOW ignores the 32-bit nonce field of the 80-byte part: it must be 0 so one parent cannot be
// submitted in several byte forms. The epoch must be in range before any light cache is touched.
func (kawpowParent) CheckPow(algo int, aux *types.AuxPow, target *big.Int) error {
	if binary.LittleEndian.Uint32(aux.ParentHeader[76:80]) != 0 {
		return ErrAuxKawPowNonce32
	}
	if e, maxE := progPowParentEpoch(algo, aux); e < 0 || e > maxE {
		return ErrAuxKawPowEpoch
	}
	return checkParentPow(algo, aux.ParentHeader, target)
}

func (kawpowParent) Info(algo int, aux *types.AuxPow) (hash, prev types.Hash, height int64) {
	height = -1
	if len(aux.ParentHeader) < ParentHeaderLenStd {
		return
	}
	hash = types.DoubleSHA256(aux.ParentHeader)
	if algo == types.AlgoFiroPow && len(aux.ParentHeader) == ParentHeaderLenKawPow {
		hash = pow.FiroBlockHash(aux.ParentHeader) // Firo's real block hash (sha256d of its 120-byte header)
	}
	copy(prev[:], aux.ParentHeader[4:36])
	if len(aux.ParentHeader) >= 84 {
		height = int64(binary.LittleEndian.Uint32(aux.ParentHeader[80:84]))
	}
	return
}

// KawPowParentEpoch returns the KAWPOW epoch of a kawpow parent header (nHeight / 7500), -1 if malformed.
func KawPowParentEpoch(aux *types.AuxPow) int {
	if aux == nil || len(aux.ParentHeader) != ParentHeaderLenKawPow {
		return -1
	}
	return int(binary.LittleEndian.Uint32(aux.ParentHeader[80:84]) / KawPowEpochLength)
}

// CheckAuxContextual applies the context-dependent AuxPoW rules, before the PoW check (Chain.AcceptHeader does),
// so a header failing them never forces a light-cache or seed-cache build. p == nil means "current rules".
//
// kawpow: the parent epoch must be at most pow.KawPowMaxEpoch. From p.KawPowFreeEpochHeight that is the whole rule.
// The block hash does not cover the AuxPoW, so one block can have two valid proofs with different parent heights;
// a rule that reads the parent height recorded from an earlier block's proof gives two honest nodes two different
// verdicts on a later block. Below that height (public testnet history only): the multi-parent rule from
// p.KawPowMultiParentHeight, the single ±MaxKawPowEpochDelta window before it.
//
// randomx: the parent time window and, below p.RandomXFreeKeyHeight, the old seed-key epoch rule
// (checkRandomXContext).
//
// equihash (Zcash-family parents): from p.ZcashOutputCommitHeight, the output commitment and the parent time
// window (checkZcashContext).
func CheckAuxContextual(h *types.Header, aux *types.AuxPow, prev *BlockIndex, p *Params) error {
	if !h.IsAuxPow() || aux == nil || prev == nil {
		return nil
	}
	if h.Algo() == types.AlgoRandomX {
		return checkRandomXContext(h, aux, prev, p)
	}
	if h.Algo() == types.AlgoOdocrypt {
		return checkOdocryptContext(h, aux)
	}
	if h.Algo() == types.AlgoFiroPow {
		return checkFiroPowContext(aux, prev, p)
	}
	if types.AlgoParentFormat(h.Algo()) == types.ParentZcash {
		return checkZcashContext(h, aux, prev, p)
	}
	if h.Algo() != types.AlgoKawPow {
		return nil
	}
	e := KawPowParentEpoch(aux)
	if e < 0 || e > pow.KawPowMaxEpoch {
		return ErrAuxKawPowEpoch
	}
	if p == nil || prev.Height+1 >= p.KawPowFreeEpochHeight {
		return nil // any epoch <= pow.KawPowMaxEpoch: no rule may read a parent height recorded from an earlier proof
	}
	if prev.Height+1 >= p.KawPowMultiParentHeight {
		return kawpowMultiParentEpochOK(e, prev)
	}
	for x := prev.LastOfAlgo(types.AlgoKawPow); x != nil; x = x.prevSameAlgo() {
		if !x.HasAuxPow || x.ParentHeight < 0 {
			continue
		}
		last := int(x.ParentHeight / KawPowEpochLength)
		if d := e - last; d > MaxKawPowEpochDelta || d < -MaxKawPowEpochDelta {
			return fmt.Errorf("%w: epoch %d, last recorded %d", ErrAuxKawPowEpoch, e, last)
		}
		return nil
	}
	return nil
}

// kawpowMultiParentEpochOK: the retired multi-parent kawpow epoch rule (public testnet history between
// KawPowMultiParentHeight and KawPowFreeEpochHeight; see KawPowEpochLookback).
func kawpowMultiParentEpochOK(e int, prev *BlockIndex) error {
	recent := make(map[int]struct{}, MaxKawPowParentEpochs)
	n := 0
	for x := prev.LastOfAlgo(types.AlgoKawPow); x != nil && n < KawPowEpochLookback; x = x.prevSameAlgo() {
		if !x.HasAuxPow || x.ParentHeight < 0 {
			continue
		}
		n++
		r := int(x.ParentHeight / KawPowEpochLength)
		if d := e - r; d <= MaxKawPowEpochDelta && d >= -MaxKawPowEpochDelta {
			return nil
		}
		recent[r] = struct{}{}
	}
	if len(recent) < MaxKawPowParentEpochs {
		return nil
	}
	return fmt.Errorf("%w: epoch %d is not near any of the %d recent kawpow parent epochs (max %d)",
		ErrAuxKawPowEpoch, e, len(recent), MaxKawPowParentEpochs)
}

// ParentInfo extracts registry data from an AuxPoW (SPEC §8): the parent block identity, the parent prev hash, and
// the parent height when known (kawpow: nHeight; bitcoin80: BIP34 height in the parent coinbase, else -1).
// sha256d/scrypt/kawpow identities are sha256d of the full ParentHeader bytes (unchanged since v1).
func ParentInfo(aux *types.AuxPow, algo int) (parentHash, parentPrev types.Hash, parentHeight int64) {
	parentHeight = -1
	if aux == nil {
		return
	}
	v, err := ParentVerifierFor(algo)
	if err != nil {
		return
	}
	return v.Info(algo, aux)
}

// LightPowParent returns the parent header of a kawpow/firopow AuxPoW block when everything cheaper than the light
// cache passes: the AuxPoW link (commitment, merkle path) and the cheap final-hash stage of the parent PoW against
// the Veinium target. ok is false for other algos and for blocks rejected before any light-cache work; the node's
// DoS policy (node/chain/lightctx_policy.go) uses it to decide whether a cache build may be spent on the block.
// It does no light-cache work.
func LightPowParent(h *types.Header, aux *types.AuxPow, p *Params) (algo int, parent []byte, ok bool) {
	algo = h.Algo()
	if (algo != types.AlgoKawPow && algo != types.AlgoFiroPow) || !h.IsAuxPow() || aux == nil ||
		len(aux.ParentHeader) != ParentHeaderLenKawPow {
		return algo, nil, false
	}
	if CheckAuxPowLink(h, aux, p) != nil {
		return algo, nil, false
	}
	target, err := targetForAlgo(h.Bits, algo, p)
	if err != nil || !pow.CheapPowOK(algo, aux.ParentHeader, target) {
		return algo, nil, false
	}
	return algo, aux.ParentHeader, true
}
