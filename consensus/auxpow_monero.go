package consensus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow/randomx"
)

// Monero parents (algo randomx), SPEC §3.3. A compact proof (pow/randomx/DESIGN.md) mapped onto the AuxPow
// fields without changing the AuxPow wire format:
//
//	ParentHeader   = seedKey [32] | txCount u32 LE | Monero block header bytes (major, minor, timestamp varints,
//	                 prev_id [32], nonce u32), canonical varints, major_version >= 12 (RandomX era)
//	ParentCoinbase = the Monero miner tx (v1, or v2 with RCT type 0), <= 64 KiB
//	CoinbaseBranch = Monero tree-hash branch of the miner tx (index 0), length fixed by txCount
//	ChainBranch    = P2Pool aux merkle proof of the Veinium block hash (<= 8 hashes)
//	ChainIndex     = must equal AuxSlot(MoneroChainID, nonce, n_aux_chains): derived, never chosen by the prover
//	ParentChainTag = free (e.g. "XMR")
//
// The miner tx extra must hold exactly one merge-mining tag (0x03: P2Pool params || aux root). The RandomX input is
// the hashing blob header || tree root || varint(txCount); RandomX(seedKey, blob) read little-endian must be <=
// the Veinium target. The seed key cannot be checked against Monero, so CheckAuxContextual bounds which keys a
// chain branch may use before any RandomX work (seed epochs).

const (
	moneroPrefixLen      = 36 // seed key + tx count
	maxMoneroHeaderLen   = 76
	maxMoneroMinerTxLen  = 64 << 10
	maxMoneroAuxBranch   = 8
	minMoneroMajor       = 12 // RandomX era (Monero v12, Nov 2019)
	maxMoneroParentDrift = 2 * 3600
)

var (
	// ErrAuxRandomXEpoch: the parent seed key/epoch is not allowed on this chain branch (DoS rule, SPEC §3.3).
	ErrAuxRandomXEpoch = errors.New("auxpow: randomx seed key / epoch not allowed on this branch")
	// ErrAuxParentTime: the parent timestamp is more than 2 h away from the Veinium header time.
	ErrAuxParentTime = errors.New("auxpow: parent timestamp too far from the block time")
)

// MoneroAuxParts splits a Monero ParentHeader into seed key, tx count and Monero header bytes.
func MoneroAuxParts(aux *types.AuxPow) (seed types.Hash, txCount uint32, header []byte, err error) {
	if aux == nil || len(aux.ParentHeader) <= moneroPrefixLen || len(aux.ParentHeader) > moneroPrefixLen+maxMoneroHeaderLen {
		return seed, 0, nil, fmt.Errorf("%w: monero proof header %d bytes", ErrAuxParentHeader, len(aux.ParentHeader))
	}
	copy(seed[:], aux.ParentHeader[:32])
	txCount = binary.LittleEndian.Uint32(aux.ParentHeader[32:36])
	return seed, txCount, aux.ParentHeader[moneroPrefixLen:], nil
}

// BuildMoneroParentHeader is the inverse of MoneroAuxParts (pools, tools, tests).
func BuildMoneroParentHeader(seed types.Hash, txCount uint32, header []byte) []byte {
	out := append(seed[:0:0], seed[:]...)
	out = binary.LittleEndian.AppendUint32(out, txCount)
	return append(out, header...)
}

type moneroParent struct{}

func (moneroParent) Format() types.ParentFormat { return types.ParentMonero }

// moneroParse parses and links the compact proof: hashing blob, miner tx, header.
func moneroParse(aux *types.AuxPow) (seed types.Hash, hb []byte, tx *randomx.MinerTx, hdr *randomx.MoneroHeader, err error) {
	seed, txCount, header, err := MoneroAuxParts(aux)
	if err != nil {
		return
	}
	if hdr, _, err = randomx.ParseMoneroHeader(header); err != nil {
		err = fmt.Errorf("%w: %v", ErrAuxParentHeader, err)
		return
	}
	if hdr.MajorVersion < minMoneroMajor {
		err = fmt.Errorf("%w: monero major version %d (RandomX needs >= %d)", ErrAuxParentHeader, hdr.MajorVersion, minMoneroMajor)
		return
	}
	if len(aux.ParentCoinbase) > maxMoneroMinerTxLen {
		err = fmt.Errorf("%w: miner tx too large", ErrAuxCoinbase)
		return
	}
	if len(aux.CoinbaseBranch) > randomx.MaxBranchDepth {
		err = fmt.Errorf("%w: tree branch too long", ErrAuxParentMerkle)
		return
	}
	if _, _, perr := randomx.ParseMinerTx(aux.ParentCoinbase); perr != nil {
		err = fmt.Errorf("%w: %v", ErrAuxCoinbase, perr)
		return
	}
	branch := make([]randomx.Hash32, len(aux.CoinbaseBranch))
	for i, h := range aux.CoinbaseBranch {
		branch[i] = h
	}
	hb, tx, perr := randomx.ParentHashingBlob(header, aux.ParentCoinbase, branch, uint64(txCount))
	if perr != nil {
		if errors.Is(perr, randomx.ErrTrailing) || errors.Is(perr, randomx.ErrVarint) || errors.Is(perr, randomx.ErrTruncated) {
			err = fmt.Errorf("%w: %v", ErrAuxParentHeader, perr)
		} else {
			err = fmt.Errorf("%w: %v", ErrAuxParentMerkle, perr)
		}
		return
	}
	return seed, hb, tx, hdr, nil
}

func (moneroParent) CheckLink(algo int, aux *types.AuxPow, blockHash types.Hash, ids AuxIDs) error {
	if len(aux.ChainBranch) > maxMoneroAuxBranch {
		return ErrAuxBranchTooLong
	}
	_, _, tx, _, err := moneroParse(aux)
	if err != nil {
		return err
	}
	tag, err := randomx.FindMergeMiningTag(tx.Extra)
	switch {
	case errors.Is(err, randomx.ErrNoMMTag):
		return ErrAuxNoMagic
	case errors.Is(err, randomx.ErrMultipleMMTags):
		return ErrAuxMultipleMagic
	case err != nil:
		return fmt.Errorf("%w: %v", ErrAuxCoinbase, err)
	}
	n, nonce := tag.MergeMiningParams()
	if aux.ChainIndex != randomx.AuxSlot(ids.MoneroChainID, nonce, n) {
		return ErrAuxChainIndex
	}
	branch := make([]randomx.Hash32, len(aux.ChainBranch))
	for i, h := range aux.ChainBranch {
		branch[i] = h
	}
	if err := randomx.VerifyAuxProof(tag, ids.MoneroChainID, blockHash, branch); err != nil {
		return fmt.Errorf("%w: %v", ErrAuxRootMismatch, err)
	}
	return nil
}

// CheckPow: RandomX light mode, the most expensive check of the node; it runs after every structural check (and
// CheckAuxContextual's seed-epoch rule runs before CheckHeaderPow in Chain.AcceptHeader).
func (moneroParent) CheckPow(algo int, aux *types.AuxPow, target *big.Int) error {
	seed, hb, _, _, err := moneroParse(aux)
	if err != nil {
		return err
	}
	h, err := cachedHash(aux, algo, func() (types.Hash, error) {
		return types.Hash(randomXBackend().Hash(seed[:], hb)), nil
	})
	if err != nil {
		return err
	}
	if !randomx.MeetsTarget(h, target) {
		return ErrAuxParentPow
	}
	return nil
}

// Info: parent identity = the Monero block id (cn_fast_hash of the hashing blob), prev_id, txin_gen height.
func (moneroParent) Info(algo int, aux *types.AuxPow) (hash, prev types.Hash, height int64) {
	height = -1
	_, hb, tx, hdr, err := moneroParse(aux)
	if err != nil {
		return
	}
	return types.Hash(randomx.BlockIDFromHashingBlob(hb)), types.Hash(hdr.PrevID), int64(tx.Height)
}

// moneroSeedInfo returns (seed key, seed epoch height, parent timestamp) of a Monero AuxPoW (cheap parse, no
// branch check).
func moneroSeedInfo(aux *types.AuxPow) (seed types.Hash, epoch uint64, ts uint64, err error) {
	seed, _, header, err := MoneroAuxParts(aux)
	if err != nil {
		return
	}
	hdr, _, err := randomx.ParseMoneroHeader(header)
	if err != nil {
		return seed, 0, 0, fmt.Errorf("%w: %v", ErrAuxParentHeader, err)
	}
	tx, _, err := randomx.ParseMinerTx(aux.ParentCoinbase)
	if err != nil {
		return seed, 0, 0, fmt.Errorf("%w: %v", ErrAuxCoinbase, err)
	}
	return seed, randomx.SeedHeight(tx.Height), hdr.Timestamp, nil
}

// checkRandomXContext is the contextual randomx rule (cheap, before any RandomX work).
//
// From p.RandomXFreeKeyHeight (p == nil: current rules) it is only the parent time window: the parent timestamp
// must be within 2 h of the Veinium header time; the seed key and its epoch are free. A node cannot check a key
// against Monero, so any rule that lets a block "reserve" a key lets a made-up key lock real parents out; the
// cost of junk keys (one 256 MiB cache build each) is bounded by node policy instead (node/chain
// randomx_policy.go, node/p2p admitRandomXKey), and a block with a new key and a valid proof of work costs its
// miner a full block of work.
//
// Below that height, the retired seed-key rule (pow/randomx/DESIGN.md rule A). With (E1, K1) the last recorded randomx parent on prev's branch and (E0, K0) the last one with an
// older epoch, a new randomx aux header with epoch E = SeedHeight(parent height) and key K is valid only if:
// E == E1 && K == K1 (same epoch), or E == E1-2048 == E0 && K == K0 (stale template right after a switch), or
// E == E1+2048 (one epoch forward: the first header on the branch fixes the new key). The first randomx block of
// a branch is free. The parent timestamp must be within 2 h of the Veinium header time.
func checkRandomXContext(h *types.Header, aux *types.AuxPow, prev *BlockIndex, p *Params) error {
	seed, e, ts, err := moneroSeedInfo(aux)
	if err != nil {
		return err
	}
	if d := int64(ts) - int64(h.Time); d > maxMoneroParentDrift || d < -maxMoneroParentDrift {
		return fmt.Errorf("%w: parent %d, block %d", ErrAuxParentTime, ts, h.Time)
	}
	if p == nil || prev.Height+1 >= p.RandomXFreeKeyHeight {
		return nil
	}
	if tx := moneroMaxHeight(int64(h.Time)); e > uint64(tx) {
		return fmt.Errorf("%w: epoch %d ahead of real time (max parent height %d)", ErrAuxRandomXEpoch, e, tx)
	}
	var last *BlockIndex
	for x := prev.LastOfAlgo(types.AlgoRandomX); x != nil; x = x.prevSameAlgo() {
		if x.HasAuxPow && x.ParentHeight >= 0 {
			last = x
			break
		}
	}
	if last == nil {
		return nil
	}
	e1 := randomx.SeedHeight(uint64(last.ParentHeight))
	switch {
	case e == e1:
		if seed != last.ParentSeed {
			return fmt.Errorf("%w: epoch %d already uses another key", ErrAuxRandomXEpoch, e)
		}
		return nil
	case e == e1+randomx.SeedHashEpochBlocks:
		return nil
	case e+randomx.SeedHashEpochBlocks == e1:
		for x := last; x != nil; x = x.prevSameAlgo() {
			if !x.HasAuxPow || x.ParentHeight < 0 {
				continue
			}
			if e0 := randomx.SeedHeight(uint64(x.ParentHeight)); e0 < e1 {
				if e0 == e && seed == x.ParentSeed {
					return nil
				}
				break
			}
		}
	}
	return fmt.Errorf("%w: epoch %d (last recorded %d)", ErrAuxRandomXEpoch, e, e1)
}

// Monero real-time anchor (block 3829316 at 1797441100, 120 s blocks). A parent may not claim a seed epoch beyond
// the Monero height reachable at the Veinium header time plus one day of slack, so epochs cannot advance faster
// than real time.
const (
	moneroAnchorHeight = 3829316
	moneroAnchorTime   = 1797441100
	moneroSlackBlocks  = 720
)

func moneroMaxHeight(t int64) int64 {
	d := t - moneroAnchorTime
	if d < 0 {
		d = 0
	}
	return moneroAnchorHeight + d/120 + moneroSlackBlocks
}

// BuildMoneroAuxPow builds a synthetic single-transaction Monero parent (major/minor 16, v2 miner tx at height
// with one output, tx_extra = pubkey + merge-mining tag for one aux chain = blockHash) committing to blockHash,
// with the given seed key, timestamp and nonce. For regtest mining, tools and tests; the RandomX PoW is not
// ground here (see MoneroHashingBlob).
func BuildMoneroAuxPow(blockHash, seed types.Hash, height, timestamp uint64, nonce uint32, tag string) *types.AuxPow {
	extra := []byte{randomx.TxExtraTagPubKey}
	pk := types.DoubleSHA256(append([]byte("veinium-fake-monero-key"), blockHash[:]...))
	extra = append(extra, pk[:]...)
	mm := randomx.AppendVarint(nil, randomx.EncodeMergeMiningParams(1, 0))
	mm = append(mm, blockHash[:]...)
	extra = append(extra, randomx.TxExtraMergeMiningTag)
	extra = randomx.AppendVarint(extra, uint64(len(mm)))
	extra = append(extra, mm...)

	tx := randomx.AppendVarint(nil, 2)          // version
	tx = randomx.AppendVarint(tx, height+60)    // unlock_time
	tx = randomx.AppendVarint(tx, 1)            // vin count
	tx = append(tx, 0xff)                       // txin_gen
	tx = randomx.AppendVarint(tx, height)       // height
	tx = randomx.AppendVarint(tx, 1)            // vout count
	tx = randomx.AppendVarint(tx, 600000000000) // amount
	tx = append(tx, 0x02)                       // txout_to_key
	tx = append(tx, pk[:]...)
	tx = randomx.AppendVarint(tx, uint64(len(extra)))
	tx = append(tx, extra...)
	tx = append(tx, 0) // RCTTypeNull

	hdr := randomx.AppendVarint(nil, 16)
	hdr = randomx.AppendVarint(hdr, 16)
	hdr = randomx.AppendVarint(hdr, timestamp)
	prev := types.DoubleSHA256(binary.LittleEndian.AppendUint64([]byte("veinium-fake-monero-prev"), height))
	hdr = append(hdr, prev[:]...)
	hdr = binary.LittleEndian.AppendUint32(hdr, nonce)

	a := &types.AuxPow{ParentCoinbase: tx, CoinbaseBranch: []types.Hash{}, ChainBranch: []types.Hash{},
		ParentHeader: BuildMoneroParentHeader(seed, 1, hdr)}
	copy(a.ParentChainTag[:], tag)
	return a
}

// SetMoneroNonce rewrites the Monero header nonce of a Monero AuxPoW (the last 4 bytes of ParentHeader).
func SetMoneroNonce(aux *types.AuxPow, nonce uint32) {
	binary.LittleEndian.PutUint32(aux.ParentHeader[len(aux.ParentHeader)-4:], nonce)
}

// MoneroPowHash computes RandomX(seed, hashing blob) of a Monero AuxPoW (no memo; for miners and tools).
func MoneroPowHash(aux *types.AuxPow) (types.Hash, error) {
	seed, hb, _, _, err := moneroParse(aux)
	if err != nil {
		return types.Hash{}, err
	}
	return types.Hash(randomXBackend().Hash(seed[:], hb)), nil
}
