// Package mining builds block templates (direct getblocktemplate mining and merged-mining aux blocks) and
// contains small CPU solvers used by regtest RPCs (generatetoaddress) and tests.
package mining

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/mempool"
	"github.com/Veinium/veinium/pow"
)

// ErrAlgoResting: the requested algo mined the previous MaxConsecutive blocks, so the next block must use
// another algo (consensus ErrMaxConsecutive); no template is built for it until another algo extends the tip.
var ErrAlgoResting = errors.New("algo resting (max consecutive blocks reached)")

// ErrBeforeLaunch: the network has an announced launch time (mainnet) and the node's clock has not reached it.
// No work is handed out: a block dated before the launch is invalid, so mining now could only waste hashrate.
var ErrBeforeLaunch = errors.New("mining has not started")

// ErrWaitingLaunchBlock: the launch time has passed but block 1, which must carry a Bitcoin header stamped after
// the launch (consensus.CheckLaunchAnchor), is not in the chain yet. Only NewLaunchTemplate builds that block;
// pools get work from block 2 on.
var ErrWaitingLaunchBlock = errors.New("mining has not started: waiting for the launch block (block 1, anchored to the first Bitcoin block after the launch time)")

// BlockVersionBase is the base header version (BIP9-style top bits); algo and aux flag are OR-ed in.
const BlockVersionBase = 0x20000000

// MaxTemplateTxBytes is the room left for mempool transactions in a template.
const MaxTemplateTxBytes = consensus.MaxBlockSize - 20_000

// Template is a candidate block.
type Template struct {
	Block   *types.Block
	Height  int64
	Reward  int64
	Fees    int64
	Algo    int
	Aux     bool
	Target  *big.Int
	MinTime int64
	Created time.Time
	TxFees  []int64
	// DevFund is the development fund output of the coinbase (SPEC §6.1): floor(Reward * 3 / 100) once active,
	// else 0. It is paid out of Reward; fees go entirely to the miner.
	DevFund int64
}

// CoinbaseValue = reward + fees: the total of the coinbase outputs, development fund included (getblocktemplate
// "coinbasevalue", Bitcoin/Dash convention).
func (t *Template) CoinbaseValue() int64 { return t.Reward + t.Fees }

// MinerValue = reward + fees - development fund: what the miner's own outputs receive (createauxblock
// "coinbasevalue", the value paid to the requested address).
func (t *Template) MinerValue() int64 { return t.Reward + t.Fees - t.DevFund }

// NewTemplate builds a block template on the current tip paying payScript.
func NewTemplate(c *chain.Chain, mp *mempool.Mempool, algo int, aux bool, payScript []byte) (*Template, error) {
	return newTemplate(c, mp, algo, aux, payScript, nil)
}

// NewLaunchTemplate builds block 1 of a network with a launch anchor: a direct sha256d block whose coinbase
// carries btcHeader, which must pass consensus.CheckLaunchAnchorHeader. It fails once the chain has a block 1.
func NewLaunchTemplate(c *chain.Chain, payScript, btcHeader []byte) (*Template, error) {
	p := c.Params()
	if !p.LaunchAnchorActive(consensus.LaunchAnchorHeight) {
		return nil, errors.New("this network has no launch block")
	}
	if h := c.Tip().Height; h != consensus.LaunchAnchorHeight-1 {
		return nil, fmt.Errorf("%w (height %d)", ErrChainStarted, h)
	}
	if err := consensus.CheckLaunchAnchorHeader(btcHeader, p); err != nil {
		return nil, err
	}
	return newTemplate(c, nil, types.AlgoSHA256D, false, payScript, btcHeader)
}

// ErrChainStarted: the launch block already exists.
var ErrChainStarted = errors.New("the chain has already started")

func newTemplate(c *chain.Chain, mp *mempool.Mempool, algo int, aux bool, payScript, anchor []byte) (*Template, error) {
	if !types.ValidAlgo(algo) {
		return nil, errors.New("unknown algo")
	}
	if !aux && !types.AlgoDirect(algo) {
		return nil, fmt.Errorf("%s can only be merged-mined (use createauxblock)", types.AlgoName(algo))
	}
	p := c.Params()

	t := &Template{Algo: algo, Aux: aux, Created: time.Now()}
	var tip *consensus.BlockIndex
	var bits uint32
	c.Locked(func(tp *consensus.BlockIndex) {
		tip = tp
		bits = consensus.NextBits(tp, algo, p)
		t.Reward = consensus.BlockReward(tp, algo, p)
	})
	t.Height = tip.Height + 1
	if !p.AlgoEnabled(algo, t.Height) {
		return nil, fmt.Errorf("%s is not enabled on this network at height %d", types.AlgoName(algo), t.Height)
	}
	// A block of this algo would break MaxConsecutive (SPEC §4): hand out no work that can never be valid, so pools
	// and miners switch to another algo instead of grinding (found on testnet3, 16/12, demo pool + heartbeat).
	if p.MaxConsecutive > 0 && p.NumEnabled(t.Height) >= 2 {
		n := 0
		for x := tip; x != nil && n < p.MaxConsecutive && x.Algo == algo; x = x.Parent {
			n++
		}
		if n >= p.MaxConsecutive {
			return nil, fmt.Errorf("%w: %s has mined the last %d blocks; mine another algo for one block",
				ErrAlgoResting, types.AlgoName(algo), n)
		}
	}
	t.MinTime = tip.MedianTimePast() + 1
	now := c.Now()
	if p.LaunchTime > 0 {
		if now < p.LaunchTime {
			return nil, fmt.Errorf("%w: %s mining starts at %s (in %s)", ErrBeforeLaunch, p.Name,
				time.Unix(p.LaunchTime, 0).UTC().Format("2006-01-02 15:04:05 UTC"),
				(time.Duration(p.LaunchTime-now) * time.Second).String())
		}
		if t.MinTime < p.LaunchTime {
			t.MinTime = p.LaunchTime
		}
	}
	if now < t.MinTime {
		now = t.MinTime
	}
	if p.LaunchAnchorActive(t.Height) && anchor == nil {
		return nil, ErrWaitingLaunchBlock
	}
	var txs []*types.Tx
	if mp != nil {
		descs := mp.Txs()
		fee := map[types.Hash]int64{}
		for _, d := range descs {
			fee[d.ID] = d.Fee
		}
		txs, t.Fees = mp.SelectForBlockAt(MaxTemplateTxBytes, t.Height, tip.MedianTimePast())
		for _, tx := range txs {
			t.TxFees = append(t.TxFees, fee[tx.TxID()])
		}
	}
	t.DevFund = consensus.DevFundAt(t.Height, t.Reward, p)
	if t.DevFund > 0 && !p.DevFundConfigured() {
		return nil, consensus.ErrDevFundUnset
	}
	extra := make([]byte, 8)
	for rand.Read(extra); bytes.Contains(extra, consensus.MergedMiningMagic); rand.Read(extra) {
		// a Veinium coinbase must not contain the merged-mining magic (consensus.ErrCoinbaseAuxMagic)
	}
	cb := consensus.CreateCoinbaseWithDevFund(t.Height, t.Reward, t.Fees, payScript,
		append(consensus.PushData(extra), consensus.PushData([]byte("/veiniumd/"))...), p)
	if p.LaunchAnchorActive(t.Height) {
		cb.Outputs = append(cb.Outputs, types.TxOut{ScriptPubKey: consensus.LaunchAnchorScript(anchor)})
	}
	b := &types.Block{Txs: append([]*types.Tx{cb}, txs...)}
	b.Header.Version = BlockVersionBase
	b.Header.SetAlgo(algo)
	if aux {
		b.Header.Version |= types.VersionAuxPow
	}
	b.Header.PrevBlock = tip.Hash
	b.Header.Time = uint32(now)
	b.Header.Bits = bits
	b.Header.MerkleRoot = b.TxMerkleRoot()
	t.Block = b
	var err error
	if t.Target, err = consensus.TargetFromBits(bits); err != nil {
		return nil, err
	}
	return t, nil
}

// SolveDirect grinds the header nonce until the algo hash meets the target (regtest / tests only).
func SolveDirect(b *types.Block, maxTries uint64) error {
	target, err := consensus.TargetFromBits(b.Header.Bits)
	if err != nil {
		return err
	}
	for i := uint64(0); i < maxTries; i++ {
		h, err := pow.Hash(b.Header.Algo(), b.Header.Bytes())
		if err != nil {
			return err
		}
		if pow.HashToBig(h).Cmp(target) <= 0 {
			return nil
		}
		b.Header.Nonce++
		if b.Header.Nonce == 0 {
			b.Header.Time++
		}
	}
	return ErrNoSolution
}

// ErrNoSolution: SolveDirect used all its tries without meeting the target.
var ErrNoSolution = errors.New("no solution found")

// RegtestMoneroSeed and RegtestMoneroHeight fix the RandomX seed key and Monero height of synthetic Monero parents
// (one seed epoch, so the seed-epoch rule always holds; one 256 MiB light cache).
var (
	RegtestMoneroSeed   = types.DoubleSHA256([]byte("veinium regtest randomx seed"))
	RegtestMoneroHeight = uint64(3000000)
)

// ErrNoFakeParent: the algo's parent PoW has no CPU-feasible solver (Equihash): merge-mine from a real pool.
var ErrNoFakeParent = errors.New("no synthetic parent for this algo (equihash: merge-mine from a real Zcash-family parent)")

// FakeAuxPowForBlock builds a synthetic parent AuxPoW for block b (regtest / tests): bitcoin80 and kawpow parents
// as FakeParentAuxPow, Monero parents with the regtest seed key and the block's own time.
func FakeAuxPowForBlock(b *types.Block, target *big.Int, tag string, parentHeight int64, maxTries uint64) (*types.AuxPow, error) {
	algo := b.Header.Algo()
	if types.AlgoParentFormat(algo) == types.ParentMonero {
		a := consensus.BuildMoneroAuxPow(b.Hash(), RegtestMoneroSeed, RegtestMoneroHeight, uint64(b.Header.Time), 0, tag)
		for n := uint64(0); n < maxTries && n <= 0xffffffff; n++ {
			consensus.SetMoneroNonce(a, uint32(n))
			h, err := consensus.MoneroPowHash(a)
			if err != nil {
				return nil, err
			}
			if pow.HashToBig(h).Cmp(target) <= 0 {
				return a, nil
			}
		}
		return nil, errors.New("fake parent: no solution")
	}
	return fakeParentAuxPow(b.Hash(), algo, target, tag, parentHeight, maxTries, b.Header.Time)
}

// FakeParentAuxPow builds an AuxPoW for block hash h from a synthetic bitcoin80 / kawpow parent chain block
// (regtest / tests): a parent coinbase committing to h (merkle size 1), parent header ground until its PoW meets
// target. tag is the ParentChainTag. Monero parents need the block time: use FakeAuxPowForBlock.
func FakeParentAuxPow(h types.Hash, algo int, target *big.Int, tag string, parentHeight int64, maxTries uint64) (*types.AuxPow, error) {
	return fakeParentAuxPow(h, algo, target, tag, parentHeight, maxTries, uint32(time.Now().Unix()))
}

// fakeParentAuxPow is FakeParentAuxPow with the parent timestamp (odocrypt parents must be within
// consensus.MaxOdocryptParentDrift of the Veinium block time, and their Odocrypt key derives from it).
func fakeParentAuxPow(h types.Hash, algo int, target *big.Int, tag string, parentHeight int64, maxTries uint64, ptime uint32) (*types.AuxPow, error) {
	switch types.AlgoParentFormat(algo) {
	case types.ParentZcash:
		return nil, ErrNoFakeParent
	case types.ParentMonero:
		return nil, errors.New("monero parents need the block: use FakeAuxPowForBlock")
	}
	commit := consensus.BuildAuxCommitment(h, 1, 0)
	ss := append(consensus.BIP34HeightScript(parentHeight), consensus.PushData(commit)...)
	cb := &types.Tx{Version: 1,
		Inputs:  []types.TxIn{{Prev: types.OutPoint{Index: 0xFFFFFFFF}, ScriptSig: ss, Sequence: 0xFFFFFFFF}},
		Outputs: []types.TxOut{{Value: 50, ScriptPubKey: []byte{0x51}}}}
	ph := types.Header{Version: 0x20000000, MerkleRoot: consensus.ParentTxLeaf(algo, cb.Bytes()),
		Time: ptime, Bits: 0x207fffff}
	binary.LittleEndian.PutUint32(ph.PrevBlock[:], uint32(parentHeight)) // deterministic per height
	copy(ph.PrevBlock[4:], tag)
	mk := func(header []byte) *types.AuxPow {
		a := &types.AuxPow{ParentCoinbase: cb.Bytes(), ChainIndex: consensus.ExpectedChainIndex(0, consensus.VeinChainID, 1),
			ParentHeader: header}
		copy(a.ParentChainTag[:], tag)
		return a
	}
	if types.AlgoParentFormat(algo) == types.ParentKawPow {
		// 124-byte Ravencoin/Firo-style header: header80 | nHeight | nNonce64 | mixHash.
		compute := pow.KawPowCompute
		if algo == types.AlgoFiroPow {
			compute = pow.FiroPowCompute
		}
		h80 := ph.Bytes()
		for nonce := uint64(0); nonce < maxTries; nonce++ {
			mix, final, err := compute(h80, uint32(parentHeight), nonce)
			if err != nil {
				return nil, err
			}
			if pow.HashToBig(final).Cmp(target) <= 0 {
				hdr := append([]byte(nil), h80...)
				hdr = binary.LittleEndian.AppendUint32(hdr, uint32(parentHeight))
				hdr = binary.LittleEndian.AppendUint64(hdr, nonce)
				hdr = append(hdr, mix[:]...)
				return mk(hdr), nil
			}
		}
		return nil, errors.New("fake parent: no solution")
	}
	for i := uint64(0); i < maxTries; i++ {
		hh, err := pow.Hash(algo, ph.Bytes())
		if err != nil {
			return nil, err
		}
		if pow.HashToBig(hh).Cmp(target) <= 0 {
			return mk(ph.Bytes()), nil
		}
		ph.Nonce++
	}
	return nil, errors.New("fake parent: no solution")
}

// AuxCache keeps recently created aux blocks so submitauxblock can find them by hash (Namecoin AuxpowMiner).
type AuxCache struct {
	mu      sync.Mutex
	blocks  map[types.Hash]*Template
	current map[string]*Template // (algo|script) -> latest template
	order   []types.Hash
	// Refresh is how long a template is reused while the tip is unchanged.
	Refresh time.Duration
}

func NewAuxCache() *AuxCache {
	return &AuxCache{blocks: map[types.Hash]*Template{}, current: map[string]*Template{}, Refresh: 30 * time.Second}
}

// Get returns a cached aux template for (algo, script) on tip, or builds a new one.
func (a *AuxCache) Get(c *chain.Chain, mp *mempool.Mempool, algo int, payScript []byte) (*Template, error) {
	key := fmt.Sprintf("%d|%x", algo, payScript)
	tip := c.Tip()
	a.mu.Lock()
	defer a.mu.Unlock()
	if t, ok := a.current[key]; ok && t.Block.Header.PrevBlock == tip.Hash && time.Since(t.Created) < a.Refresh {
		return t, nil
	}
	t, err := NewTemplate(c, mp, algo, true, payScript)
	if err != nil {
		return nil, err
	}
	h := t.Block.Hash()
	a.blocks[h] = t
	a.current[key] = t
	a.order = append(a.order, h)
	for len(a.order) > 256 {
		delete(a.blocks, a.order[0])
		a.order = a.order[1:]
	}
	return t, nil
}

// Lookup finds a template by block hash.
func (a *AuxCache) Lookup(h types.Hash) *Template {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.blocks[h]
}
