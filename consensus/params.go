package consensus

import (
	"bytes"
	"fmt"
	"math/big"
	"sync"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow"
)

const (
	// CoinUnit is the number of satoshis in 1 VNM (Veinium).
	CoinUnit int64 = 100_000_000
	// MaxMoney is the absolute hard cap (SPEC §6): 21,024,000 VNM. Used by context-free tx sanity checks.
	MaxMoney int64 = 21_024_000 * CoinUnit
	// MaxBlockSize is the maximum serialized block size in bytes.
	MaxBlockSize = 2_000_000
	// MaxTxSize is the maximum serialized size of a non-coinbase transaction in a block (from
	// Params.MaxTxSizeHeight). Signature hashing is quadratic in the transaction size (every input hashes the whole
	// transaction): one 2 MB transaction with 13,600 inputs costs about 30 s of hashing on a fast desktop CPU,
	// which a miner could use to stall every node at each of its blocks. At 100,000 bytes (the relay limit since
	// the first release, so no wallet ever makes a larger one) a block full of such transactions costs under 2 s.
	MaxTxSize = 100_000
	// MedianTimeSpan is the number of blocks used for the median-time-past rule (SPEC §4).
	MedianTimeSpan = 11
	// MaxAuxChainBranch is the maximum aux chain merkle branch length (Namecoin: 30).
	MaxAuxChainBranch = 30
	// VeinChainID is the Veinium merged-mining (AuxPoW) chain id (SPEC §3): 0x564E = "VN". Chosen not to collide
	// with the chain ids of known merged-mined chains (Namecoin 0x0001, Dogecoin 0x0062, Myriadcoin 0x005A, ...).
	VeinChainID uint32 = 0x564E
	// GenesisTime is 2026-12-16 00:00:00 UTC.
	GenesisTime uint32 = 1797379200
	// GenesisMessage is embedded in the genesis coinbase scriptSig.
	GenesisMessage = "Veinium 2026-12-16 - mine what you want, protect small chains"
	// GenesisVersion: algo sha256d (0), direct (no auxpow).
	GenesisVersion int32 = 1
)

// Params holds every consensus parameter of a network (consensus/api.go contract + additions).
type Params struct {
	Name        string
	Magic       [4]byte
	P2PPort     int
	RPCPort     int
	AddrVersion byte

	PowLimit     [types.NumAlgos]*big.Int
	PowLimitBits [types.NumAlgos]uint32 // compact form of PowLimit (genesis / fallback difficulty per algo)

	// AlgoActivation[a] is the first block height at which algo a is valid on this network; AlgoNever (< 0) means
	// the algo is disabled (its blocks are invalid). Enabled sets only grow with height, so a block valid at height h
	// stays valid. Every per-algo loop (LWMA spacing, weight, balancing, finality) only considers enabled algos.
	AlgoActivation [types.NumAlgos]int64

	TargetSpacing  int64 // overall target spacing, seconds (60); per algo = TargetSpacing * NumEnabled(height)
	LWMAWindow     int   // N (45)
	MaxConsecutive int   // 6; <= 0 disables the rule
	MaxFutureTime  int64 // seconds a block time may be ahead of (network-adjusted) now (120)

	BaseSubsidy      int64 // 10 VNM in sat
	HalvingInterval  int64 // 1,051,200 blocks
	MaxMoney         int64 // network cap enforced on the cumulative subsidy
	CoinbaseMaturity int   // 100

	BalanceWindow int // W = 360

	FinalityDepth     int // 10
	FinalityPerFamily int // 2
	FinalityFamilies  int // 2
	// FinalityStartHeight and FinalityMinWeight keep a light chain from becoming final. Finality counts blocks, not
	// work: without a floor, a node that is still syncing (or every node in the first hours of a network) could make
	// the first cheap branch it sees final and then refuse the real chain for ever. No block is final while the tip
	// is below FinalityStartHeight or its cumulative weight is below FinalityMinWeight (nil = no floor); until then
	// the heaviest chain simply wins. These are node rules, not block validity rules. Each release raises
	// FinalityMinWeight to the weight of a well-confirmed block of its network.
	FinalityStartHeight int64
	FinalityMinWeight   *big.Int

	ChainID uint32 // 0x564E

	RegistryDeepDepth int // registry alerts with depth >= this are "deep" (3)

	// LaunchTime (unix seconds) is the fair-launch gate: every block after genesis must have Header.Time >=
	// LaunchTime, so nobody can mine the network before the announced launch. 0 disables it (testnet, regtest).
	LaunchTime int64

	// MinPeerVersion is the lowest P2P protocol version a peer may announce (0 or 1: any).
	MinPeerVersion int32

	// LaunchAnchorMaxTarget, when set (with LaunchTime > 0), makes block 1 carry the header of a Bitcoin block
	// stamped at or after LaunchTime, with a target no easier than this one (launchanchor.go). nil disables it.
	LaunchAnchorMaxTarget *big.Int

	// FastStartLWMA lets LWMA run on the blocks available (>= FastStartMinBlocks of the algo) before the full
	// window exists, so difficulty can climb from the floor within a few blocks at launch.
	FastStartLWMA bool

	// KawPowMultiParentHeight is the first height using the multi-parent kawpow epoch rule (SPEC §3.3): a kawpow
	// parent may sit near ANY of the recent parent epochs, and up to MaxKawPowParentEpochs distinct epochs may be in
	// use at once, so several KawPow coins (RVN, NEOX, XNA, ...) with very different heights can merge-mine
	// together. Below it (live testnet3 history only) the single-window rule applies. 0 = from genesis.
	KawPowMultiParentHeight int64

	// KawPowFreeEpochHeight is the first height at which a kawpow parent may sit at any epoch up to
	// pow.KawPowMaxEpoch (CheckAuxContextual): no rule reads parent heights recorded from earlier proofs any more.
	// 0 = from genesis (mainnet, regtest).
	KawPowFreeEpochHeight int64

	// FiroPowMinParentHeight (0 = no rule, regtest): a firopow parent must declare a Firo height >= this value, from
	// Veinium height FiroPowMinParentFrom. Mainnet and testnet use pow.FiroPowTerminalHeight: Firo verifies every
	// block from that height with one fixed epoch (650), which is where the real Firo chain is for good. Without
	// it the first firopow block of a chain chose the epoch freely and every later parent had to stay within
	// two epochs of it: one block with a made-up parent at epoch 0 shut real Firo miners out. Below
	// FiroPowMinParentFrom the epoch is free (see checkFiroPowContext).
	FiroPowMinParentHeight int64
	FiroPowMinParentFrom   int64

	// MaxTxSizeHeight is the first height at which a non-coinbase transaction larger than MaxTxSize makes its block
	// invalid (ErrTxTooLarge). 0 = from genesis (mainnet, regtest).
	MaxTxSizeHeight int64

	// CoinbaseNoAuxMagicHeight is the first height at which a Veinium coinbase input script must not contain the
	// merged-mining magic (ErrCoinbaseAuxMagic). 0 = from genesis (mainnet, regtest).
	CoinbaseNoAuxMagicHeight int64

	// ZcashOutputCommitHeight is the first height at which a Zcash-family parent (equihash200, equihash144) must
	// carry its merged-mining commitment in a zero-value OP_RETURN coinbase output and have a timestamp within
	// MaxZcashParentDrift of the block time. Below it the old input-script commitment is still accepted, because
	// the public testnet has an equihash144 block mined that way (height 3276). 0 = from genesis (mainnet, regtest).
	ZcashOutputCommitHeight int64

	// RandomXFreeKeyHeight is the first height at which a randomx parent may carry any seed key and epoch: only the
	// parent time window stays in consensus (checkRandomXContext). Below it the one-key-per-epoch rule applies.
	// 0 = from genesis (mainnet, regtest). The lock let one block claim the next Monero epoch with a made-up key
	// and shut real Monero parents out for that epoch (2026-12-20 review).
	RandomXFreeKeyHeight int64

	// DevFundScript is the scriptPubKey every coinbase must pay the development fund to (SPEC §6.1); nil only while
	// the mainnet address is the placeholder. DevFundHeight is the first height the rule applies to (<= 0: never).
	DevFundScript []byte
	DevFundHeight int64

	Genesis     *types.Block
	GenesisHash types.Hash
}

// AlgoNever is the AlgoActivation value of a disabled algo.
const AlgoNever int64 = -1

// AlgoEnabled reports whether a block of algo is allowed at height.
func (p *Params) AlgoEnabled(algo int, height int64) bool {
	if !types.ValidAlgo(algo) {
		return false
	}
	a := p.AlgoActivation[algo]
	return a >= 0 && height >= a
}

// AlgoEverEnabled reports whether algo is enabled at some height on this network (context-free DoS filter).
func (p *Params) AlgoEverEnabled(algo int) bool {
	return types.ValidAlgo(algo) && p.AlgoActivation[algo] >= 0
}

// EnabledAlgos returns the set of algos allowed at height.
func (p *Params) EnabledAlgos(height int64) types.AlgoMask {
	var m types.AlgoMask
	for a := 0; a < types.NumAlgos; a++ {
		if p.AlgoEnabled(a, height) {
			m |= 1 << uint(a)
		}
	}
	return m
}

// NumEnabled is the number of algos allowed at height (n in SPEC §4-§6).
func (p *Params) NumEnabled(height int64) int { return p.EnabledAlgos(height).Count() }

// TargetSpacingAlgo is the per-algo target spacing Ta = T * n for a block at height, n = NumEnabled(height)
// (480 s with all 8 algos). Using the enabled count keeps the overall block time at T = 60 s, so emission per
// minute does not depend on how many algos a network enables.
func (p *Params) TargetSpacingAlgo(height int64) int64 {
	return p.TargetSpacing * int64(max(p.NumEnabled(height), 1))
}

// setActivation enables the given algos from height 0 and disables every other algo.
func (p *Params) setActivation(enabled types.AlgoMask) {
	for a := 0; a < types.NumAlgos; a++ {
		p.AlgoActivation[a] = AlgoNever
		if enabled.Has(a) {
			p.AlgoActivation[a] = 0
		}
	}
}

func baseParams() *Params {
	return &Params{
		TargetSpacing:          60,
		FiroPowMinParentHeight: pow.FiroPowTerminalHeight,
		LWMAWindow:             45,
		MaxConsecutive:         6,
		MaxFutureTime:          120,
		BaseSubsidy:            10 * CoinUnit,
		HalvingInterval:        1_051_200,
		MaxMoney:               MaxMoney,
		CoinbaseMaturity:       100,
		BalanceWindow:          360,
		FinalityDepth:          10,
		FinalityPerFamily:      2,
		FinalityFamilies:       2,
		ChainID:                VeinChainID,
		RegistryDeepDepth:      3,
	}
}

func (p *Params) setPowLimits(bits [types.NumAlgos]uint32) {
	p.PowLimitBits = bits
	for a := 0; a < types.NumAlgos; a++ {
		p.PowLimit[a] = CompactToBig(bits[a])
	}
}

// MainNetLaunchTime is the announced mainnet fair launch: Saturday 2027-01-02 17:00:00 UTC (18:00 Paris).
const MainNetLaunchTime int64 = 1798909200

// FastStartMinBlocks is the smallest LWMA window used by FastStartLWMA.
const FastStartMinBlocks = 3

// Launch emission envelope (mainnet, LaunchTime > 0): the cumulative subsidy may not run ahead of
// BaseSubsidy * (EnvelopeSlackBlocks + elapsed/TargetSpacing * EnvelopeNum/EnvelopeDen), elapsed being the
// parent's time minus LaunchTime. It only binds when blocks come far faster than scheduled (launch at floor
// difficulty), so an instamine earns almost nothing; on schedule it never binds (25 % margin + 20 blocks).
const (
	EnvelopeSlackBlocks = 20
	EnvelopeNum         = 5
	EnvelopeDen         = 4
)

// Main net: powLimits are difficulty floors. sha256d/scrypt/x11/groestl 0x1e0fffff (~2^20 hashes, the
// Litecoin/Dash/Groestlcoin floor), kawpow 0x1e00ffff (~2^24 hashes, the Ravencoin floor), equihash 0x1f07ffff
// (~2^13 solutions, the Zcash floor), randomx 0x1f00ffff (~2^16 hashes). LWMA raises them within one window.
// 2026-12-16 algos (disabled on mainnet until an announced activation): sha512256d/skein/qubit/odocrypt 0x1e0fffff,
// firopow 0x1e00ffff (the kawpow floor).
// The geometric weight is invariant to a constant factor on one algo, so the floors do not bias chain selection.
var mainNetPowLimitBits = [types.NumAlgos]uint32{
	0x1e0fffff, 0x1e0fffff, 0x1e00ffff, 0x1e0fffff, 0x1e0fffff, 0x1f07ffff, 0x1f07ffff, 0x1f00ffff,
	0x1e0fffff, 0x1e0fffff, 0x1e0fffff, 0x1e0fffff, 0x1e00ffff}

// Test net: easy floors (~2^16 hashes; equihash ~2^5 solutions) so CPUs and small rigs can test every algo.
var testNetPowLimitBits = [types.NumAlgos]uint32{
	0x1f00ffff, 0x1f00ffff, 0x1f00ffff, 0x1f00ffff, 0x1f00ffff, 0x2007ffff, 0x2007ffff, 0x1f00ffff,
	0x1f00ffff, 0x1f00ffff, 0x1f00ffff, 0x1f00ffff, 0x1f00ffff}

// Reg test: trivial targets (~2 hashes per block) so tests mine instantly.
var regTestPowLimitBits = [types.NumAlgos]uint32{
	0x207fffff, 0x207fffff, 0x207fffff, 0x207fffff, 0x207fffff, 0x207fffff, 0x207fffff, 0x207fffff,
	0x207fffff, 0x207fffff, 0x207fffff, 0x207fffff, 0x207fffff}

// Enabled algos per network (from genesis). An algo is enabled only once its PoW package, its AuxPoW parent format
// and real-parent test vectors exist. Mainnet launches with the five algos that are verified end to end (direct and
// merged, real Dash / Groestlcoin parents); equihash200/144 (no merged block mined end to end: no CPU solver) and
// randomx (node-side seed-cache rate limiting pending) run on testnet/regtest and are added to mainnet later with an
// activation height (network upgrade), never retroactively.
//
// The 2026-12-16 algos (sha512256d, skein, qubit, odocrypt, firopow) are enabled on regtest from genesis and on the live
// testnet3 from TestNetNewAlgosHeight (an activation height, so the testnet3 chain mined before it stays valid and
// does not fork); mainnet keeps them disabled until an announced activation.
var (
	mainNetAlgos = types.MaskOf(types.AlgoSHA256D, types.AlgoScrypt, types.AlgoKawPow, types.AlgoX11, types.AlgoGroestl)
	testNetAlgos = types.MaskOf(types.AlgoSHA256D, types.AlgoScrypt, types.AlgoKawPow, types.AlgoX11, types.AlgoGroestl,
		types.AlgoEquihash200, types.AlgoEquihash144, types.AlgoRandomX)
	regTestAlgos = types.AllAlgos
	// newAlgos2026 are the algos added on 2026-12-16 (activation height on testnet3).
	newAlgos2026 = types.MaskOf(types.AlgoSHA512256D, types.AlgoSkein, types.AlgoQubit, types.AlgoOdocrypt, types.AlgoFiroPow)
)

// TestNetNewAlgosHeight is the testnet3 activation height of newAlgos2026 (testnet3 was at height 162 on 2026-12-16
// 20:40 UTC+1, ~1 block/min: about two days to upgrade the testnet nodes).
const TestNetNewAlgosHeight int64 = 3000

// TestNetKawPowMultiParentHeight is the testnet3 activation height of the multi-parent kawpow epoch rule
// (2026-12-19: the testnet3 kawpow history only has the heartbeat's epoch-0/1 parents, so a real Ravencoin parent at
// epoch 623 was refused by the single ±2 window).
const TestNetKawPowMultiParentHeight int64 = 3300

// TestNetCoinbaseNoAuxMagicHeight is the public testnet activation height of ErrCoinbaseAuxMagic (found in the
// 2026-12-20 review; the height leaves the testnet nodes more than a day to upgrade).
const TestNetCoinbaseNoAuxMagicHeight int64 = 5000

// TestNetZcashOutputCommitHeight is the public testnet activation height of the Zcash-family output commitment
// rule. PROVISIONAL: it is fixed when the release that carries the rule is dated, far enough ahead for the testnet
// nodes to upgrade.
const TestNetZcashOutputCommitHeight int64 = 12000

// MainNetParams returns a fresh copy of the main network parameters.
// MainNetFinalityStartHeight: no block of mainnet is final during the first day (1440 blocks at 60 s). The first
// hours have the fewest nodes, a single seed and the most mining changes, so competing branches are likeliest then;
// they are settled by weight alone. It was 10080 (one week, decided 2026-12-21 on the advice of an outside
// reviewer); shortened on 2026-12-26 by the owner's decision, because a miner far stronger than the network on two
// or three algorithms can outweigh the honest chain (WHITEPAPER 5) and only finality stops a synced node from
// following such a branch. The cost: a network split that lasts past this height on a still small network locks
// each side on its own blocks and needs a manual repair (invalidateblock/reconsiderblock).
const MainNetFinalityStartHeight = 1440

func MainNetParams() *Params {
	p := baseParams()
	p.Name = "mainnet"
	p.Magic = [4]byte{0xf7, 0x56, 0x4e, 0x4d} // 0xf7 "VNM"
	p.P2PPort, p.RPCPort = 7740, 7741
	p.AddrVersion = 0x46 // addresses start with 'V'
	p.LaunchTime = MainNetLaunchTime
	p.LaunchAnchorMaxTarget = mainNetLaunchAnchorMaxTarget()
	p.MinPeerVersion = 2 // peers must enforce the launch anchor
	p.FastStartLWMA = true
	p.FinalityStartHeight = MainNetFinalityStartHeight
	p.setPowLimits(mainNetPowLimitBits)
	p.setActivation(mainNetAlgos)
	p.DevFundScript = devFundScript(MainNetDevFundAddress, p) // nil until the real address is set
	p.DevFundHeight = MainNetDevFundHeight
	p.Genesis = genesisFor(p, &mainGenesis)
	p.GenesisHash = p.Genesis.Hash()
	return p
}

// TestNetParams returns a fresh copy of the test network parameters ("testnet3": the multi-algo consensus of
// 2026-12-16 replaced the first testnet, so magic and genesis changed; the network name stays "testnet").
func TestNetParams() *Params {
	p := baseParams()
	p.Name = "testnet"
	p.Magic = [4]byte{0xf7, 0x76, 0x6e, 0x33} // 0xf7 "vn3"
	p.P2PPort, p.RPCPort = 17740, 17741
	p.AddrVersion = 0x7f // addresses start with 't'
	p.setPowLimits(testNetPowLimitBits)
	p.setActivation(testNetAlgos)
	for _, a := range newAlgos2026.List() {
		p.AlgoActivation[a] = TestNetNewAlgosHeight
	}
	p.DevFundScript = mustDevFundScript(TestNetDevFundAddress, p)
	p.DevFundHeight = TestNetDevFundHeight
	p.KawPowMultiParentHeight = TestNetKawPowMultiParentHeight
	p.CoinbaseNoAuxMagicHeight = TestNetCoinbaseNoAuxMagicHeight
	p.ZcashOutputCommitHeight = TestNetZcashOutputCommitHeight
	p.FiroPowMinParentFrom = TestNetCoinbaseNoAuxMagicHeight // same upgrade deadline
	p.MaxTxSizeHeight = TestNetCoinbaseNoAuxMagicHeight
	p.RandomXFreeKeyHeight = TestNetCoinbaseNoAuxMagicHeight
	p.KawPowFreeEpochHeight = TestNetCoinbaseNoAuxMagicHeight
	p.Genesis = genesisFor(p, &testGenesis)
	p.GenesisHash = p.Genesis.Hash()
	return p
}

// RegTestParams returns local regression-test parameters: trivial pow limits, halving every 150 blocks
// (cap scaled accordingly), everything else as on mainnet (LWMA 45, MaxConsecutive 6, finality 10/2/2).
func RegTestParams() *Params {
	p := baseParams()
	p.Name = "regtest"
	p.Magic = [4]byte{0xf7, 0x72, 0x6e, 0x6d} // 0xf7 "rnm"
	p.P2PPort, p.RPCPort = 27740, 27741
	p.AddrVersion = 0x7f
	p.HalvingInterval = 150
	p.MaxMoney = 2 * p.BaseSubsidy * p.HalvingInterval
	p.setPowLimits(regTestPowLimitBits)
	p.setActivation(regTestAlgos)
	p.FiroPowMinParentHeight = 0 // regtest mines synthetic low-height firopow parents
	p.DevFundScript = mustDevFundScript(RegTestDevFundAddress, p)
	p.DevFundHeight = RegTestDevFundHeight
	p.Genesis = genesisFor(p, &regGenesis)
	p.GenesisHash = p.Genesis.Hash()
	return p
}

type genesisCache struct {
	once sync.Once
	raw  []byte
}

var mainGenesis, testGenesis, regGenesis genesisCache

// genesisFor builds (once per network) and returns a private deep copy of the network's genesis block.
func genesisFor(p *Params, c *genesisCache) *types.Block {
	c.once.Do(func() {
		g, ok := genesisNonces[p.Name]
		if !ok {
			panic("consensus: no genesis for network " + p.Name)
		}
		b := BuildGenesisWithMessage(g.message, p.PowLimitBits[types.AlgoSHA256D], g.nonce, false)
		if !checkSHA256DPow(&b.Header) || b.Hash().String() != g.hash {
			panic(fmt.Sprintf("consensus: %s genesis does not match its precomputed nonce/hash (re-mine with "+
				"VEINIUM_MINE_GENESIS=1 go test -run TestMineGenesis -v ./consensus/)", p.Name))
		}
		c.raw = b.Bytes()
	})
	b, err := types.DeserializeBlock(bytes.NewReader(c.raw))
	if err != nil {
		panic(err)
	}
	return b
}

// Genesis nonces were mined once with BuildGenesisWithMessage(message, powLimitBits[sha256d], 0, true) (first
// valid nonce from 0), see TestMineGenesis. genesisFor panics if the genesis definition changes without updating
// them. The mainnet genesis does not depend on the algo registry (sha256d, direct, bits = sha256d powLimit).
const (
	mainNetGenesisNonceValue uint32 = 854673
	testNetGenesisNonceValue uint32 = 57680
	regTestGenesisNonceValue uint32 = 0
)

// TestNet3GenesisMessage is the testnet3 genesis coinbase message (a new message gives a new genesis hash; the
// mainnet and regtest genesis keep GenesisMessage).
const TestNet3GenesisMessage = "Veinium testnet3 2026-12-16 - eight algorithms, one chain"

// Expected genesis hashes (display form).
const (
	MainNetGenesisHash = "000005be73c73cba9d724e76e78aaf0c69c2e5ad3da9841bbd0f93e2eb3b9ece"
	TestNetGenesisHash = "000002623f8042f052785dfad0ce922e4b049109fbd64f26c26133e6651ee1cd"
	RegTestGenesisHash = "48eedf93acb4404b2fe61604ea88827169382d978880019a4c80b3160b476b7a"
)

var genesisNonces = map[string]struct {
	message string
	nonce   uint32
	hash    string
}{
	"mainnet": {GenesisMessage, mainNetGenesisNonceValue, MainNetGenesisHash},
	"testnet": {TestNet3GenesisMessage, testNetGenesisNonceValue, TestNetGenesisHash},
	"regtest": {GenesisMessage, regTestGenesisNonceValue, RegTestGenesisHash},
}

// GenesisCoinbase returns the unspendable genesis coinbase: height-0 BIP34 push (OP_0) + the message, one
// zero-value OP_RETURN output. Nodes must never add genesis outputs to the UTXO set.
func GenesisCoinbase() *types.Tx { return GenesisCoinbaseWithMessage(GenesisMessage) }

// GenesisCoinbaseWithMessage is GenesisCoinbase with another message (testnet3).
func GenesisCoinbaseWithMessage(msg string) *types.Tx {
	ss := append([]byte{0x00}, PushData([]byte(msg))...)
	return &types.Tx{
		Version: 1,
		Inputs: []types.TxIn{{
			Prev:      types.OutPoint{Index: 0xFFFFFFFF},
			ScriptSig: ss,
			Sequence:  0xFFFFFFFF,
		}},
		Outputs:  []types.TxOut{{Value: 0, ScriptPubKey: []byte{opReturn}}},
		LockTime: 0,
	}
}

// BuildGenesis returns the genesis block (algo sha256d, direct) with the given bits and nonce; if mine is true
// it searches nonces upward from nonce until sha256d(header) <= target(bits).
func BuildGenesis(bits, nonce uint32, mine bool) *types.Block {
	return BuildGenesisWithMessage(GenesisMessage, bits, nonce, mine)
}

// BuildGenesisWithMessage is BuildGenesis with another coinbase message.
func BuildGenesisWithMessage(msg string, bits, nonce uint32, mine bool) *types.Block {
	cb := GenesisCoinbaseWithMessage(msg)
	b := &types.Block{
		Header: types.Header{
			Version:    GenesisVersion,
			MerkleRoot: cb.TxID(),
			Time:       GenesisTime,
			Bits:       bits,
			Nonce:      nonce,
		},
		Txs: []*types.Tx{cb},
	}
	if mine {
		for !checkSHA256DPow(&b.Header) {
			b.Header.Nonce++
		}
	}
	return b
}

// checkSHA256DPow checks a direct sha256d header without the pow package (sha256d PoW == block hash).
func checkSHA256DPow(h *types.Header) bool {
	t, err := TargetFromBits(h.Bits)
	if err != nil {
		return false
	}
	return HashToBig(h.Hash()).Cmp(t) <= 0
}
