// Package consensus: Veinium consensus rules (SPEC §4-§8).
//
// CONTRACT between the consensus agent (implements) and the node agent (calls). Keep these names/signatures;
// add more if needed but do not break them.
//
//	type Params struct { Name string; Magic [4]byte; P2PPort, RPCPort int; AddrVersion byte;
//	    PowLimit [NumAlgos]*big.Int; TargetSpacing int64 /*60*/; LWMAWindow int /*45*/; MaxConsecutive int /*6*/;
//	    BaseSubsidy int64 /*10e8*/; HalvingInterval int64 /*1051200*/; MaxMoney int64; CoinbaseMaturity int /*100*/;
//	    BalanceWindow int /*360*/; FinalityDepth, FinalityPerFamily, FinalityFamilies int /*10,2,2*/;
//	    ChainID uint32 /*0x564E*/; Genesis *types.Block }
//	func MainNetParams() *Params; func TestNetParams() *Params; func RegTestParams() *Params
//	  (regtest: trivial pow limits so tests mine instantly; LWMA/finality params may be smaller)
//
//	// BlockIndex is the in-memory node of the block tree.
//	type BlockIndex struct { Hash types.Hash; Header types.Header; Height int64; Parent *BlockIndex;
//	    Weight *big.Int /*cumulative geometric work*/; Algo int; HasAuxPow bool; ParentTag [8]byte;
//	    ParentHash types.Hash; ParentHeight int64 /* -1 unknown */ }
//
//	// Context-free / contextual checks (no UTXO):
//	func CheckBlockSanity(b *types.Block, p *Params) error           // merkle root, coinbase first, sizes, pow (direct or auxpow)
//	func CheckAuxPow(b *types.Block, p *Params) error                 // SPEC §3 (called by CheckBlockSanity for aux blocks)
//	func NextBits(prev *BlockIndex, algo int, p *Params) uint32       // LWMA per algo (SPEC §4)
//	func CheckContextual(b *types.Block, prev *BlockIndex, p *Params, now int64) error // bits, time (MTP, future), max consecutive, BIP34 height
//	func BlockReward(prev *BlockIndex, algo int, p *Params) int64     // halving + auto-balancing (SPEC §6), for the block at prev.Height+1
//	func CheckDevFund(b *types.Block, height, subsidy int64, p *Params) error // 3 % development fund output (SPEC §6.1, in CheckContextual)
//	func CreateCoinbaseWithDevFund(height, subsidy, fees int64, pkScript, extra []byte, p *Params) *types.Tx // every coinbase builder
//	func BlockWeight(prev *BlockIndex, h *types.Header, p *Params) *big.Int // geometric work of this block (SPEC §5)
//	func IsFinal(idx *BlockIndex, tip *BlockIndex, p *Params) bool    // multi-hardware finality (SPEC §7)
//	func LastFinal(tip *BlockIndex, p *Params) *BlockIndex
//
//	// Chain manager (in memory; the node agent persists blocks and the UTXO set around it):
//	type Chain struct { ... }  func NewChain(p *Params) *Chain
//	func (c *Chain) Tip() *BlockIndex; Get(h types.Hash) *BlockIndex; AtHeight(h int64) *BlockIndex (main chain)
//	func (c *Chain) AcceptHeader(h types.Header, aux *types.AuxPow, now int64) (*BlockIndex, error)
//	func (c *Chain) Connect(...)  -- the chain manager decides best chain by Weight and refuses reorgs below LastFinal;
//	    it reports (disconnected, connected []*BlockIndex) so the node updates its UTXO set.
//
//	// Transactions / scripts (SPEC §9):
//	func CheckTxSanity(tx *types.Tx) error
//	func VerifyP2PKH(tx *types.Tx, inIdx int, prevScript []byte) error
//	func SignatureHash(tx *types.Tx, inIdx int, prevScript []byte) types.Hash   // legacy SIGHASH_ALL
//	func P2PKHScript(pubKeyHash [20]byte) []byte; func Hash160(b []byte) [20]byte
//
//	// Parent-chain registry (SPEC §8):
//	type Registry struct{...}; func NewRegistry() *Registry
//	func (r *Registry) Record(e RegistryEntry) []Alert; Entries(tag [8]byte) []RegistryEntry; Alerts() []Alert
//
//	// Bits helpers: CompactToBig(bits uint32) *big.Int; BigToCompact(*big.Int) uint32; Work(bits) *big.Int
package consensus
