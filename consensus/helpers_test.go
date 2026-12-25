package consensus

import (
	"encoding/binary"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow"
)

// realPowVerify is the production verifier (pow.Verify), saved before tests install the fake kawpow one.
var realPowVerify = powVerify

// testPowHash: real sha256d/scrypt; kawpow replaced by sha256d over the 124-byte parent header (the real kawpow
// needs a per-epoch light cache and is covered by the pow package's own vectors).
func testPowHash(algo int, header []byte) (types.Hash, error) {
	if types.AlgoParentFormat(algo) == types.ParentKawPow { // kawpow, firopow
		if len(header) != ParentHeaderLenKawPow {
			return types.Hash{}, errors.New("fake kawpow: need 124 bytes")
		}
		return types.DoubleSHA256(header), nil
	}
	return pow.Hash(algo, header)
}

func testPowVerify(algo int, header []byte, target *big.Int) (bool, error) {
	h, err := testPowHash(algo, header)
	if err != nil {
		return false, err
	}
	return HashToBig(h).Cmp(target) <= 0, nil
}

func TestMain(m *testing.M) {
	powVerify = testPowVerify
	os.Exit(m.Run())
}

func h32(s string) types.Hash { return types.DoubleSHA256([]byte(s)) }

func tag(s string) (t [8]byte) {
	copy(t[:], s)
	return
}

// ---- AuxPoW builder

type auxSpec struct {
	chainSize    uint32 // power of two (default 1)
	nonce        uint32 // merkle nonce
	slot         int    // -1 = expected index
	sizeInCommit uint32 // 0 = chainSize
	script       func(commit []byte) []byte
	cbSiblings   int // parent block txs besides the coinbase
	parentPrev   types.Hash
	parentHeight uint32
	tag          string
	failPow      bool // grind until the parent hash does NOT meet the target
	noGrind      bool
}

// buildAux builds an AuxPoW committing to vh's hash, with a parent header for algo meeting target.
func buildAux(t testing.TB, vh *types.Header, target *big.Int, s auxSpec) *types.AuxPow {
	t.Helper()
	algo := vh.Algo()
	kawFmt := types.AlgoParentFormat(algo) == types.ParentKawPow
	if s.chainSize == 0 {
		s.chainSize = 1
	}
	slot := s.slot
	if slot < 0 {
		slot = int(ExpectedChainIndex(s.nonce, VeinChainID, s.chainSize))
	}
	leaves := make([]types.Hash, s.chainSize)
	for i := range leaves {
		leaves[i] = h32("other-chain-" + string(rune('a'+i)))
	}
	leaves[slot] = vh.Hash()
	root := types.MerkleRoot(leaves)
	branch := types.MerkleBranch(leaves, slot)
	size := s.sizeInCommit
	if size == 0 {
		size = s.chainSize
	}
	commit := BuildAuxCommitment(root, size, s.nonce)
	var script []byte
	if s.script != nil {
		script = s.script(commit)
	} else {
		script = append(append([]byte{}, commit...), []byte("/vein-test-pool/")...)
	}
	ss := script
	if !kawFmt {
		ss = append(BIP34HeightScript(int64(s.parentHeight)), script...)
	}
	cb := &types.Tx{
		Version:  1,
		Inputs:   []types.TxIn{{Prev: types.OutPoint{Index: 0xFFFFFFFF}, ScriptSig: ss, Sequence: 0xFFFFFFFF}},
		Outputs:  []types.TxOut{{Value: 50 * CoinUnit, ScriptPubKey: P2PKHScript([20]byte{1})}},
		LockTime: 0,
	}
	cbRaw := cb.Bytes()
	txids := []types.Hash{ParentTxLeaf(algo, cbRaw)}
	for i := 0; i < s.cbSiblings; i++ {
		txids = append(txids, h32("parent-tx-"+string(rune('a'+i))))
	}
	ph := types.Header{Version: 0x20000000, PrevBlock: s.parentPrev, MerkleRoot: types.MerkleRoot(txids),
		Time: GenesisTime, Bits: 0x1d00ffff}
	if algo == types.AlgoOdocrypt {
		ph.Time = vh.Time // odocrypt parents must be within MaxOdocryptParentDrift of the block time
	}
	hdr := ph.Bytes()
	if kawFmt {
		hdr = binary.LittleEndian.AppendUint32(hdr, s.parentHeight)
		hdr = binary.LittleEndian.AppendUint64(hdr, 0)
		hdr = append(hdr, make([]byte, 32)...)
	}
	for n := uint64(0); !s.noGrind; n++ {
		if kawFmt {
			binary.LittleEndian.PutUint64(hdr[84:92], n)
		} else {
			binary.LittleEndian.PutUint32(hdr[76:80], uint32(n))
		}
		hv, err := testPowHash(algo, hdr)
		if err != nil {
			t.Fatal(err)
		}
		ok := HashToBig(hv).Cmp(target) <= 0
		if ok != s.failPow {
			break
		}
		if n > 1<<20 {
			t.Fatal("buildAux: grind did not converge")
		}
	}
	return &types.AuxPow{
		ParentCoinbase: cbRaw,
		CoinbaseBranch: types.MerkleBranch(txids, 0),
		CoinbaseIndex:  0,
		ChainBranch:    branch,
		ChainIndex:     uint32(slot),
		ParentHeader:   hdr,
		ParentChainTag: tag(s.tag),
	}
}

func defaultAux() auxSpec { return auxSpec{slot: -1, tag: "TEST", cbSiblings: 3, parentHeight: 1000} }

// ---- Block mining on a Chain (regtest)

type testMiner struct {
	t      testing.TB
	p      *Params
	c      *Chain
	salt   string
	auxOpt func(*auxSpec)
}

// nextBlock builds a valid block on prev with algo (kawpow is always aux; aux forces aux for others).
func (m *testMiner) nextBlock(prev *BlockIndex, algo int, aux bool) *types.Block {
	m.t.Helper()
	height := prev.Height + 1
	cb := CreateCoinbaseWithDevFund(height, BlockReward(prev, algo, m.p), 0, P2PKHScript(Hash160([]byte("miner"))),
		[]byte("/"+m.salt+"/"), m.p)
	b := &types.Block{Txs: []*types.Tx{cb}}
	b.Header = types.Header{Version: 1, PrevBlock: prev.Hash, MerkleRoot: b.TxMerkleRoot(),
		Time: prev.Header.Time + 60, Bits: NextBits(prev, algo, m.p)}
	b.Header.SetAlgo(algo)
	target, err := TargetFromBits(b.Header.Bits)
	if err != nil {
		m.t.Fatal(err)
	}
	if aux || !types.AlgoDirect(algo) {
		b.Header.Version |= types.VersionAuxPow
		s := defaultAux()
		s.tag = "P" + types.AlgoName(algo)
		s.parentHeight = uint32(1000 + height)
		s.parentPrev = h32(m.salt + "parent" + string(rune(height)))
		if m.auxOpt != nil {
			m.auxOpt(&s)
		}
		b.AuxPow = buildAux(m.t, &b.Header, target, s)
		return b
	}
	for {
		hv, err := testPowHash(algo, b.Header.Bytes())
		if err != nil {
			m.t.Fatal(err)
		}
		if HashToBig(hv).Cmp(target) <= 0 {
			return b
		}
		b.Header.Nonce++
	}
}

const farFuture = int64(1) << 40

// add validates b fully and adds it to the chain (AcceptHeader + sanity + contextual + Connect).
func (m *testMiner) add(b *types.Block) (*BlockIndex, []*BlockIndex, []*BlockIndex, error) {
	m.t.Helper()
	if err := CheckBlockSanity(b, m.p); err != nil {
		return nil, nil, nil, err
	}
	prev := m.c.Get(b.Header.PrevBlock)
	if err := CheckContextual(b, prev, m.p, farFuture); err != nil {
		return nil, nil, nil, err
	}
	idx, err := m.c.AcceptHeader(b.Header, b.AuxPow, farFuture)
	if err != nil {
		return nil, nil, nil, err
	}
	d, c, err := m.c.Connect(idx)
	return idx, d, c, err
}

// extend mines len(algos) blocks on prev, returning the indices.
func (m *testMiner) extend(prev *BlockIndex, algos ...int) []*BlockIndex {
	m.t.Helper()
	var out []*BlockIndex
	for _, a := range algos {
		b := m.nextBlock(prev, a, false)
		idx, _, _, err := m.add(b)
		if err != nil && !errors.Is(err, ErrReorgBelowFinal) {
			m.t.Fatalf("extend height %d algo %d: %v", prev.Height+1, a, err)
		}
		out = append(out, idx)
		prev = idx
	}
	return out
}

func newTestMiner(t testing.TB) *testMiner {
	p := RegTestParams()
	return &testMiner{t: t, p: p, c: NewChain(p), salt: "main"}
}

// rr returns n algos in round-robin order over the regtest-enabled algos (sha256d, scrypt, kawpow, ...) starting
// at offset.
func rr(n, offset int) []int {
	var en []int
	for _, a := range auxTestAlgos() { // enabled algos the test miner can build (bitcoin80, kawpow)
		if RegTestParams().AlgoEnabled(a, 1) {
			en = append(en, a)
		}
	}
	out := make([]int, n)
	for i := range out {
		out[i] = en[(i+offset)%len(en)]
	}
	return out
}

// auxTestAlgos are the algos whose parent format the test AuxPoW builder supports (bitcoin80 and kawpow).
func auxTestAlgos() []int {
	var out []int
	for a := 0; a < types.NumAlgos; a++ {
		if f := types.AlgoParentFormat(a); f == types.ParentBitcoin80 || f == types.ParentKawPow {
			out = append(out, a)
		}
	}
	return out
}

// ---- synthetic block index chains (no PoW) for LWMA / finality / reward unit tests

type synthBlock struct {
	algo int
	dt   int64  // seconds after previous block
	bits uint32 // 0 = regtest-like limit of the algo in p
}

func synthChain(p *Params, specs []synthBlock) []*BlockIndex {
	g := NewBlockIndex(types.Header{Version: 1, Time: GenesisTime, Bits: p.PowLimitBits[0]}, nil)
	g.Weight = big.NewInt(0)
	out := []*BlockIndex{g}
	prev := g
	for i, s := range specs {
		bits := s.bits
		if bits == 0 {
			bits = p.PowLimitBits[s.algo]
		}
		h := types.Header{Version: 1, PrevBlock: prev.Hash, Time: uint32(int64(prev.Header.Time) + s.dt), Bits: bits,
			Nonce: uint32(i)}
		h.SetAlgo(s.algo)
		idx := NewBlockIndex(h, prev)
		idx.Weight = new(big.Int).Add(prev.Weight, BlockWeight(prev, &h, p))
		out = append(out, idx)
		prev = idx
	}
	return out
}
