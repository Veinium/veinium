package consensus

import (
	"errors"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

// One proof of work must never pay for two Veinium blocks. A direct Veinium block A is an ordinary 80-byte header
// with a coinbase, exactly what a bitcoin80 AuxPoW parent is. Without a rule, a miner builds an aux block B, then a
// direct block A on top of B whose coinbase commits to B, and mines A once: A is valid by its own hash and B is
// valid with A as its parent.
func buildSelfParentPair(t *testing.T, p *Params) (a, b *types.Block) {
	t.Helper()
	const bits = 0x207fffff
	b = &types.Block{Header: types.Header{Version: 1, PrevBlock: h32("tip"), Time: GenesisTime + 60, Bits: bits}}
	b.Header.SetAlgo(types.AlgoSHA256D)
	b.Header.Version |= int32(types.VersionAuxPow)
	b.Txs = []*types.Tx{CreateCoinbase(10, 50*CoinUnit, P2PKHScript([20]byte{2}), nil)}
	b.Header.MerkleRoot = types.MerkleRoot([]types.Hash{b.Txs[0].TxID()})

	commit := BuildAuxCommitment(b.Header.Hash(), 1, 0)
	a = &types.Block{Header: types.Header{Version: 1, PrevBlock: b.Header.Hash(), Time: GenesisTime + 120, Bits: bits}}
	a.Header.SetAlgo(types.AlgoSHA256D)
	a.Txs = []*types.Tx{CreateCoinbase(11, 50*CoinUnit, P2PKHScript([20]byte{2}), commit)}
	a.Header.MerkleRoot = types.MerkleRoot([]types.Hash{a.Txs[0].TxID()})
	target, err := TargetFromBits(bits)
	if err != nil {
		t.Fatal(err)
	}
	for ; HashToBig(types.DoubleSHA256(a.Header.Bytes())).Cmp(target) > 0; a.Header.Nonce++ {
	}
	b.AuxPow = &types.AuxPow{ParentCoinbase: a.Txs[0].Bytes(), ParentHeader: a.Header.Bytes()}
	return a, b
}

func TestVeiniumBlockCannotBeAnAuxParent(t *testing.T) {
	p := RegTestParams()
	a, b := buildSelfParentPair(t, p)
	// Context-free, both halves hold (A has valid work, B's AuxPoW links to A): the contextual rule must stop A.
	if err := CheckBlockSanity(a, p); err != nil {
		t.Fatalf("setup: direct block A: %v", err)
	}
	if err := CheckBlockSanity(b, p); err != nil {
		t.Fatalf("setup: aux block B with A as parent: %v", err)
	}
	m := newTestMiner(t)
	g := m.c.Genesis()
	blk := m.nextBlock(g, types.AlgoSHA256D, false)
	if err := CheckContextual(blk, g, m.p, farFuture); err != nil {
		t.Fatalf("ordinary block: %v", err)
	}
	cb := blk.Txs[0]
	cb.Inputs[0].ScriptSig = append(cb.Inputs[0].ScriptSig, BuildAuxCommitment(h32("any"), 1, 0)...)
	blk.Header.MerkleRoot = blk.TxMerkleRoot()
	if err := CheckContextual(blk, g, m.p, farFuture); !errors.Is(err, ErrCoinbaseAuxMagic) {
		t.Fatalf("a Veinium coinbase carrying a merged-mining commitment must be refused, got %v", err)
	}
	// aux blocks too (their header hash can be ground as well)
	blk = m.nextBlock(g, types.AlgoSHA256D, true)
	blk.Txs[0].Inputs[0].ScriptSig = append(blk.Txs[0].Inputs[0].ScriptSig, MergedMiningMagic...)
	blk.Header.MerkleRoot = blk.TxMerkleRoot()
	if err := CheckContextual(blk, g, m.p, farFuture); !errors.Is(err, ErrCoinbaseAuxMagic) {
		t.Fatalf("aux block with the magic in its own coinbase: got %v", err)
	}
	// before the activation height the old rule applies (testnet history stays valid)
	old := *m.p
	old.CoinbaseNoAuxMagicHeight = g.Height + 2
	blk = m.nextBlock(g, types.AlgoSHA256D, false)
	blk.Txs[0].Inputs[0].ScriptSig = append(blk.Txs[0].Inputs[0].ScriptSig, MergedMiningMagic...)
	blk.Header.MerkleRoot = blk.TxMerkleRoot()
	if err := CheckContextual(blk, g, &old, farFuture); err != nil {
		t.Fatalf("below the activation height: %v", err)
	}
	if tp := TestNetParams(); tp.CoinbaseNoAuxMagicHeight != TestNetCoinbaseNoAuxMagicHeight ||
		MainNetParams().CoinbaseNoAuxMagicHeight != 0 {
		t.Fatal("activation heights: testnet constant, mainnet from genesis")
	}
}

// A firopow parent must sit at Firo's terminal epoch on mainnet and testnet: otherwise the first firopow block of
// a chain fixed the epoch for everyone (a made-up parent at epoch 0 shut real Firo miners out for good).
func TestFiroPowParentMustBeTerminalEpoch(t *testing.T) {
	mk := func(height uint32) *types.AuxPow {
		hdr := make([]byte, ParentHeaderLenKawPow)
		hdr[80], hdr[81], hdr[82], hdr[83] = byte(height), byte(height>>8), byte(height>>16), byte(height>>24)
		return &types.AuxPow{ParentHeader: hdr}
	}
	prev := &BlockIndex{Height: 10}
	mp := MainNetParams()
	if mp.FiroPowMinParentHeight != 1205100 || mp.FiroPowMinParentFrom != 0 {
		t.Fatalf("mainnet: terminal rule from genesis, got %d from %d", mp.FiroPowMinParentHeight, mp.FiroPowMinParentFrom)
	}
	if err := checkFiroPowContext(mk(0), prev, mp); !errors.Is(err, ErrAuxKawPowEpoch) {
		t.Fatalf("made-up parent at epoch 0 on mainnet: got %v", err)
	}
	if err := checkFiroPowContext(mk(1205099), prev, mp); !errors.Is(err, ErrAuxKawPowEpoch) {
		t.Fatalf("last pre-terminal height: got %v", err)
	}
	for _, h := range []uint32{1205100, 1432884, 5_000_000} {
		if err := checkFiroPowContext(mk(h), prev, mp); err != nil {
			t.Fatalf("real Firo height %d: %v", h, err)
		}
		if FiroPowParentEpoch(mk(h)) != 650 {
			t.Fatalf("height %d is not at the terminal epoch", h)
		}
	}
	tp := TestNetParams()
	if err := checkFiroPowContext(mk(0), &BlockIndex{Height: tp.FiroPowMinParentFrom - 2}, tp); err != nil {
		t.Fatalf("testnet below the activation height keeps the old rule: %v", err)
	}
	if err := checkFiroPowContext(mk(0), &BlockIndex{Height: tp.FiroPowMinParentFrom - 1}, tp); err == nil {
		t.Fatal("testnet from the activation height: epoch 0 parent accepted")
	}
	if err := checkFiroPowContext(mk(0), prev, RegTestParams()); err != nil {
		t.Fatalf("regtest has no such rule: %v", err)
	}
}

// A non-coinbase transaction above MaxTxSize makes its block invalid (quadratic signature hashing).
func TestMaxTxSizeIsConsensus(t *testing.T) {
	m := newTestMiner(t)
	g := m.c.Genesis()
	big := func(size int) *types.Tx {
		tx := &types.Tx{Version: 1, Outputs: []types.TxOut{{Value: 1000, ScriptPubKey: P2PKHScript([20]byte{1})}}}
		for i := 0; len(tx.Bytes()) < size; i++ {
			tx.Inputs = append(tx.Inputs, types.TxIn{Prev: types.OutPoint{TxID: h32("x"), Index: uint32(i)},
				Sequence: 0xffffffff, ScriptSig: make([]byte, 106)})
		}
		for len(tx.Bytes()) > size { // trim the last script to land exactly on size
			in := &tx.Inputs[len(tx.Inputs)-1]
			in.ScriptSig = in.ScriptSig[:len(in.ScriptSig)-1]
		}
		return tx
	}
	with := func(tx *types.Tx) *types.Block {
		b := m.nextBlock(g, types.AlgoSHA256D, false)
		b.Txs = append(b.Txs, tx)
		b.Header.MerkleRoot = b.TxMerkleRoot()
		return b
	}
	if err := CheckContextual(with(big(MaxTxSize)), g, m.p, farFuture); err != nil {
		t.Fatalf("a transaction of exactly MaxTxSize: %v", err)
	}
	if err := CheckContextual(with(big(MaxTxSize+1)), g, m.p, farFuture); !errors.Is(err, ErrTxTooLarge) {
		t.Fatalf("a transaction one byte above MaxTxSize: got %v", err)
	}
	old := *m.p
	old.MaxTxSizeHeight = g.Height + 2
	if err := CheckContextual(with(big(MaxTxSize+1)), g, &old, farFuture); err != nil {
		t.Fatalf("below the activation height: %v", err)
	}
	if MainNetParams().MaxTxSizeHeight != 0 || TestNetParams().MaxTxSizeHeight != TestNetCoinbaseNoAuxMagicHeight {
		t.Fatal("activation heights")
	}
}
