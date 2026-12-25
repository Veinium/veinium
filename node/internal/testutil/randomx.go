package testutil

import (
	"crypto/sha256"
	"sync"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow/randomx"
)

// FakeRandomX is a RandomX backend for tests (consensus.SetRandomXBackendForTesting): Hash is sha256(key || input)
// and the first Hash of a key counts as a "cache build", so the node's seed-cache DoS policy can be tested without
// allocating 256 MiB caches. Keys are never evicted.
type FakeRandomX struct {
	mu     sync.Mutex
	built  map[types.Hash]bool
	builds int64
}

func NewFakeRandomX() *FakeRandomX { return &FakeRandomX{built: map[types.Hash]bool{}} }

// PureHash is the fake RandomX function (no cache bookkeeping): tests grind parents with it.
func PureHash(key, input []byte) [32]byte {
	h := sha256.New()
	h.Write(key)
	h.Write(input)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func (f *FakeRandomX) Hash(key, input []byte) [32]byte {
	var k types.Hash
	copy(k[:], key)
	f.mu.Lock()
	if !f.built[k] {
		f.built[k] = true
		f.builds++
	}
	f.mu.Unlock()
	return PureHash(key, input)
}

func (f *FakeRandomX) HasCache(key []byte) bool {
	var k types.Hash
	copy(k[:], key)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.built[k]
}

func (f *FakeRandomX) CacheBuilds() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.builds
}

// InstallFakeRandomX installs a FakeRandomX for the duration of the test.
func InstallFakeRandomX(t testing.TB) *FakeRandomX {
	f := NewFakeRandomX()
	restore := consensus.SetRandomXBackendForTesting(f)
	t.Cleanup(restore)
	return f
}

// RandomXSpec describes a randomx (Monero-parent) block built by RandomXBlock.
type RandomXSpec struct {
	Seed         types.Hash // RandomX seed key of the synthetic Monero parent
	MoneroHeight uint64     // txin_gen height (its seed epoch is randomx.SeedHeight(MoneroHeight))
	TimeOffset   uint32     // block time = prev time + 60 + TimeOffset (distinct blocks on the same parent)
	BadPow       bool       // grind a parent whose (fake) RandomX hash does NOT meet the target
	Script       []byte     // coinbase payout (default OpScript)
}

// RandomXBlock builds a merged-mined randomx block on prev (any branch) whose fake-RandomX parent PoW meets (or,
// with BadPow, misses) the block target. Hashing uses PureHash, so building does not touch the fake cache state.
func RandomXBlock(t testing.TB, p *consensus.Params, prev *consensus.BlockIndex, s RandomXSpec) *types.Block {
	t.Helper()
	algo := types.AlgoRandomX
	script := s.Script
	if script == nil {
		script = OpScript
	}
	height := prev.Height + 1
	cb := consensus.CreateCoinbaseWithDevFund(height, consensus.BlockReward(prev, algo, p), 0, script, []byte("/rx-test/"), p)
	b := &types.Block{Txs: []*types.Tx{cb}}
	b.Header = types.Header{Version: 1 | types.VersionAuxPow, PrevBlock: prev.Hash, MerkleRoot: b.TxMerkleRoot(),
		Time: prev.Header.Time + 60 + s.TimeOffset, Bits: consensus.NextBits(prev, algo, p)}
	b.Header.SetAlgo(algo)
	target, err := consensus.TargetFromBits(b.Header.Bits)
	if err != nil {
		t.Fatal(err)
	}
	for nonce := uint32(0); nonce < 1<<16; nonce++ {
		a := consensus.BuildMoneroAuxPow(b.Hash(), s.Seed, s.MoneroHeight, uint64(b.Header.Time), nonce, "XMR")
		seed, txCount, hdr, err := consensus.MoneroAuxParts(a)
		if err != nil {
			t.Fatal(err)
		}
		hb, _, err := randomx.ParentHashingBlob(hdr, a.ParentCoinbase, nil, uint64(txCount))
		if err != nil {
			t.Fatal(err)
		}
		if randomx.MeetsTarget(PureHash(seed[:], hb), target) != s.BadPow {
			b.AuxPow = a
			return b
		}
	}
	t.Fatal("RandomXBlock: no parent found")
	return nil
}
