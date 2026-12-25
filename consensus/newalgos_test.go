package consensus

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strconv"
	"testing"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/pow"
)

// Real parent blocks of the 2026-12-16 algos (pow/testdata/new_algo_blocks.json: DigiByte skein/qubit/odocrypt,
// Firo firopow, Radiant sha512256d; sources in the file).
type realParentBlock struct {
	Coin, Algo, Hash, Header, Bits, Coinbase string
	Height                                   int64
	Txids                                    []string
}

func loadRealParents(t *testing.T) []realParentBlock {
	t.Helper()
	raw, err := os.ReadFile("../pow/testdata/new_algo_blocks.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Blocks []realParentBlock }
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f.Blocks
}

// auxFromReal builds the AuxPoW parent fields from a real block (Firo: 124-byte Veinium layout, nNonce32 = 0).
func auxFromReal(t *testing.T, b realParentBlock) *types.AuxPow {
	hdr := mustHexT(t, b.Header)
	if b.Algo == "firopow" {
		w := append(append(append([]byte(nil), hdr[:76]...), 0, 0, 0, 0), hdr[76:]...)
		hdr = w
	}
	ids := displayHashes(t, b.Txids...)
	return &types.AuxPow{ParentCoinbase: mustHexT(t, b.Coinbase), CoinbaseBranch: types.MerkleBranch(ids, 0),
		ParentHeader: hdr, ChainBranch: []types.Hash{}, ParentChainTag: tag(b.Coin)}
}

// TestRealNewAlgoParents: for every real parent block, the parent coinbase -> merkle root link holds (the coinbase
// parses, its txid leaf and branch reach the header's merkle root: only the missing Veinium commitment fails), the
// parent PoW meets its own bits through the AuxPoW verifier (real pow package), and the registry records the parent's
// real block hash and height.
func TestRealNewAlgoParents(t *testing.T) {
	withRealPow(t)
	seen := map[string]bool{}
	for _, b := range loadRealParents(t) {
		algo, ok := types.AlgoFromName(b.Algo)
		if !ok {
			t.Fatalf("algo %s", b.Algo)
		}
		if testing.Short() && algo == types.AlgoFiroPow && seen[b.Algo] {
			continue
		}
		seen[b.Algo] = true
		aux := auxFromReal(t, b)
		v, err := ParentVerifierFor(algo)
		if err != nil {
			t.Fatal(err)
		}
		if ParentTxLeaf(algo, aux.ParentCoinbase).String() != b.Txids[0] {
			t.Fatalf("%s %d: coinbase txid leaf", b.Coin, b.Height)
		}
		err = v.CheckLink(algo, aux, h32("vein"), AuxIDs{ChainID: VeinChainID})
		if !errors.Is(err, ErrAuxNoMagic) && !errors.Is(err, ErrAuxRootMismatch) {
			t.Fatalf("%s %d: link must only miss the Veinium commitment: %v", b.Coin, b.Height, err)
		}
		bits, _ := strconv.ParseUint(b.Bits, 16, 32)
		target := CompactToBig(uint32(bits))
		if err := v.CheckPow(algo, aux, target); err != nil {
			t.Fatalf("%s %s %d: parent pow: %v", b.Coin, b.Algo, b.Height, err)
		}
		if err := v.CheckPow(algo, aux, big.NewInt(1)); !errors.Is(err, ErrAuxParentPow) {
			t.Fatalf("%s %d: hard target: %v", b.Coin, b.Height, err)
		}
		hash, prev, height := ParentInfo(aux, algo)
		if hash.String() != b.Hash || height != b.Height || prev != types.Hash(aux.ParentHeader[4:36]) {
			t.Fatalf("%s %d: registry info %s %d", b.Coin, b.Height, hash, height)
		}
	}
	for _, a := range []string{"sha512256d", "skein", "qubit", "odocrypt", "firopow"} {
		if !seen[a] {
			t.Fatalf("no real parent for %s", a)
		}
	}
}

// TestNewAlgosMergedAndDirectOnRegtest mines every 2026-12-16 algo on a regtest chain, merged (real parent PoW for
// the bitcoin80 algos; the fake kawpow-format hash for firopow, whose real PoW is covered above and in pow) and,
// for the bitcoin80 ones, directly over the Veinium header.
func TestNewAlgosMergedAndDirectOnRegtest(t *testing.T) {
	m := newTestMiner(t)
	tip := m.c.Tip()
	for _, a := range newAlgos2026.List() {
		for _, aux := range []bool{true, false} {
			if !aux && !types.AlgoDirect(a) {
				continue
			}
			b := m.nextBlock(tip, a, aux)
			idx, _, _, err := m.add(b)
			if err != nil {
				t.Fatalf("%s aux=%v: %v", types.AlgoName(a), aux, err)
			}
			if idx.Algo != a || idx.HasAuxPow != aux {
				t.Fatalf("%s: index", types.AlgoName(a))
			}
			tip = idx
		}
	}
	// firopow cannot be mined directly.
	b := m.nextBlock(tip, types.AlgoFiroPow, true)
	b.Header.Version &^= types.VersionAuxPow
	b.AuxPow = nil
	if _, _, _, err := m.add(b); err == nil {
		t.Fatal("direct firopow block accepted")
	}
}

func TestOdocryptParentTimeRule(t *testing.T) {
	m := newTestMiner(t)
	tip := m.c.Tip()
	for _, d := range []int64{-MaxOdocryptParentDrift - 1, MaxOdocryptParentDrift + 1} {
		b := m.nextBlock(tip, types.AlgoOdocrypt, true)
		hdr := b.AuxPow.ParentHeader
		binary.LittleEndian.PutUint32(hdr[68:72], uint32(int64(b.Header.Time)+d))
		if err := CheckAuxContextual(&b.Header, b.AuxPow, tip, nil); !errors.Is(err, ErrAuxParentTime) {
			t.Fatalf("drift %d: %v", d, err)
		}
		binary.LittleEndian.PutUint32(hdr[68:72], uint32(int64(b.Header.Time)+d/2))
		if err := CheckAuxContextual(&b.Header, b.AuxPow, tip, nil); err != nil {
			t.Fatalf("drift %d: %v", d/2, err)
		}
	}
}

func TestFiroPowEpochRules(t *testing.T) {
	m := newTestMiner(t)
	m.auxOpt = func(s *auxSpec) { s.parentHeight = 1430560 } // epoch 650 (Firo mainnet clamp)
	idx := m.extend(m.c.Tip(), types.AlgoFiroPow)[0]
	if idx.ParentHeight != 1430560 {
		t.Fatalf("parent height %d", idx.ParentHeight)
	}
	mk := func(height uint32) *types.AuxPow {
		a := &types.AuxPow{ParentHeader: make([]byte, ParentHeaderLenKawPow)}
		binary.LittleEndian.PutUint32(a.ParentHeader[80:84], height)
		return a
	}
	h := auxHeader(types.AlgoFiroPow, m.p.PowLimitBits[types.AlgoFiroPow])
	for height, want := range map[uint32]error{
		2000000:                  nil, // clamped to 650
		650 * 1300:               nil, // epoch 650 by height
		652 * 1300:               nil, // two epochs away
		653 * 1300:               nil, // no window any more: the epoch never depends on a recorded parent
		600 * 1300:               nil,
		pow.FiroPowMaxHeight + 1: ErrAuxKawPowEpoch,
	} {
		if err := CheckAuxContextual(&h, mk(height), idx, nil); !errors.Is(err, want) && !(want == nil && err == nil) {
			t.Fatalf("height %d: %v want %v", height, err, want)
		}
	}
	// The first firopow parent of a chain may use any epoch <= 926; the cheap CheckPow bound rejects heights whose
	// epoch the verifier cannot represent.
	if err := CheckAuxContextual(&h, mk(926*1300), m.c.Get(m.p.GenesisHash), nil); err != nil {
		t.Fatalf("first firopow parent: %v", err)
	}
	if e, maxE := progPowParentEpoch(types.AlgoFiroPow, mk(pow.FiroPowMaxHeight+1)); e >= 0 || maxE != pow.FiroPowMaxEpoch {
		t.Fatal("firopow epoch of an out-of-range height")
	}
	if e, _ := progPowParentEpoch(types.AlgoKawPow, mk(7500*3)); e != 3 {
		t.Fatal("kawpow epoch unchanged")
	}
}
