package consensus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/big"
	"testing"

	"vein/core/types"
	"vein/pow"
)

func auxHeader(algo int, bits uint32) types.Header {
	h := types.Header{Version: 1 | types.VersionAuxPow, PrevBlock: h32("prev"), MerkleRoot: h32("merkle"),
		Time: GenesisTime + 600, Bits: bits}
	h.SetAlgo(algo)
	return h
}

func TestExpectedChainIndex(t *testing.T) {
	ref := func(nonce, id, size uint32) uint32 { // independent 64-bit reference with explicit masking
		r := uint64(nonce)
		r = (r*1103515245 + 12345) & 0xffffffff
		r = (r + uint64(id)) & 0xffffffff
		r = (r*1103515245 + 12345) & 0xffffffff
		return uint32(r % uint64(size))
	}
	for _, nonce := range []uint32{0, 1, 7, 0xdeadbeef, 0xffffffff} {
		for h := 0; h <= 30; h += 3 {
			size := uint32(1) << h
			if got, want := ExpectedChainIndex(nonce, VeinChainID, size), ref(nonce, VeinChainID, size); got != want {
				t.Fatalf("nonce %x size %d: %d want %d", nonce, size, got, want)
			}
		}
	}
	if ExpectedChainIndex(5, VeinChainID, 1) != 0 || ExpectedChainIndex(5, VeinChainID, 0) != 0 {
		t.Fatal("size 1/0")
	}
	// Chain id matters (Namecoin chain id 1 lands elsewhere for some nonce).
	diff := false
	for n := uint32(0); n < 16; n++ {
		if ExpectedChainIndex(n, VeinChainID, 1<<16) != ExpectedChainIndex(n, 1, 1<<16) {
			diff = true
		}
	}
	if !diff {
		t.Fatal("chain id has no effect")
	}
}

func TestBuildAuxCommitment(t *testing.T) {
	root := h32("root")
	c := BuildAuxCommitment(root, 8, 0x01020304)
	if len(c) != AuxCommitmentSize || !bytes.Equal(c[:4], []byte{0xfa, 0xbe, 0x6d, 0x6d}) {
		t.Fatal("layout")
	}
	disp := mustHex(t, root.String()) // display order = byte-reversed internal
	if !bytes.Equal(c[4:36], disp) {
		t.Fatal("root must be byte-reversed (Namecoin)")
	}
	if binary.LittleEndian.Uint32(c[36:]) != 8 || binary.LittleEndian.Uint32(c[40:]) != 0x01020304 {
		t.Fatal("size/nonce LE")
	}
}

func TestCheckAuxPowValid(t *testing.T) {
	p := RegTestParams()
	for _, algo := range auxTestAlgos() {
		for _, tc := range []struct {
			size, nonce uint32
			sib         int
		}{{1, 0, 0}, {1, 9, 1}, {2, 3, 2}, {4, 0xabcdef, 5}, {8, 77, 7}, {32, 0xffffffff, 0}} {
			h := auxHeader(algo, p.PowLimitBits[algo])
			s := defaultAux()
			s.chainSize, s.nonce, s.cbSiblings = tc.size, tc.nonce, tc.sib
			b := &types.Block{Header: h, AuxPow: buildAux(t, &h, p.PowLimit[algo], s)}
			if err := CheckAuxPow(b, p); err != nil {
				t.Fatalf("%s size %d: %v", types.AlgoName(algo), tc.size, err)
			}
			// Serialization round trip keeps it valid.
			a2, err := types.DeserializeAuxPow(bytes.NewReader(b.AuxPow.Bytes()))
			if err != nil || CheckAuxPowHeader(&h, a2, p) != nil {
				t.Fatal("roundtrip")
			}
		}
	}
}

func TestCheckAuxPowInvalid(t *testing.T) {
	p := RegTestParams()
	type tcase struct {
		name   string
		algo   int
		bits   uint32 // 0 = regtest limit
		spec   func(*auxSpec)
		mutate func(h *types.Header, a *types.AuxPow)
		want   error
	}
	tests := []tcase{
		{name: "bad coinbase merkle branch", mutate: func(h *types.Header, a *types.AuxPow) { a.CoinbaseBranch[0][0] ^= 1 }, want: ErrAuxParentMerkle},
		{name: "parent merkle root altered", mutate: func(h *types.Header, a *types.AuxPow) { a.ParentHeader[40] ^= 1 }, want: ErrAuxParentMerkle},
		{name: "coinbase tampered", mutate: func(h *types.Header, a *types.AuxPow) { a.ParentCoinbase[len(a.ParentCoinbase)-5] ^= 1 }, want: ErrAuxParentMerkle},
		{name: "coinbase index 1", mutate: func(h *types.Header, a *types.AuxPow) { a.CoinbaseIndex = 1 }, want: ErrAuxCoinbaseIndex},
		{name: "Veinium nonce not zero", mutate: func(h *types.Header, a *types.AuxPow) { h.Nonce = 1 }, want: ErrAuxNonceNotZero},
		{name: "aux missing", mutate: func(h *types.Header, a *types.AuxPow) { *a = types.AuxPow{} }, want: ErrAuxParentHeader},
		{name: "wrong chain index (committed at wrong slot)", spec: func(s *auxSpec) {
			s.chainSize, s.nonce = 8, 1
			s.slot = int(ExpectedChainIndex(1, VeinChainID, 8)+1) % 8
		}, want: ErrAuxChainIndex},
		{name: "chain index changed after commit", spec: func(s *auxSpec) { s.chainSize = 4 },
			mutate: func(h *types.Header, a *types.AuxPow) { a.ChainIndex ^= 1 }, want: ErrAuxRootMismatch},
		{name: "chain branch altered", spec: func(s *auxSpec) { s.chainSize = 4 },
			mutate: func(h *types.Header, a *types.AuxPow) { a.ChainBranch[1][3] ^= 1 }, want: ErrAuxRootMismatch},
		{name: "commitment for another block", mutate: func(h *types.Header, a *types.AuxPow) { h.Time++ }, want: ErrAuxRootMismatch},
		{name: "merkle size mismatch", spec: func(s *auxSpec) { s.chainSize, s.sizeInCommit = 4, 8 }, want: ErrAuxMerkleSize},
		{name: "missing magic", spec: func(s *auxSpec) {
			s.script = func(c []byte) []byte { return append([]byte("xx"), c[4:]...) }
		}, want: ErrAuxNoMagic},
		{name: "duplicate magic", spec: func(s *auxSpec) {
			s.script = func(c []byte) []byte { return append(append([]byte{}, c...), MergedMiningMagic...) }
		}, want: ErrAuxMultipleMagic},
		{name: "duplicate full commitment", spec: func(s *auxSpec) {
			s.script = func(c []byte) []byte { return append(append([]byte{}, c...), c...) }
		}, want: ErrAuxMultipleMagic},
		{name: "root not right after magic", spec: func(s *auxSpec) {
			s.script = func(c []byte) []byte { return append(append(append([]byte{}, c[:4]...), 0x00), c[4:]...) }
		}, want: ErrAuxRootMismatch},
		{name: "missing size and nonce", spec: func(s *auxSpec) {
			s.script = func(c []byte) []byte { return append([]byte{}, c[:40]...) }
		}, want: ErrAuxNoSizeNonce},
		{name: "insufficient parent pow", bits: 0x1d00ffff, spec: func(s *auxSpec) { s.noGrind = true }, want: ErrAuxParentPow},
		{name: "insufficient parent pow regtest", spec: func(s *auxSpec) { s.failPow = true }, want: ErrAuxParentPow},
		{name: "bits above powLimit", bits: 0x2100ffff, want: nil /* checked below with mainnet */},
		{name: "chain branch too long", mutate: func(h *types.Header, a *types.AuxPow) { a.ChainBranch = make([]types.Hash, 31) }, want: ErrAuxBranchTooLong},
		{name: "parent header too short", mutate: func(h *types.Header, a *types.AuxPow) { a.ParentHeader = a.ParentHeader[:79] }, want: ErrAuxParentHeader},
		{name: "parent header too long", mutate: func(h *types.Header, a *types.AuxPow) { a.ParentHeader = append(a.ParentHeader, 0) }, want: ErrAuxParentHeader},
		{name: "coinbase trailing bytes", mutate: func(h *types.Header, a *types.AuxPow) { a.ParentCoinbase = append(a.ParentCoinbase, 0) }, want: ErrAuxCoinbase},
		{name: "coinbase garbage", mutate: func(h *types.Header, a *types.AuxPow) { a.ParentCoinbase = []byte{1, 2, 3} }, want: ErrAuxCoinbase},
		{name: "kawpow 80-byte parent", algo: types.AlgoKawPow, mutate: func(h *types.Header, a *types.AuxPow) { a.ParentHeader = a.ParentHeader[:80] }, want: ErrAuxParentHeader},
		{name: "kawpow nonce32 not zero", algo: types.AlgoKawPow, mutate: func(h *types.Header, a *types.AuxPow) { a.ParentHeader[77] = 1 }, want: ErrAuxKawPowNonce32},
		{name: "kawpow epoch above max", algo: types.AlgoKawPow, spec: func(s *auxSpec) {
			s.parentHeight = uint32((pow.KawPowMaxEpoch + 1) * KawPowEpochLength)
		}, want: ErrAuxKawPowEpoch},
		{name: "kawpow insufficient pow", algo: types.AlgoKawPow, spec: func(s *auxSpec) { s.failPow = true }, want: ErrAuxParentPow},
		{name: "scrypt insufficient pow", algo: types.AlgoScrypt, spec: func(s *auxSpec) { s.failPow = true }, want: ErrAuxParentPow},
		{name: "scrypt bad merkle", algo: types.AlgoScrypt, mutate: func(h *types.Header, a *types.AuxPow) { a.CoinbaseBranch[0][0] ^= 1 }, want: ErrAuxParentMerkle},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bits := tc.bits
			if bits == 0 {
				bits = p.PowLimitBits[tc.algo]
			}
			if tc.name == "bits above powLimit" {
				mp := MainNetParams()
				h := auxHeader(0, 0x1f00ffff)
				a := buildAux(t, &h, CompactToBig(0x1f00ffff), defaultAux())
				if err := CheckAuxPowHeader(&h, a, mp); err == nil {
					t.Fatal("bits easier than mainnet powLimit accepted")
				}
				return
			}
			h := auxHeader(tc.algo, bits)
			s := defaultAux()
			if tc.spec != nil {
				tc.spec(&s)
			}
			a := buildAux(t, &h, CompactToBig(bits), s)
			if tc.mutate != nil {
				tc.mutate(&h, a)
			}
			err := CheckAuxPowHeader(&h, a, p)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
}

func TestCheckHeaderPowAuxDispatch(t *testing.T) {
	p := RegTestParams()
	h := auxHeader(types.AlgoSHA256D, p.PowLimitBits[0])
	if err := CheckHeaderPow(&h, nil, p); !errors.Is(err, ErrAuxMissing) {
		t.Fatalf("aux flag without aux: %v", err)
	}
	a := buildAux(t, &h, p.PowLimit[0], defaultAux())
	if err := CheckHeaderPow(&h, a, p); err != nil {
		t.Fatal(err)
	}
	d := h
	d.Version &^= types.VersionAuxPow
	if err := CheckHeaderPow(&d, a, p); !errors.Is(err, ErrAuxDataOnDirect) {
		t.Fatalf("aux data on direct: %v", err)
	}
}

func TestKawPowEpochWindow(t *testing.T) {
	p := RegTestParams()
	g := NewBlockIndex(p.Genesis.Header, nil)
	h := auxHeader(types.AlgoKawPow, p.PowLimitBits[2])
	mk := func(height uint32) *types.AuxPow {
		s := defaultAux()
		s.parentHeight = height
		return buildAux(t, &h, p.PowLimit[2], s)
	}
	// First kawpow aux block: any epoch <= max.
	if err := CheckAuxContextual(&h, mk(uint32(1000*KawPowEpochLength)), g, nil); err != nil {
		t.Fatal(err)
	}
	if err := CheckAuxContextual(&h, mk(uint32((pow.KawPowMaxEpoch+1)*KawPowEpochLength)), g, nil); !errors.Is(err, ErrAuxKawPowEpoch) {
		t.Fatal("above max epoch accepted")
	}
	// Record a kawpow block whose parent is at epoch 100.
	kh := h
	kh.PrevBlock = g.Hash
	k := NewBlockIndex(kh, g)
	k.ParentHeight = 100*KawPowEpochLength + 5
	// A sha256d block on top does not reset the reference.
	sh := types.Header{Version: 1, PrevBlock: k.Hash, Time: 1}
	s := NewBlockIndex(sh, k)
	for _, tc := range []struct {
		epoch int
		ok    bool
	}{{100, true}, {98, true}, {102, true}, {97, false}, {103, false}, {0, false}} {
		// Single-window rule: testnet3 below TestNetKawPowMultiParentHeight.
		err := CheckAuxContextual(&h, mk(uint32(tc.epoch*KawPowEpochLength+1)), s, TestNetParams())
		if (err == nil) != tc.ok {
			t.Errorf("epoch %d: %v", tc.epoch, err)
		}
		// Multi-parent rule (current rules): a second parent coin far away is a new recent epoch, accepted.
		if err := CheckAuxContextual(&h, mk(uint32(tc.epoch*KawPowEpochLength+1)), s, nil); err != nil {
			t.Errorf("multi-parent epoch %d: %v", tc.epoch, err)
		}
	}
	// Non-kawpow aux blocks are unaffected.
	sa := auxHeader(types.AlgoSHA256D, p.PowLimitBits[0])
	if CheckAuxContextual(&sa, &types.AuxPow{}, s, nil) != nil {
		t.Fatal("sha256d aux affected")
	}
}

// TestKawPowMultiParentEpochs: several KawPow parent coins at very different epochs merge-mine together; at most
// MaxKawPowParentEpochs distinct recent epochs; recent = the last KawPowEpochLookback kawpow aux blocks.
func TestKawPowMultiParentEpochs(t *testing.T) {
	p := RegTestParams()
	g := NewBlockIndex(p.Genesis.Header, nil)
	h := auxHeader(types.AlgoKawPow, p.PowLimitBits[2])
	mk := func(epoch int) *types.AuxPow {
		s := defaultAux()
		s.parentHeight = uint32(epoch*KawPowEpochLength + 1)
		return buildAux(t, &h, p.PowLimit[2], s)
	}
	tip := g
	add := func(epoch int) {
		kh := h
		kh.PrevBlock = tip.Hash
		kh.Time = uint32(tip.Height + 1)
		k := NewBlockIndex(kh, tip)
		k.ParentHeight = int64(epoch*KawPowEpochLength + 1)
		tip = k
	}
	check := func(epoch int, ok bool, what string) {
		t.Helper()
		err := CheckAuxContextual(&h, mk(epoch), tip, nil)
		if (err == nil) != ok {
			t.Fatalf("%s: epoch %d: err=%v want ok=%v", what, epoch, err, ok)
		}
		if !ok && !errors.Is(err, ErrAuxKawPowEpoch) {
			t.Fatalf("%s: wrong error %v", what, err)
		}
	}
	// Ravencoin (623), then other KawPow coins far below it: each is a new recent epoch.
	families := []int{623, 170, 120, 300, 60, 450, 10}
	for _, e := range families {
		check(e, true, "new parent coin")
		add(e)
	}
	// 7 distinct epochs: one more family is still allowed (8 max), and any coin may advance by ±2.
	check(900, true, "8th parent coin")
	add(900)
	check(625, true, "RVN advances")
	check(168, true, "near a recent epoch")
	check(1100, false, "9th distinct epoch")
	check(pow.KawPowMaxEpoch+1, false, "above max")
	// After KawPowEpochLookback blocks of RVN only, the other epochs are no longer recent.
	for i := 0; i < KawPowEpochLookback; i++ {
		add(623)
	}
	check(1100, true, "new coin after the lookback")
	// Non-aux kawpow index entries do not count (ParentHeight unknown).
	kh := h
	kh.PrevBlock = tip.Hash
	k := NewBlockIndex(kh, tip)
	k.ParentHeight = -1
	tip = k
	check(623, true, "unknown parent height skipped")
}

// TestKawPowFarEpochDoor: eight made-up parent epochs must not shut real parents out for good (reported by Mehmet,
// 2026-12-21). A far epoch enters once no far epoch was introduced within the last KawPowFarEpochInterval heights.
func TestKawPowFarEpochDoor(t *testing.T) {
	p := RegTestParams()
	g := NewBlockIndex(p.Genesis.Header, nil)
	h := auxHeader(types.AlgoKawPow, p.PowLimitBits[2])
	mk := func(epoch int) *types.AuxPow {
		s := defaultAux()
		s.parentHeight = uint32(epoch*KawPowEpochLength + 1)
		return buildAux(t, &h, p.PowLimit[2], s)
	}
	tip := g
	add := func(epoch int) {
		kh := h
		kh.PrevBlock = tip.Hash
		kh.Time = uint32(tip.Height + 1)
		k := NewBlockIndex(kh, tip)
		k.ParentHeight = int64(epoch*KawPowEpochLength + 1)
		tip = k
	}
	filler := func(n int) { // blocks of another algo
		for i := 0; i < n; i++ {
			tip = NewBlockIndex(types.Header{Version: 1, PrevBlock: tip.Hash, Time: uint32(tip.Height + 1)}, tip)
		}
	}
	old := TestNetParams() // multi-parent rule without the door below KawPowEpochDoorHeight
	if old.KawPowEpochDoorHeight <= old.KawPowMultiParentHeight {
		t.Fatal("testnet door height")
	}
	check := func(pp *Params, epoch int, ok bool, what string) {
		t.Helper()
		err := CheckAuxContextual(&h, mk(epoch), tip, pp)
		if (err == nil) != ok {
			t.Fatalf("%s: epoch %d at height %d: err=%v want ok=%v", what, epoch, tip.Height+1, err, ok)
		}
		if !ok && !errors.Is(err, ErrAuxKawPowEpoch) {
			t.Fatalf("%s: wrong error %v", what, err)
		}
	}
	filler(int(old.KawPowMultiParentHeight)) // so that the old testnet rule is the multi-parent one
	// The attacker fills the eight epochs, one filler block between them.
	for _, e := range []int{0, 10, 20, 30, 40, 50, 60, 70} {
		check(nil, e, true, "attacker epoch")
		add(e)
		filler(1)
	}
	lastIntro := tip.Height - 1
	check(nil, 623, false, "door closed right after the last far epoch")
	check(old, 623, false, "old rule")
	check(nil, 70, true, "attacker epoch still fine")
	// The attacker keeps mining near his own epochs: that does not keep the door shut.
	for tip.Height+1 < lastIntro+KawPowFarEpochInterval {
		check(nil, 623, false, "door still closed")
		add(71)
		filler(1)
	}
	for tip.Height+1 < lastIntro+KawPowFarEpochInterval {
		filler(1)
	}
	if tip.Height+1 != lastIntro+KawPowFarEpochInterval {
		t.Fatalf("height %d", tip.Height+1)
	}
	check(nil, 623, true, "door open after the interval")
	check(old, 623, false, "old rule: locked out for good")
	add(623) // the real parent enters
	filler(1)
	check(nil, 624, true, "real coin advances")
	check(nil, 900, false, "one far epoch per interval")
	check(nil, 70, true, "older epochs stay valid")
	// Real miners keep their epoch recent by mining; the attacker cannot bring a ninth epoch before the interval.
	for i := 0; i < 40; i++ {
		add(623)
		filler(1)
		check(nil, 623, true, "real coin stays")
	}
	check(nil, 900, false, "still inside the interval")
	filler(KawPowFarEpochInterval)
	check(nil, 900, true, "next far epoch after the interval")
	check(nil, 623, true, "real coin still recent")
}

func TestParentInfo(t *testing.T) {
	p := RegTestParams()
	for _, algo := range []int{types.AlgoSHA256D, types.AlgoScrypt, types.AlgoKawPow} {
		h := auxHeader(algo, p.PowLimitBits[algo])
		s := defaultAux()
		s.parentHeight = 123456
		s.parentPrev = h32("pp")
		a := buildAux(t, &h, p.PowLimit[algo], s)
		ph, pp, height := ParentInfo(a, algo)
		if height != 123456 || pp != h32("pp") || ph != types.DoubleSHA256(a.ParentHeader) {
			t.Fatalf("%s: %v %v %d", types.AlgoName(algo), ph, pp, height)
		}
	}
	// No BIP34 height (script starts with the magic): unknown.
	h := auxHeader(0, p.PowLimitBits[0])
	s := defaultAux()
	a := buildAux(t, &h, p.PowLimit[0], s)
	cb, _ := types.DeserializeTx(bytes.NewReader(a.ParentCoinbase))
	cb.Inputs[0].ScriptSig = BuildAuxCommitment(h32("r"), 1, 0)
	a.ParentCoinbase = cb.Bytes()
	if _, _, height := ParentInfo(a, 0); height != -1 {
		t.Fatalf("height %d", height)
	}
	if _, _, height := ParentInfo(nil, 0); height != -1 {
		t.Fatal("nil")
	}
	_ = big.NewInt
}
