package consensus

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"

	"vein/core/types"
	"vein/pow/equihash"
	"vein/pow/randomx"
)

// ---- Zcash-family parents: real blocks from pow/equihash/testdata (ZEC, Gemlink, LitecoinZ, BitcoinZ)

type zcashTestBlock struct {
	Coin       string   `json:"coin"`
	Height     int64    `json:"height"`
	N          int      `json:"n"`
	K          int      `json:"k"`
	Pers       string   `json:"pers"`
	Hash       string   `json:"hash"`
	MerkleRoot string   `json:"merkleroot"`
	TxIDs      []string `json:"txids"`
	RawBlock   string   `json:"raw_block"`
	Header     string   `json:"header"`
}

func loadZcashBlocks(t *testing.T) []zcashTestBlock {
	t.Helper()
	raw, err := os.ReadFile("../pow/equihash/testdata/blocks.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Blocks []zcashTestBlock `json:"blocks"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f.Blocks
}

func equihashAlgo(n int) int {
	if n == 200 {
		return types.AlgoEquihash200
	}
	return types.AlgoEquihash144
}

func TestZcashPersonalizationAllowlist(t *testing.T) {
	for _, c := range []struct {
		algo      int
		tag, pers string
		ok        bool
	}{
		{types.AlgoEquihash200, "ZEC", "ZcashPoW", true},
		{types.AlgoEquihash144, "BTCZ", "BitcoinZ", true},
		{types.AlgoEquihash144, "GLINK", "sngemPoW", true},
		{types.AlgoEquihash144, "LTZ", "ZcashPoW", true},
		{types.AlgoEquihash200, "ZEN", "", false},
		{types.AlgoEquihash200, "BTCZ", "", false},
		{types.AlgoEquihash144, "ZEC", "", false},
		{types.AlgoSHA256D, "ZEC", "", false},
	} {
		p, ok := ZcashPersonalization(c.algo, tag(c.tag))
		if ok != c.ok || (ok && string(p[:]) != c.pers) {
			t.Fatalf("%s/%s: %q %v", types.AlgoName(c.algo), c.tag, p, ok)
		}
	}
}

func TestRealZcashParents(t *testing.T) {
	withRealPow(t)
	ids := AuxIDs{ChainID: VeinChainID}
	seen := map[string]bool{}
	for _, b := range loadZcashBlocks(t) {
		algo := equihashAlgo(b.N)
		var aux *types.AuxPow
		if b.RawBlock != "" {
			hdr, txs, err := equihash.ParseZcashBlock(mustHexT(t, b.RawBlock))
			if err != nil {
				t.Fatalf("%s %d: %v", b.Coin, b.Height, err)
			}
			ids32 := displayHashes(t, b.TxIDs...)
			aux = &types.AuxPow{ParentHeader: hdr.Raw, ParentCoinbase: txs[0].Raw,
				CoinbaseBranch: types.MerkleBranch(ids32, 0), ChainBranch: []types.Hash{}, ParentChainTag: tag(b.Coin)}
			// Structure and coinbase -> merkle root are linked; real parents carry no Veinium commitment.
			if err := (zcashParent{}).CheckLink(algo, aux, h32("vein"), ids); !errors.Is(err, ErrAuxNoMagic) {
				t.Fatalf("%s %d: link: %v", b.Coin, b.Height, err)
			}
			hash, _, height := ParentInfo(aux, algo)
			if hash.String() != b.Hash || (height != b.Height && height != -1) {
				t.Fatalf("%s %d: registry %s %d", b.Coin, b.Height, hash, height)
			}
			// A wrong coinbase branch breaks the merkle link.
			bad := *aux
			bad.CoinbaseBranch = append([]types.Hash{h32("x")}, aux.CoinbaseBranch...)
			if err := (zcashParent{}).CheckLink(algo, &bad, h32("vein"), ids); !errors.Is(err, ErrAuxParentMerkle) {
				t.Fatalf("%s %d: bad branch: %v", b.Coin, b.Height, err)
			}
		} else {
			aux = &types.AuxPow{ParentHeader: mustHexT(t, b.Header), ParentChainTag: tag(b.Coin)}
		}
		zh, err := equihash.ParseZcashHeader(aux.ParentHeader)
		if err != nil {
			t.Fatal(err)
		}
		target := CompactToBig(zh.Bits)
		if err := (zcashParent{}).CheckPow(algo, aux, target); err != nil {
			t.Fatalf("%s %d: real equihash pow: %v", b.Coin, b.Height, err)
		}
		// Cheap rejection first: a target below the header hash fails without Equihash work.
		if err := (zcashParent{}).CheckPow(algo, aux, big.NewInt(1)); !errors.Is(err, ErrAuxParentPow) {
			t.Fatalf("%s: hard target: %v", b.Coin, err)
		}
		// Tampered nonce: the solution no longer verifies.
		tam := *aux
		tam.ParentHeader = append([]byte(nil), aux.ParentHeader...)
		tam.ParentHeader[108] ^= 1
		if err := (zcashParent{}).CheckPow(algo, &tam, maxTarget()); !errors.Is(err, ErrAuxParentPow) {
			t.Fatalf("%s %d: tampered nonce: %v", b.Coin, b.Height, err)
		}
		seen[b.Coin] = true
	}
	for _, c := range []string{"ZEC", "GLINK", "LTZ", "BTCZ"} {
		if !seen[c] {
			t.Fatalf("no %s block tested", c)
		}
	}
}

func maxTarget() *big.Int { return new(big.Int).Sub(new(big.Int).Lsh(bigOne, 256), bigOne) }

// A Zcash parent whose coinbase commits to the Veinium block passes every structural check; the forged header
// then fails the Equihash check (no CPU solver here: equihash algos are merged-mined only).
func TestZcashCommitmentPathAndWrongPersonalization(t *testing.T) {
	withRealPow(t)
	ids := AuxIDs{ChainID: VeinChainID}
	var zec, glink *zcashTestBlock
	blocks := loadZcashBlocks(t)
	for i := range blocks {
		if blocks[i].Coin == "ZEC" && blocks[i].Height == 1000000 {
			zec = &blocks[i]
		}
		if blocks[i].Coin == "GLINK" && glink == nil {
			glink = &blocks[i]
		}
	}
	hdr, _, err := equihash.ParseZcashBlock(mustHexT(t, zec.RawBlock))
	if err != nil {
		t.Fatal(err)
	}
	vein := h32("veinium-block")
	ss := append(BIP34HeightScript(1000000), PushData(BuildAuxCommitment(vein, 1, 0))...)
	cb := &types.Tx{Version: 1, Inputs: []types.TxIn{{Prev: types.OutPoint{Index: 0xFFFFFFFF}, ScriptSig: ss,
		Sequence: 0xFFFFFFFF}}, Outputs: []types.TxOut{{Value: 1, ScriptPubKey: []byte{0x51}}}}
	h := append([]byte(nil), hdr.Raw...)
	id := cb.TxID()
	copy(h[36:68], id[:])
	aux := &types.AuxPow{ParentHeader: h, ParentCoinbase: cb.Bytes(), CoinbaseBranch: []types.Hash{},
		ChainBranch: []types.Hash{}, ChainIndex: ExpectedChainIndex(0, VeinChainID, 1), ParentChainTag: tag("ZEC")}
	if err := (zcashParent{}).CheckLink(types.AlgoEquihash200, aux, vein, ids); err != nil {
		t.Fatalf("commitment path: %v", err)
	}
	if err := checkAuxPow(vein, types.AlgoEquihash200, maxTarget(), aux, ids); !errors.Is(err, ErrAuxParentPow) {
		t.Fatalf("forged header must fail equihash: %v", err)
	}
	// Wrong algo for the solution size, unknown tag.
	if err := (zcashParent{}).CheckLink(types.AlgoEquihash144, aux, vein, ids); !errors.Is(err, ErrAuxZcashParent) {
		t.Fatalf("ZEC tag on equihash144: %v", err)
	}
	aux.ParentChainTag = tag("LTZ")
	if err := (zcashParent{}).CheckLink(types.AlgoEquihash144, aux, vein, ids); !errors.Is(err, ErrAuxParentHeader) {
		t.Fatalf("200,9 solution on equihash144: %v", err)
	}
	// A real Gemlink block declared as LitecoinZ (ZcashPoW personalization) fails Equihash.
	gh, gtx, err := equihash.ParseZcashBlock(mustHexT(t, glink.RawBlock))
	if err != nil {
		t.Fatal(err)
	}
	ga := &types.AuxPow{ParentHeader: gh.Raw, ParentCoinbase: gtx[0].Raw, ParentChainTag: tag("LTZ")}
	if err := (zcashParent{}).CheckPow(types.AlgoEquihash144, ga, maxTarget()); !errors.Is(err, ErrAuxParentPow) {
		t.Fatalf("wrong personalization: %v", err)
	}
	ga.ParentChainTag = tag("GLINK")
	if err := (zcashParent{}).CheckPow(types.AlgoEquihash144, ga, maxTarget()); err != nil {
		t.Fatalf("right personalization: %v", err)
	}
}

// ---- Monero parents: real blocks from pow/randomx/testdata

type moneroTestBlock struct {
	Height     uint64 `json:"height"`
	Hash       string `json:"hash"`
	Major      uint64 `json:"major_version"`
	Difficulty string `json:"difficulty"`
	SeedHash   string `json:"seed_hash"`
	Blob       string `json:"blob"`
	Timestamp  uint64 `json:"timestamp"`
}

func loadMoneroBlocks(t *testing.T) map[uint64]moneroTestBlock {
	t.Helper()
	raw, err := os.ReadFile("../pow/randomx/testdata/monero_blocks.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Blocks []moneroTestBlock `json:"blocks"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	out := map[uint64]moneroTestBlock{}
	for _, b := range f.Blocks {
		out[b.Height] = b
	}
	return out
}

func moneroAuxFromBlock(t *testing.T, b moneroTestBlock) (*types.AuxPow, *randomx.MoneroBlock) {
	t.Helper()
	mb, err := randomx.ParseMoneroBlock(mustHexT(t, b.Blob))
	if err != nil {
		t.Fatal(err)
	}
	var seed types.Hash
	copy(seed[:], mustHexT(t, b.SeedHash))
	br := mb.CoinbaseBranch()
	branch := make([]types.Hash, len(br))
	for i, h := range br {
		branch[i] = h
	}
	return &types.AuxPow{ParentHeader: BuildMoneroParentHeader(seed, uint32(mb.TxCount()), mb.Header.Raw),
		ParentCoinbase: mb.MinerTx.Raw, CoinbaseBranch: branch, ChainBranch: []types.Hash{},
		ParentChainTag: tag("XMR")}, mb
}

func moneroTarget(t *testing.T, diff string) *big.Int {
	d, ok := new(big.Int).SetString(strings.TrimPrefix(diff, "0x"), 16)
	if !ok {
		t.Fatal("difficulty")
	}
	return new(big.Int).Div(maxTarget(), d)
}

// Monero block 3829316 carries a real merge-mining tag (legacy depth 0 = one aux chain whose hash is the tag
// root): the whole AuxPoW path passes for "Veinium block hash" = that root, with the real RandomX PoW.
func TestRealMoneroParentFullAuxPow(t *testing.T) {
	blocks := loadMoneroBlocks(t)
	b := blocks[3829316]
	aux, mb := moneroAuxFromBlock(t, b)
	tg, err := randomx.FindMergeMiningTag(mb.MinerTx.Extra)
	if err != nil {
		t.Fatal(err)
	}
	vein := types.Hash(tg.MerkleRoot)
	ids := AuxIDs{ChainID: VeinChainID, MoneroChainID: h32("any id: one aux chain -> slot 0")}
	// Cheap failures first (no RandomX work).
	if err := checkAuxPow(h32("other"), types.AlgoRandomX, maxTarget(), aux, ids); !errors.Is(err, ErrAuxRootMismatch) {
		t.Fatalf("other block hash: %v", err)
	}
	bad := *aux
	bad.ChainIndex = 1
	if err := checkAuxPow(vein, types.AlgoRandomX, maxTarget(), &bad, ids); !errors.Is(err, ErrAuxChainIndex) {
		t.Fatalf("chosen slot: %v", err)
	}
	bad = *aux
	bad.CoinbaseBranch = aux.CoinbaseBranch[1:]
	if err := checkAuxPow(vein, types.AlgoRandomX, maxTarget(), &bad, ids); !errors.Is(err, ErrAuxParentMerkle) {
		t.Fatalf("short tree branch: %v", err)
	}
	hash, prev, height := ParentInfo(aux, types.AlgoRandomX)
	if hex.EncodeToString(hash[:]) != b.Hash || height != 3829316 || prev != types.Hash(mb.Header.PrevID) {
		t.Fatalf("registry %x %d", hash, height)
	}
	if testing.Short() {
		t.Skip("RandomX light cache (256 MiB)")
	}
	target := moneroTarget(t, b.Difficulty)
	if err := checkAuxPow(vein, types.AlgoRandomX, target, aux, ids); err != nil {
		t.Fatalf("real monero parent: %v", err)
	}
	if err := checkAuxPow(vein, types.AlgoRandomX, new(big.Int).Rsh(target, 40), aux, ids); !errors.Is(err, ErrAuxParentPow) {
		t.Fatalf("harder target: %v", err)
	}
	// Block 3000000 has no merge-mining tag.
	a2, _ := moneroAuxFromBlock(t, blocks[3000000])
	if err := checkAuxPow(vein, types.AlgoRandomX, maxTarget(), a2, ids); !errors.Is(err, ErrAuxNoMagic) {
		t.Fatalf("no tag: %v", err)
	}
	// Pre-RandomX parents are refused.
	a3, _ := moneroAuxFromBlock(t, blocks[202612])
	if err := checkAuxPow(vein, types.AlgoRandomX, maxTarget(), a3, ids); !errors.Is(err, ErrAuxParentHeader) {
		t.Fatalf("cryptonight-era parent: %v", err)
	}
}

func TestSyntheticMoneroParent(t *testing.T) {
	vein := h32("veinium")
	id := h32("genesis")
	a := BuildMoneroAuxPow(vein, h32("seed"), 3000000, 1797379300, 7, "XMR")
	ids := AuxIDs{MoneroChainID: id}
	if err := (moneroParent{}).CheckLink(types.AlgoRandomX, a, vein, ids); err != nil {
		t.Fatalf("synthetic parent link: %v", err)
	}
	if _, _, h := ParentInfo(a, types.AlgoRandomX); h != 3000000 {
		t.Fatalf("height %d", h)
	}
	SetMoneroNonce(a, 8)
	if _, _, _, hdr, err := moneroParse(a); err != nil || hdr.Nonce != 8 {
		t.Fatal("nonce")
	}
	if len(a.ParentCoinbase) > maxMoneroMinerTxLen {
		t.Fatal("size")
	}
}

// Seed-key epoch rule (cheap, before any RandomX work).
// The retired one-key-per-epoch rule, still consensus below Params.RandomXFreeKeyHeight (public testnet history).
func TestRandomXSeedEpochRule(t *testing.T) {
	p := paramsWith(0x207fffff, firstN(8)...)
	p.RandomXFreeKeyHeight = 1 << 40
	const E = randomx.SeedHashEpochBlocks
	base := uint64(3000000) // SeedHeight 2998272
	e1 := randomx.SeedHeight(base)
	k1, k0 := h32("key-e1"), h32("key-e0")
	ch := synthChain(p, algoSpecs(0, types.AlgoRandomX, 1, types.AlgoRandomX, 2))
	// ch[2]: randomx at epoch e1-E with key k0; ch[4]: randomx at epoch e1 with key k1.
	ch[2].HasAuxPow, ch[2].ParentHeight, ch[2].ParentSeed = true, int64(base-E), k0
	ch[4].HasAuxPow, ch[4].ParentHeight, ch[4].ParentSeed = true, int64(base), k1
	tip := ch[len(ch)-1]
	hdr := types.Header{Version: types.VersionAuxPow, Time: tip.Header.Time + 60}
	hdr.SetAlgo(types.AlgoRandomX)
	try := func(height uint64, key types.Hash, ts uint64) error {
		return CheckAuxContextual(&hdr, BuildMoneroAuxPow(h32("v"), key, height, ts, 0, "XMR"), tip, p)
	}
	now := uint64(hdr.Time)
	for _, c := range []struct {
		name   string
		height uint64
		key    types.Hash
		ts     uint64
		ok     bool
	}{
		{"same epoch same key", base + 10, k1, now, true},
		{"same epoch other key", base + 10, h32("junk"), now, false},
		{"previous epoch, its key", base - E, k0, now, true},
		{"previous epoch, other key", base - E, h32("junk"), now, false},
		{"one epoch forward, new key", base + E, h32("next"), now, true},
		{"two epochs forward", base + 2*E, h32("next"), now, false},
		{"two epochs back", base - 2*E, k0, now, false},
		{"parent 3 h in the future", base, k1, now + 3*3600, false},
		{"parent 3 h in the past", base, k1, now - 3*3600, false},
		{"epoch beyond real time", 40000000, h32("far"), now, false},
	} {
		err := try(c.height, c.key, c.ts)
		if (err == nil) != c.ok {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err != nil && !errors.Is(err, ErrAuxRandomXEpoch) && !errors.Is(err, ErrAuxParentTime) {
			t.Fatalf("%s: unexpected error %v", c.name, err)
		}
		_ = e1
	}
	// The first randomx block of a branch may use any epoch.
	g := synthChain(p, algoSpecs(0, 1))
	if err := CheckAuxContextual(&hdr, BuildMoneroAuxPow(h32("v"), h32("k"), 3500000, now, 0, "XMR"), g[2], p); err != nil {
		t.Fatalf("first randomx block: %v", err)
	}
}

// From Params.RandomXFreeKeyHeight the seed key and its epoch are free and only the parent time window is
// consensus. The two cases below are how the retired rule could be turned against real Monero parents
// (2026-12-20 review): each is shown to work under the old rule and to be harmless under the current one.
func TestRandomXFreeSeedKey(t *testing.T) {
	const E = randomx.SeedHashEpochBlocks
	old := paramsWith(0x207fffff, firstN(8)...)
	old.RandomXFreeKeyHeight = 1 << 40
	cur := paramsWith(0x207fffff, firstN(8)...)
	if cur.RandomXFreeKeyHeight != 0 || MainNetParams().RandomXFreeKeyHeight != 0 {
		t.Fatal("mainnet and regtest: free keys from genesis")
	}
	if TestNetParams().RandomXFreeKeyHeight != TestNetCoinbaseNoAuxMagicHeight {
		t.Fatal("public testnet: free keys at the testnet10/11 upgrade height")
	}
	hdrAt := func(time int64) *types.Header {
		h := types.Header{Version: types.VersionAuxPow, Time: uint32(time)}
		h.SetAlgo(types.AlgoRandomX)
		return &h
	}
	timeOf := func(moneroHeight uint64) int64 {
		return moneroAnchorTime + (int64(moneroHeight)-moneroAnchorHeight)*120
	}
	real := uint64(moneroAnchorHeight + 30*720) // Monero a month after the anchor
	e1 := randomx.SeedHeight(real)

	// A. Launch: the first randomx block claims epoch 0 with a synthetic parent. Old rule: real Monero parents
	// are then refused (1,869 one-epoch steps away). Current rule: accepted.
	ch := synthChain(old, algoSpecs(0, types.AlgoRandomX, 1))
	ch[2].HasAuxPow, ch[2].ParentHeight, ch[2].ParentSeed = true, 100, h32("squatter")
	tip := ch[len(ch)-1]
	h := hdrAt(timeOf(real))
	parent := BuildMoneroAuxPow(h32("v"), h32("real-key-e1"), real, uint64(h.Time), 0, "XMR")
	if err := CheckAuxContextual(h, parent, tip, old); !errors.Is(err, ErrAuxRandomXEpoch) {
		t.Fatalf("A, old rule: %v", err)
	}
	for _, p := range []*Params{cur, nil} {
		if err := CheckAuxContextual(h, parent, tip, p); err != nil {
			t.Fatalf("A, current rule: %v", err)
		}
	}

	// B. Key squatting: Monero is 600 blocks before its next seed block S, so nobody can know the key of epoch S.
	// A block claiming epoch S with a made-up key was accepted, and it fixed that key: a day later the real
	// Monero parents of epoch S were refused for the whole epoch. Current rule: both keys are accepted.
	S := e1 + E
	ch = synthChain(old, algoSpecs(0, types.AlgoRandomX, 1, types.AlgoRandomX, 2, types.AlgoRandomX, 3))
	ch[2].HasAuxPow, ch[2].ParentHeight, ch[2].ParentSeed = true, int64(e1-E+70), h32("real-key-prev")
	ch[4].HasAuxPow, ch[4].ParentHeight, ch[4].ParentSeed = true, int64(S-605), h32("real-key-e1")
	squat := hdrAt(timeOf(S - 600))
	if err := CheckAuxContextual(squat, BuildMoneroAuxPow(h32("v"), h32("squatter"), S+65, uint64(squat.Time), 0, "XMR"), ch[5], old); err != nil {
		t.Fatalf("B, old rule accepted the squatting block before: %v", err)
	}
	ch[6].HasAuxPow, ch[6].ParentHeight, ch[6].ParentSeed = true, int64(S+65), h32("squatter")
	tip = ch[len(ch)-1]
	later := hdrAt(timeOf(S + 65 + 100))
	honest := BuildMoneroAuxPow(h32("v"), h32("real-key-S"), S+65+100, uint64(later.Time), 0, "XMR")
	if err := CheckAuxContextual(later, honest, tip, old); !errors.Is(err, ErrAuxRandomXEpoch) {
		t.Fatalf("B, old rule: %v", err)
	}
	if err := CheckAuxContextual(later, honest, tip, cur); err != nil {
		t.Fatalf("B, current rule: %v", err)
	}
	// the previous epoch's real key keeps working too, and so does any epoch (the lane cannot be pinned)
	for _, ph := range []uint64{S - 10, e1 - 5*E, S + 7*E, 40000000} {
		if err := CheckAuxContextual(later, BuildMoneroAuxPow(h32("v"), h32("any"), ph, uint64(later.Time), 0, "XMR"), tip, cur); err != nil {
			t.Fatalf("current rule, parent height %d: %v", ph, err)
		}
	}

	// The parent time window is still consensus, and the activation height is the block's own height.
	for _, d := range []int64{3 * 3600, -3 * 3600} {
		far := BuildMoneroAuxPow(h32("v"), h32("real-key-S"), S+65+100, uint64(int64(later.Time)+d), 0, "XMR")
		if err := CheckAuxContextual(later, far, tip, cur); !errors.Is(err, ErrAuxParentTime) {
			t.Fatalf("time window %d: %v", d, err)
		}
	}
	gated := paramsWith(0x207fffff, firstN(8)...)
	gated.RandomXFreeKeyHeight = tip.Height + 2
	if err := CheckAuxContextual(later, honest, tip, gated); !errors.Is(err, ErrAuxRandomXEpoch) {
		t.Fatalf("one block before the activation height: %v", err)
	}
	gated.RandomXFreeKeyHeight = tip.Height + 1
	if err := CheckAuxContextual(later, honest, tip, gated); err != nil {
		t.Fatalf("at the activation height: %v", err)
	}
}

// mineMoneroAux grinds the synthetic Monero parent nonce until RandomX meets target (regtest limits: ~2 tries).
func mineMoneroAux(t *testing.T, vh *types.Header, p *Params, seed types.Hash, parentHeight uint64) *types.AuxPow {
	t.Helper()
	target, err := TargetFromBits(vh.Bits)
	if err != nil {
		t.Fatal(err)
	}
	a := BuildMoneroAuxPow(vh.Hash(), seed, parentHeight, uint64(vh.Time), 0, "XMR")
	ids := p.AuxIDs()
	a.ChainIndex = 0
	for n := uint32(0); n < 64; n++ {
		SetMoneroNonce(a, n)
		h, err := MoneroPowHash(a)
		if err != nil {
			t.Fatal(err)
		}
		if randomx.MeetsTarget(h, target) {
			if err := (moneroParent{}).CheckLink(types.AlgoRandomX, a, vh.Hash(), ids); err != nil {
				t.Fatal(err)
			}
			return a
		}
	}
	t.Fatal("no randomx solution in 64 tries")
	return nil
}

// End to end: randomx blocks merged-mined from synthetic Monero parents go through the full validation path
// (sanity, contextual seed-epoch rule, header acceptance with the real RandomX PoW, connect).
func TestRandomXMergedMinedBlocksEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("RandomX light cache (256 MiB)")
	}
	m := newTestMiner(t)
	prev := m.c.Genesis()
	seed := h32("regtest-seed-1")
	for i, ph := range []uint64{3000000, 3000001} {
		b := m.nextBlock(prev, types.AlgoSHA256D, false)
		b.Header.SetAlgo(types.AlgoRandomX)
		b.Header.Version |= types.VersionAuxPow
		b.Header.Bits = NextBits(prev, types.AlgoRandomX, m.p)
		b.Txs[0] = CreateCoinbaseWithDevFund(prev.Height+1, BlockReward(prev, types.AlgoRandomX, m.p), 0,
			P2PKHScript(Hash160([]byte("miner"))), []byte("/rx/"), m.p)
		b.Header.MerkleRoot = b.TxMerkleRoot()
		b.Header.Nonce = 0
		b.AuxPow = mineMoneroAux(t, &b.Header, m.p, seed, ph)
		idx, _, _, err := m.add(b)
		if err != nil {
			t.Fatalf("randomx block %d: %v", i, err)
		}
		if idx.ParentSeed != seed || idx.ParentHeight != int64(ph) {
			t.Fatalf("parent record %x %d", idx.ParentSeed, idx.ParentHeight)
		}
		prev = idx
	}
	// A parent outside the time window is refused before any RandomX work (the node accepts headers first:
	// node/chain runs AcceptHeader before CheckBlockSanity).
	b := m.nextBlock(prev, types.AlgoSHA256D, false)
	b.Header.SetAlgo(types.AlgoRandomX)
	b.Header.Version |= types.VersionAuxPow
	b.Header.Bits = NextBits(prev, types.AlgoRandomX, m.p)
	b.Header.Nonce = 0
	b.AuxPow = BuildMoneroAuxPow(b.Header.Hash(), h32("other-key"), 3000002, uint64(b.Header.Time)+3*3600, 0, "XMR")
	builds := randomx.CacheBuilds()
	if _, err := m.c.AcceptHeader(b.Header, b.AuxPow, farFuture); !errors.Is(err, ErrAuxParentTime) {
		t.Fatalf("parent 3 h ahead: %v", err)
	}
	if randomx.CacheBuilds() != builds {
		t.Fatal("cache built for a header refused by a cheap rule")
	}
	// Another seed key in the same epoch is a valid block (the key is free): mined and connected like the others.
	other := h32("regtest-seed-2")
	b.AuxPow = mineMoneroAux(t, &b.Header, m.p, other, 3000002)
	idx, _, _, err := m.add(b)
	if err != nil {
		t.Fatalf("randomx block with another key in the same epoch: %v", err)
	}
	if idx.ParentSeed != other {
		t.Fatalf("parent record %x", idx.ParentSeed)
	}
}
