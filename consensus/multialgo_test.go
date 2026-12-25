package consensus

import (
	"encoding/hex"
	"errors"
	"math/big"
	"math/rand"
	"strings"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

// paramsWith returns regtest params with exactly the given algos enabled from genesis and every powLimit = bits.
func paramsWith(bits uint32, algos ...int) *Params {
	p := RegTestParams()
	p.setPowLimits(sameBits(bits))
	p.setActivation(types.MaskOf(algos...))
	return p
}

func firstN(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

func TestEnabledAlgosPerNetwork(t *testing.T) {
	m, tn, rt := MainNetParams(), TestNetParams(), RegTestParams()
	// Launch sets (a change here is a consensus change: mainnet must match every released node).
	if got := strings.Join(m.EnabledAlgos(1).Names(), ","); got != "sha256d,scrypt,kawpow,x11,groestl" {
		t.Fatalf("mainnet launch algos %s", got)
	}
	if tn.EnabledAlgos(1) != types.MaskOf(firstN(8)...) || rt.EnabledAlgos(1) != types.AllAlgos {
		t.Fatal("testnet3 launched with the first eight algos, regtest enables every algo")
	}
	// testnet3: the 2026-12-16 algos activate at TestNetNewAlgosHeight (the chain mined before stays valid).
	if tn.EnabledAlgos(TestNetNewAlgosHeight-1) != types.MaskOf(firstN(8)...) || tn.EnabledAlgos(TestNetNewAlgosHeight) != types.AllAlgos ||
		TestNetNewAlgosHeight <= 162 {
		t.Fatal("testnet3 activation height of the new algos")
	}
	for _, a := range newAlgos2026.List() {
		if m.AlgoEverEnabled(a) {
			t.Fatalf("mainnet: %s must stay disabled at launch", types.AlgoName(a))
		}
	}
	for _, p := range []*Params{m, tn, rt} {
		if !p.AlgoEnabled(types.AlgoSHA256D, 0) {
			t.Fatalf("%s: genesis algo sha256d must be enabled at height 0", p.Name)
		}
		for a := 0; a < types.NumAlgos; a++ {
			if p != tn && p.AlgoEnabled(a, 1) != p.AlgoEverEnabled(a) {
				t.Fatalf("%s: algo %d activation is not from genesis", p.Name, a)
			}
		}
		if p.AlgoEnabled(-1, 1) || p.AlgoEnabled(types.NumAlgos, 1) {
			t.Fatal("invalid ids")
		}
		if p.TargetSpacingAlgo(1) != p.TargetSpacing*int64(p.NumEnabled(1)) {
			t.Fatal("Ta = T * n_enabled")
		}
	}
	// Formats not implemented yet must never be enabled anywhere.
	for _, p := range []*Params{m, tn, rt} {
		for a := 0; a < types.NumAlgos; a++ {
			if !p.AlgoEverEnabled(a) {
				continue
			}
			if f := types.AlgoParentFormat(a); f != types.ParentBitcoin80 && f != types.ParentKawPow {
				if _, err := ParentVerifierFor(a); err != nil {
					t.Fatalf("%s: %s enabled without a parent verifier", p.Name, types.AlgoName(a))
				}
			}
		}
	}
	if paramsWith(0x207fffff).TargetSpacingAlgo(1) != 60 {
		t.Fatal("no enabled algo: Ta falls back to T")
	}
	if all := paramsWith(0x207fffff, firstN(8)...); all.TargetSpacingAlgo(1) != 480 {
		t.Fatalf("8 algos: Ta %d want 480", all.TargetSpacingAlgo(1))
	}
}

func TestAlgoActivationHeight(t *testing.T) {
	p := RegTestParams()
	p.setActivation(mask3)
	p.AlgoActivation[types.AlgoX11] = 5
	if p.AlgoEnabled(types.AlgoX11, 4) || !p.AlgoEnabled(types.AlgoX11, 5) || !p.AlgoEverEnabled(types.AlgoX11) {
		t.Fatal("activation height")
	}
	if p.NumEnabled(4) != 3 || p.NumEnabled(5) != 4 || p.TargetSpacingAlgo(4) != 180 || p.TargetSpacingAlgo(5) != 240 {
		t.Fatal("n and Ta follow the activation height")
	}
	ch := synthChain(p, algoSpecs(0, 1, 2)) // tip height 3: next block is height 4
	tip := ch[len(ch)-1]
	h := types.Header{PrevBlock: tip.Hash, Time: tip.Header.Time + 60, Bits: NextBits(tip, types.AlgoX11, p)}
	h.SetAlgo(types.AlgoX11)
	if err := CheckHeaderContextual(&h, tip, p, farFuture); !errors.Is(err, ErrAlgoDisabled) {
		t.Fatalf("x11 before activation: %v", err)
	}
	ch = synthChain(p, algoSpecs(0, 1, 2, 0)) // next block is height 5
	tip = ch[len(ch)-1]
	h = types.Header{PrevBlock: tip.Hash, Time: tip.Header.Time + 60, Bits: NextBits(tip, types.AlgoX11, p)}
	h.SetAlgo(types.AlgoX11)
	if err := CheckHeaderContextual(&h, tip, p, farFuture); err != nil {
		t.Fatalf("x11 at activation: %v", err)
	}
	// Weight: n grows from 3 to 4 at the activation height.
	w4 := BlockWeight(ch[3], &types.Header{Bits: p.PowLimitBits[0]}, p)
	w5 := BlockWeight(ch[4], &types.Header{Bits: p.PowLimitBits[0]}, p)
	if w4.Cmp(Work(p.PowLimitBits[0])) != 0 || w5.Cmp(Work(p.PowLimitBits[0])) != 0 {
		t.Fatal("equal limits: weight = work whatever n")
	}
}

// mask5 is the algo set of networks without the equihash/randomx parents enabled.
var mask5 = types.MaskOf(types.AlgoSHA256D, types.AlgoScrypt, types.AlgoKawPow, types.AlgoX11, types.AlgoGroestl)

func TestDisabledAlgoRejected(t *testing.T) {
	m := newTestMiner(t)
	m.p.setActivation(mask5)
	g := m.c.Genesis()
	for _, a := range []int{types.AlgoEquihash200, types.AlgoEquihash144, types.AlgoRandomX} {
		h := types.Header{Version: 1, PrevBlock: g.Hash, Time: g.Header.Time + 60, Bits: m.p.PowLimitBits[a]}
		h.SetAlgo(a)
		if _, err := m.c.AcceptHeader(h, nil, farFuture); !errors.Is(err, ErrAlgoDisabled) {
			t.Fatalf("%s: %v", types.AlgoName(a), err)
		}
		if err := CheckHeaderPow(&h, nil, m.p); !errors.Is(err, ErrAlgoDisabled) {
			t.Fatalf("%s pow: %v", types.AlgoName(a), err)
		}
		if BlockReward(g, a, m.p) != 0 {
			t.Fatal("disabled algo must earn nothing")
		}
	}
	// Enabled bitcoin80 algos mine through the full validation path, direct and merged.
	for _, a := range []int{types.AlgoX11, types.AlgoGroestl} {
		for _, aux := range []bool{false, true} {
			b := m.nextBlock(m.c.Tip(), a, aux)
			if _, _, _, err := m.add(b); err != nil {
				t.Fatalf("%s aux=%v: %v", types.AlgoName(a), aux, err)
			}
		}
	}
}

func TestIntRootExactHighN(t *testing.T) {
	r := rand.New(rand.NewSource(8))
	for n := 1; n <= 8; n++ {
		nb := big.NewInt(int64(n))
		for i := 0; i < 200; i++ {
			b := make([]byte, 1+r.Intn(260)) // up to 8 works of 256 bits
			r.Read(b)
			x := new(big.Int).SetBytes(b)
			root := IntRoot(x, n)
			lo := new(big.Int).Exp(root, nb, nil)
			hi := new(big.Int).Exp(new(big.Int).Add(root, bigOne), nb, nil)
			if lo.Cmp(x) > 0 || hi.Cmp(x) <= 0 {
				t.Fatalf("root%d(%x)=%x", n, x, root)
			}
		}
		// Perfect powers are exact.
		v := big.NewInt(123456789)
		if IntRoot(new(big.Int).Exp(v, nb, nil), n).Cmp(v) != 0 {
			t.Fatalf("root%d of a perfect power", n)
		}
	}
}

func TestWeightNthRoot(t *testing.T) {
	const B = 0x1d00ffff
	for n := 3; n <= 8; n++ {
		p := paramsWith(B, firstN(n)...)
		easy := types.Header{Bits: B}
		// 2^n times harder than the others -> exactly 2x the weight (up to target rounding).
		hard := types.Header{Bits: BigToCompact(new(big.Int).Rsh(CompactToBig(B), uint(n)))}
		we, wh := BlockWeight(nil, &easy, p), BlockWeight(nil, &hard, p)
		if we.Cmp(Work(B)) != 0 {
			t.Fatalf("n=%d equal difficulties: weight %v != work %v", n, we, Work(B))
		}
		if r, _ := new(big.Rat).SetFrac(wh, we).Float64(); r < 1.99 || r > 2.01 {
			t.Fatalf("n=%d: 2^n work -> %f weight", n, r)
		}
		prod := new(big.Int).Set(Work(hard.Bits))
		for i := 1; i < n; i++ {
			prod.Mul(prod, Work(B))
		}
		if wh.Cmp(IntRoot(prod, n)) != 0 {
			t.Fatalf("n=%d: not the exact floor n-th root", n)
		}
		// Disabled algos are excluded: their (wild) powLimits do not change the weight.
		q := paramsWith(B, firstN(n)...)
		for a := n; a < types.NumAlgos; a++ {
			q.PowLimitBits[a], q.PowLimit[a] = 0x207fffff, CompactToBig(0x207fffff)
		}
		if BlockWeight(nil, &hard, q).Cmp(wh) != 0 {
			t.Fatalf("n=%d: disabled algos changed the weight", n)
		}
	}
}

// Enabled algos without blocks count at their powLimit: a single algo cannot dominate the weight, and every valid
// block at a given position weighs the same whichever enabled algo mined it.
func TestWeightUnminedAlgosAndDomination(t *testing.T) {
	p := paramsWith(0x1e0fffff, firstN(8)...)
	g := synthChain(p, nil)[0]
	base := BlockWeight(g, &types.Header{Bits: p.PowLimitBits[0]}, p)
	// sha256d 2^40 times harder than its floor while the 7 other algos never produced a block: x 2^5, not 2^40.
	hard := types.Header{Bits: BigToCompact(new(big.Int).Rsh(p.PowLimit[0], 40))}
	r, _ := new(big.Rat).SetFrac(BlockWeight(g, &hard, p), base).Float64()
	if r < 31.5 || r > 32.5 {
		t.Fatalf("2^40 work -> x%f weight, want x32", r)
	}
	// Build a chain where sha256d left the floor (LWMA on 46 fast sha256d blocks), then compare blocks of each algo
	// at their required bits: all weigh the same.
	tip := g
	for i := 0; i < 60; i++ { // fast sha256d blocks at their LWMA bits
		h := types.Header{PrevBlock: tip.Hash, Time: tip.Header.Time + 1, Bits: NextBits(tip, 0, p), Nonce: uint32(i)}
		tip = NewBlockIndex(h, tip)
	}
	if NextBits(tip, 0, p) == p.PowLimitBits[0] {
		t.Fatal("setup: sha256d should be above its floor")
	}
	var ref *big.Int
	for _, a := range p.EnabledAlgos(tip.Height + 1).List() {
		h := types.Header{Bits: NextBits(tip, a, p)}
		h.SetAlgo(a)
		w := BlockWeight(tip, &h, p)
		if ref == nil {
			ref = w
		} else if w.Cmp(ref) != 0 {
			t.Fatalf("algo %s weight %v != %v", types.AlgoName(a), w, ref)
		}
	}
	// Excluding unmined algos (the rejected alternative) would let the sha256d block weigh its full work.
	if ref.Cmp(Work(NextBits(tip, 0, p))) >= 0 {
		t.Fatal("unmined algos must dampen a single algo's work")
	}
}

func TestBalancing8Algos(t *testing.T) {
	all := types.MaskOf(firstN(8)...)
	base := int64(10 * CoinUnit)
	var even [types.NumAlgos]int64
	for _, a := range all.List() {
		even[a] = 45
	}
	for _, a := range all.List() {
		if got := BalancedReward(base, a, even, 360, all); got != base {
			t.Fatalf("even 8-way window: algo %d reward %d", a, got)
		}
	}
	// t_a = 1/8: an algo with no block in the window earns the x2 clamp, a dominant one x0.5.
	var dom [types.NumAlgos]int64
	dom[0] = 360
	m, _ := BalanceMultipliers(dom, 360, all)
	if m[0].Cmp(ratHalf) != 0 || m[7].Cmp(ratTwo) != 0 {
		t.Fatalf("clamps: %v %v", m[0], m[7])
	}
	// m_a = den / (k*(c+1)) unclamped: counts 60 of 360 for algo 3 -> 368/(8*61).
	var c [types.NumAlgos]int64
	c[3], c[0] = 60, 300
	m, _ = BalanceMultipliers(c, 360, all)
	if m[3].Cmp(big.NewRat(368, 8*61)) != 0 {
		t.Fatalf("m_x11 %v", m[3])
	}
	// Emission preserved in expectation with 8 algos and with partial enabled sets.
	r := rand.New(rand.NewSource(9))
	for _, set := range []types.AlgoMask{all, mask3, types.MaskOf(0, 1, 2, 3, 4), types.MaskOf(0, 7)} {
		algos := set.List()
		for i := 0; i < 500; i++ {
			n := int64(r.Intn(361))
			var cnt [types.NumAlgos]int64
			rem := n
			for j, a := range algos {
				if j == len(algos)-1 {
					cnt[a] = rem
				} else {
					cnt[a] = int64(r.Intn(int(rem + 1)))
					rem -= cnt[a]
				}
			}
			_, obs := BalanceMultipliers(cnt, n, set)
			sum := new(big.Rat)
			for _, a := range algos {
				rw := BalancedReward(base, a, cnt, n, set)
				if rw < base/4 || rw > base*4 {
					t.Fatalf("reward %d out of range", rw)
				}
				sum.Add(sum, new(big.Rat).Mul(obs[a], big.NewRat(rw, 1)))
			}
			if sum.Cmp(big.NewRat(base, 1)) > 0 || sum.Cmp(big.NewRat(base-1, 1)) <= 0 {
				f, _ := sum.Float64()
				t.Fatalf("set %v counts %v: expected emission %f", algos, cnt, f)
			}
			for a := 0; a < types.NumAlgos; a++ {
				if !set.Has(a) && BalancedReward(base, a, cnt, n, set) != 0 {
					t.Fatal("disabled algo paid")
				}
			}
		}
	}
}

func TestMaxConsecutiveNeedsTwoAlgos(t *testing.T) {
	p := paramsWith(0x207fffff, types.AlgoSHA256D)
	ch := synthChain(p, algoSpecs(0, 0, 0, 0, 0, 0, 0, 0))
	tip := ch[len(ch)-1]
	h := types.Header{PrevBlock: tip.Hash, Time: tip.Header.Time + 60, Bits: NextBits(tip, 0, p)}
	if err := CheckHeaderContextual(&h, tip, p, farFuture); err != nil {
		t.Fatalf("single enabled algo must not hit MaxConsecutive: %v", err)
	}
	q := paramsWith(0x207fffff, 0, 1)
	ch2 := synthChain(q, algoSpecs(0, 0, 0, 0, 0, 0))
	h2 := types.Header{PrevBlock: ch2[6].Hash, Time: ch2[6].Header.Time + 60, Bits: NextBits(ch2[6], 0, q)}
	if err := CheckHeaderContextual(&h2, ch2[6], q, farFuture); !errors.Is(err, ErrMaxConsecutive) {
		t.Fatalf("two algos: %v", err)
	}
}

func TestFinalityEightAlgoFamilies(t *testing.T) {
	p := paramsWith(0x207fffff, firstN(8)...)
	X, G, E2, E1, R := types.AlgoX11, types.AlgoGroestl, types.AlgoEquihash200, types.AlgoEquihash144, types.AlgoRandomX
	for _, tc := range []struct {
		name  string
		algos []int
		final bool
	}{
		{"x11+equihash200 are ASIC only", []int{X, E2, X, E2, X, E2, X, E2, X, E2, X}, false},
		{"groestl+equihash144 are GPU only", []int{G, E1, G, E1, G, E1, G, E1, G, E1, G}, false},
		{"2 CPU + 2 GPU", []int{R, G, R, E1, X, X, X, E2, X, E2, X}, true},
		{"2 CPU + 2 ASIC", []int{R, X, R, E2, R, R, R, R, R, R, R}, true},
		{"1 CPU block only besides ASIC", []int{R, X, X, E2, E2, X, E2, X, E2, X, E2}, false},
		{"one block per family", []int{R, X, G, R, R, R, R, R, R, R, R}, false},
	} {
		ch := synthChain(p, algoSpecs(tc.algos...))
		tip := ch[len(ch)-1]
		got := IsFinal(ch[0], tip, p)
		if got != bruteFinal(ch[0], tip, p) {
			t.Fatalf("%s: disagrees with the definition", tc.name)
		}
		if got != tc.final {
			t.Fatalf("%s: IsFinal=%v want %v", tc.name, got, tc.final)
		}
	}
}

// ---- real parent blocks (bitcoin80 format: x11 = Dash, groestl = Groestlcoin)

func mustHexT(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func displayHashes(t *testing.T, ss ...string) []types.Hash {
	var out []types.Hash
	for _, s := range ss {
		h, err := types.HashFromString(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, h)
	}
	return out
}

// Groestlcoin mainnet block 5000000 (Mining-Dutch): its coinbase carries a real merged-mining commitment with an
// empty aux tree (root 0, merkle size 1, nonce 0), so the whole AuxPoW check passes for a Veinium block hash 0
// with the parent's real Groestl PoW, its real merkle tree (single-SHA256 txids) and our chain id.
var grs5000000 = struct {
	header, coinbase, hash string
	txids                  []string
}{
	header: "00000020218c00066ef83dd531519469bc50f9cc55d7aceec6b4a6c64e0c0000000000008f393d274038f33854d97a2c5d801c5b2591699cfca1e2d1b97d4e39b2e5d623cd9aed65705e1b1a5c5e6159",
	// non-witness serialization (the txid preimage)
	coinbase: "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff5303404b4c04cd9aed6508fabe6d6d00000000000000000000000000000000000000000000000000000000000000000100000000000000037a1cfd750000005c02122f4d696e696e672d44757463682f2d31303300000000021398cd1d000000001976a914e56ab7c25f8c8407b680366569840096512f500988ac0000000000000000266a24aa21a9edf489d67b6b239fb44100c04951be5f4569f64ec42d8e04cb5ddb7f56720e49be00000000",
	hash:     "00000000000001045f5cab0cbbf61af50bd8eeb383d8a4dbd7772951c93f175e",
	txids:    []string{"465901e11ea80edb3d59438feac7b606eee3e6f029ade4ad05f172aa0fd074d0", "d62a1eff915eb0d270ff1acc0e647ac98e14c99bcd9d46c4b409338c962e0735"},
}

// Dash mainnet block 2380000 (Mining-Dutch, merged-mined): DIP2 CbTx coinbase (version 3, type 5, extra payload)
// committing to a real aux tree of size 8.
var dash2380000 = struct {
	header, coinbase, hash string
	txids                  []string
}{
	header:   "00000020f420dee8c0aceabc77b50b341d1d8c842424941a63c8c6901200000000000000a7e1efb5c3c4b14eb2fb42cc5bfdc0325a7dd85c50ac34a757e0f3025797df0f753a2a697a6924195813f61d",
	coinbase: "03000500010000000000000000000000000000000000000000000000000000000000000000ffffffff5303e0502404753a2a6908fabe6d6d9a7c26ac16a4cdf2df5fb899972a6fc93a2ae77936c7376dded677d580ed5c4b0800000000000000023c476454c20000af02122f4d696e696e672d44757463682f2d31303400000000049f58a302000000001976a914c762a134542453faef37eb2b9ef3dceeb462926688acbbb2f70200000000016a79088d04000000001976a914897c151a6aa235b7880fb7d34dacaca178ca039588aca64e6500000000001976a914833cb9ad964555c78050ae92b685de5c32200fc988ac00000000af0300e0502400a2540459d263d0a4a07c1382dbeaa36c98e968aa6b297a732cddb1c98b0ee2bc8a735e6aadae775fbf18d52077d33daf64dad2c2988253616fab9c51416b91f500aeb7a9946e363cc88ce1ca469ee7628dececc81c7123b037284fefd044e656b30009d4187f2b1dfa65acaafdcc3dab411856183757356866cab493a53bf1519b3f454d116f656e5037c95f9abcb9d5631389b032aa5ae58ba09f9216827c69bec0a45025d4010000",
	hash:     "00000000000000142874b6314fb3129cf0db2227ecff298d4461a7b5a4d2b2c7",
	txids: []string{"a5aae74ea33d92ee17ce1e246b4ee9c0704f4c47e5bde4227fa2b4e508746304", "7482df587eed7a6848f9188681dfd32db615531b3465b80c52f9cdcd6de968ef",
		"c8fa9c7b4dbe8bbd8e07d4a16029b836f9bbb3926346205424bd7fd6c3e93834", "844c0fd327ce75e03f73d41e4ad81e53590c4569ad329f541b4ae514644891ed",
		"a9afa5d621d123998fd9cd16e4780799e45905e59f272dbaeb7f7d290d1cd8bf", "302be318d915c7d74c62d589a0aca60a3547ba9509f973ea563ed82f87349c24",
		"22861ea1bacc0f882a0d304286bae9b88bc27d0b557dd76d4354e1b08f09898e", "2f98b2d841acae4e81fa273e81c86a431ee569764396c8a1a756d707f8a7f692",
		"343428e0be57c0daca62834a9c4d11a4b7d1c5b357f171797583eb0bbd49bee6", "7e3c24d61323a1626c35480d695e64c961bddb95ae59004a5bc358752a490f2a",
		"a3d34c5cd6d7c6b6858fb37ade3a76a2cef3633aefe1ee967f34a9551423e72e", "e95bd5bb70250b79f88cb9d4a20df331f4a0898ec2ec895cc133d1fa2c98da32",
		"3b38b8e8ffe13afa9ab3117a6bec44586238bad76500757f4d44e3f108a66b77", "6283b12e41c873a0eac289aaac09aa9c72697a109ef0f7a173130a1f9cb3de94",
		"b8dead8be4b9932b394958e261d04e10b929113e9e94980892c767d6456c78be", "7b4d16af0e7ce13e4294af95b105c0fad38dfe5309bedfa484bd7fc2a57567b7",
		"f5ca2cbdd079e2b5f18f8a8ff1d28d880e8e232b81b96cf2890a977e492a68c3", "62793ad8bef3ff5e25b206a8b1dd9fff2065febc1bf9e16bce0b42dd165cceea",
		"65f2484327600e265fc11842fdeabdfe67de2b94c5c66fe5c19e36d7652fea1a"},
}

func realAux(t *testing.T, header, coinbase string, txids []string) *types.AuxPow {
	t.Helper()
	ids := displayHashes(t, txids...)
	return &types.AuxPow{ParentCoinbase: mustHexT(t, coinbase), CoinbaseBranch: types.MerkleBranch(ids, 0),
		ParentHeader: mustHexT(t, header), ChainBranch: []types.Hash{}, ParentChainTag: tag("REAL")}
}

func withRealPow(t *testing.T) {
	powVerify = realPowVerify
	t.Cleanup(func() { powVerify = testPowVerify })
}

func TestRealGroestlcoinParentFullAuxPow(t *testing.T) {
	withRealPow(t)
	aux := realAux(t, grs5000000.header, grs5000000.coinbase, grs5000000.txids)
	if ParentTxLeaf(types.AlgoGroestl, aux.ParentCoinbase) != displayHashes(t, grs5000000.txids[0])[0] {
		t.Fatal("groestl txid = single SHA-256")
	}
	ph, _ := types.HeaderFromBytes(aux.ParentHeader)
	target := CompactToBig(ph.Bits)
	aux.ChainIndex = ExpectedChainIndex(0, VeinChainID, 1)
	if err := checkAuxPow(types.Hash{}, types.AlgoGroestl, target, aux, AuxIDs{ChainID: VeinChainID}); err != nil {
		t.Fatalf("real GRS parent: %v", err)
	}
	hash, prev, height := ParentInfo(aux, types.AlgoGroestl)
	if hash.String() != grs5000000.hash || prev != ph.PrevBlock || height != 5000000 {
		t.Fatalf("registry info %s %d", hash, height)
	}
	// Same bytes under another bitcoin80 algo fail: sha256d txid leaf (merkle) / x11 pow.
	if err := checkAuxPow(types.Hash{}, types.AlgoSHA256D, target, aux, AuxIDs{ChainID: VeinChainID}); !errors.Is(err, ErrAuxParentMerkle) {
		t.Fatalf("sha256d leaf: %v", err)
	}
	// Harder Veinium target than the parent's hash: high hash.
	if err := checkAuxPow(types.Hash{}, types.AlgoGroestl, big.NewInt(1), aux, AuxIDs{ChainID: VeinChainID}); !errors.Is(err, ErrAuxParentPow) {
		t.Fatalf("hard target: %v", err)
	}
	// Another Veinium block hash is not committed.
	if err := checkAuxPow(h32("x"), types.AlgoGroestl, target, aux, AuxIDs{ChainID: VeinChainID}); !errors.Is(err, ErrAuxRootMismatch) {
		t.Fatalf("other block: %v", err)
	}
	// Tampered parent header nonce: pow fails.
	bad := *aux
	bad.ParentHeader = append([]byte(nil), aux.ParentHeader...)
	bad.ParentHeader[79] ^= 1
	if err := checkAuxPow(types.Hash{}, types.AlgoGroestl, target, &bad, AuxIDs{ChainID: VeinChainID}); !errors.Is(err, ErrAuxParentPow) {
		t.Fatalf("tampered nonce: %v", err)
	}
}

func TestRealDashParentLinkAndPow(t *testing.T) {
	withRealPow(t)
	aux := realAux(t, dash2380000.header, dash2380000.coinbase, dash2380000.txids)
	if types.DoubleSHA256(aux.ParentCoinbase).String() != dash2380000.txids[0] {
		t.Fatal("dash coinbase txid")
	}
	// The committed aux root (display order right after the magic) and size 8 / nonce 0.
	script, err := parseParentCoinbase(aux.ParentCoinbase)
	if err != nil {
		t.Fatalf("DIP2 coinbase: %v", err)
	}
	var root types.Hash
	i := indexOf(script, MergedMiningMagic)
	for k := 0; k < 32; k++ {
		root[k] = script[i+4+31-k]
	}
	size, nonce, err := findCommitment(script, root)
	if err != nil || size != 8 || nonce != 0 {
		t.Fatalf("commitment: size %d nonce %d err %v", size, nonce, err)
	}
	// The coinbase -> merkle root link holds; only the (unknown) Veinium leaf of the size-8 aux tree is missing.
	if err := (bitcoin80Parent{}).CheckLink(types.AlgoX11, aux, h32("x"), AuxIDs{ChainID: VeinChainID}); !errors.Is(err, ErrAuxRootMismatch) {
		t.Fatalf("link: %v", err)
	}
	ph, _ := types.HeaderFromBytes(aux.ParentHeader)
	if err := (bitcoin80Parent{}).CheckPow(types.AlgoX11, aux, CompactToBig(ph.Bits)); err != nil {
		t.Fatalf("x11 pow: %v", err)
	}
	if err := (bitcoin80Parent{}).CheckPow(types.AlgoGroestl, aux, CompactToBig(ph.Bits)); !errors.Is(err, ErrAuxParentPow) {
		t.Fatalf("groestl pow on a dash header: %v", err)
	}
	hash, _, height := ParentInfo(aux, types.AlgoX11)
	if hash.String() != dash2380000.hash || height != 2380000 {
		t.Fatalf("registry info %s %d", hash, height)
	}
	// DIP2 payload must end the data exactly; a plain (non-special) version may not carry a payload.
	if _, err := parseParentCoinbase(append(append([]byte(nil), aux.ParentCoinbase...), 0)); !errors.Is(err, ErrAuxCoinbase) {
		t.Fatal("trailing byte after the DIP2 payload")
	}
	plain := append([]byte(nil), aux.ParentCoinbase...)
	plain[2], plain[3] = 0, 0 // version 3, no type
	if _, err := parseParentCoinbase(plain); !errors.Is(err, ErrAuxCoinbase) {
		t.Fatal("payload without a DIP2 type")
	}
}

func indexOf(b, sub []byte) int {
	for i := 0; i+len(sub) <= len(b); i++ {
		if string(b[i:i+len(sub)]) == string(sub) {
			return i
		}
	}
	return -1
}

func TestNewParentFormatsRejectEmptyProofs(t *testing.T) {
	ids := AuxIDs{ChainID: VeinChainID}
	for _, a := range []int{types.AlgoEquihash200, types.AlgoEquihash144, types.AlgoRandomX} {
		v, err := ParentVerifierFor(a)
		if err != nil || v.Format() != types.AlgoParentFormat(a) {
			t.Fatalf("%s: verifier %v", types.AlgoName(a), err)
		}
		err = checkAuxPow(types.Hash{}, a, big.NewInt(1), &types.AuxPow{}, ids)
		if !errors.Is(err, ErrAuxParentHeader) && !errors.Is(err, ErrAuxZcashParent) {
			t.Fatalf("%s: %v", types.AlgoName(a), err)
		}
	}
	if _, err := ParentVerifierFor(types.NumAlgos); !errors.Is(err, ErrBadAlgo) {
		t.Fatal("unknown algo")
	}
}
