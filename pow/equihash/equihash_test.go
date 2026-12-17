package equihash

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// Fixture sources (see testdata/*.json "source" fields):
//   - testdata/librustzcash_vectors.json: zcash/librustzcash @ 7eab1015eacc0be69afa45f3abbb6063ec79b42a,
//     components/equihash/src/test_vectors/{valid.rs, invalid.rs, zcash.rs} (the official vectors of the
//     Rust verifier zcashd links; they supersede zcash/src/gtest/test_equihash.cpp). Converted, values unchanged.
//   - testdata/blocks.json: real mainnet blocks, each with its URL and height:
//     Zcash 100067, 200223 (v1 coinbase), 200891 (v1 coinbase + v2 Sprout JoinSplit tx), 400073 (v3),
//     1000000 (v4), 2500229 / 2500253 (v5 Sapling txs) / 2500293 (v5 Orchard tx) / 3000000 (v4 coinbases
//     after NU5), 3683303 / 3683330 / 3683586 (v5 coinbase; 3683303 has a v6 Ironwood tx), 3683512 (v6
//     coinbase, v6 Sapling + Ironwood txs) / 3683566 (v6 coinbase), all from
//     https://api.blockchair.com/zcash/raw/block/<height>;
//     Gemlink 4655001, 4655002 (explorer.gemlink.org); LitecoinZ 1238000, 1238001 (insight.litecoinz.org);
//     BitcoinZ 1891000, 1891001 (explorer.btcz.rocks, header rebuilt from the JSON fields: no raw endpoint).

type vectorFile struct {
	Valid []struct {
		N, K      int
		Input     string
		Nonce     string
		Solutions [][]uint32
	}
	Invalid []struct {
		N, K     int
		Input    string
		Nonce    string
		Solution []uint32
		Error    string
	}
	Zcash []struct {
		Name                    string
		N, K                    int
		Header, Nonce, Solution string
	}
}

type blockFixture struct {
	Coin, Pers, Source string
	Height             int
	N, K               int
	Hash, Merkleroot   string
	Txids              []string
	RawBlock           string `json:"raw_block"`
	Header             string
}

func loadJSON(t testing.TB, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func nonce32(t testing.TB, s string) (n [32]byte) {
	t.Helper()
	b := unhex(t, s)
	if len(b) != 32 {
		t.Fatalf("nonce length %d", len(b))
	}
	copy(n[:], b)
	return
}

// display renders an internal-order hash the way explorers show it (byte-reversed hex).
func display(h [32]byte) string {
	var r [32]byte
	for i := range h {
		r[i] = h[31-i]
	}
	return hex.EncodeToString(r[:])
}

func fromDisplay(t testing.TB, s string) (h [32]byte) {
	t.Helper()
	b := unhex(t, s)
	for i := range h {
		h[i] = b[31-i]
	}
	return
}

func pers8(s string) (p [8]byte) {
	copy(p[:], s)
	return
}

// BLAKE2b known answers: RFC 7693 Appendix A ("abc"), and the BLAKE2 reference KAT
// (github.com/BLAKE2/BLAKE2 testvectors/blake2b-kat.txt, unkeyed: "" and 0x00..0xff). The personalization path is
// covered by the Equihash vectors ("ZcashPoW"||n||k) and the ZIP 244 / ZIP 229 txids of the real blocks.
func TestBlake2bKnownAnswers(t *testing.T) {
	seq := make([]byte, 256)
	for i := range seq {
		seq[i] = byte(i)
	}
	for _, c := range []struct {
		in   []byte
		want string
	}{
		{[]byte("abc"), "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"},
		{nil, "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"},
	} {
		s := newBlake2b(64, nil)
		s.write(c.in)
		if got := hex.EncodeToString(s.sum(nil)); got != c.want {
			t.Fatalf("%q: %s", c.in, got)
		}
	}
	// Chunked writes across block boundaries give the same digest as one write.
	for _, l := range []int{0, 1, 127, 128, 129, 255, 256} {
		one := newBlake2b(50, personal16("ZcashPoW"))
		one.write(seq[:l])
		pieces := newBlake2b(50, personal16("ZcashPoW"))
		for off := 0; off < l; off += 37 {
			pieces.write(seq[off:min(off+37, l)])
		}
		if !bytes.Equal(one.sum(nil), pieces.sum(nil)) {
			t.Fatalf("chunked len %d", l)
		}
	}
}

func TestPersonalizationTable(t *testing.T) {
	for _, c := range []struct {
		got  [8]byte
		want string
	}{
		{PersonalZcash, "ZcashPoW"}, {PersonalHorizen, "ZcashPoW"}, {PersonalBitcoinZ, "BitcoinZ"},
		{PersonalGemlink, "sngemPoW"}, {PersonalLitecoinZ, "ZcashPoW"},
	} {
		if c.got != pers8(c.want) {
			t.Errorf("%q != %q", c.got, c.want)
		}
	}
	if SolutionSize(200, 9) != 1344 || SolutionSize(144, 5) != 100 || SolutionSize(96, 5) != 68 || SolutionSize(48, 5) != 36 {
		t.Fatal("solution sizes")
	}
	for _, nk := range [][2]int{{200, 8}, {201, 9}, {144, 2}, {0, 0}, {512, 3}} {
		if _, err := NewParams(nk[0], nk[1]); !errors.Is(err, ErrInvalidParams) {
			t.Errorf("(%d,%d) accepted", nk[0], nk[1])
		}
	}
}

func TestLibrustzcashValidVectors(t *testing.T) {
	var vf vectorFile
	loadJSON(t, "librustzcash_vectors.json", &vf)
	count := 0
	for _, v := range vf.Valid {
		for _, sol := range v.Solutions {
			enc, err := EncodeSolution(v.N, v.K, sol)
			if err != nil {
				t.Fatal(err)
			}
			dec, err := DecodeSolution(v.N, v.K, enc)
			if err != nil || len(dec) != len(sol) {
				t.Fatal("decode", err)
			}
			for i := range dec {
				if dec[i] != sol[i] {
					t.Fatalf("roundtrip index %d", i)
				}
			}
			if err := Verify(v.N, v.K, PersonalZcash, []byte(v.Input), nonce32(t, v.Nonce), enc); err != nil {
				t.Fatalf("(%d,%d) %q nonce %s: %v", v.N, v.K, v.Input, v.Nonce[:8], err)
			}
			// The same solution under another personalization must fail.
			if err := Verify(v.N, v.K, PersonalBitcoinZ, []byte(v.Input), nonce32(t, v.Nonce), enc); err == nil {
				t.Fatal("wrong personalization accepted")
			}
			count++
		}
	}
	if count < 40 {
		t.Fatalf("only %d valid solutions", count)
	}
}

func TestLibrustzcashInvalidVectors(t *testing.T) {
	var vf vectorFile
	loadJSON(t, "librustzcash_vectors.json", &vf)
	kinds := map[string]error{"Collision": ErrCollision, "OutOfOrder": ErrOutOfOrder,
		"DuplicateIdxs": ErrDuplicateIdx, "NonZeroRootHash": ErrNonZeroRoot}
	for i, v := range vf.Invalid {
		enc, err := EncodeSolution(v.N, v.K, v.Solution)
		if err != nil {
			t.Fatal(err)
		}
		want := kinds[v.Error]
		if err := Verify(v.N, v.K, PersonalZcash, []byte(v.Input), nonce32(t, v.Nonce), enc); !errors.Is(err, want) {
			t.Errorf("vector %d: got %v, want %v", i, err, want)
		}
	}
}

func TestLibrustzcashHeaderVectors(t *testing.T) {
	var vf vectorFile
	loadJSON(t, "librustzcash_vectors.json", &vf)
	for _, z := range vf.Zcash {
		hdr := unhex(t, z.Header)
		if len(hdr) != ZcashHeaderPrefixLen {
			t.Fatalf("%s: header prefix %d bytes", z.Name, len(hdr))
		}
		if err := Verify(z.N, z.K, PersonalZcash, hdr, nonce32(t, z.Nonce), unhex(t, z.Solution)); err != nil {
			t.Fatalf("%s: %v", z.Name, err)
		}
	}
}

func loadBlocks(t testing.TB) []blockFixture {
	var f struct{ Blocks []blockFixture }
	loadJSON(t, "blocks.json", &f)
	return f.Blocks
}

func TestRealBlocks(t *testing.T) {
	versions := map[string]bool{}
	for _, b := range loadBlocks(t) {
		t.Run(b.Coin+"-"+itoa(b.Height), func(t *testing.T) {
			var h *ZcashHeader
			var txs []*ZcashTx
			var err error
			if b.RawBlock != "" {
				h, txs, err = ParseZcashBlock(unhex(t, b.RawBlock))
			} else {
				h, err = ParseZcashHeader(unhex(t, b.Header))
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := display(h.Hash()); got != b.Hash {
				t.Fatalf("header hash %s, want %s", got, b.Hash)
			}
			if display(h.MerkleRoot) != b.Merkleroot {
				t.Fatal("merkle root field")
			}
			if len(h.Solution) != SolutionSize(b.N, b.K) {
				t.Fatalf("solution %d bytes", len(h.Solution))
			}
			if err := h.VerifyPoW(b.N, b.K, pers8(b.Pers)); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			for _, other := range []string{"ZcashPoW", "BitcoinZ", "sngemPoW"} {
				if other != b.Pers {
					if err := h.VerifyPoW(b.N, b.K, pers8(other)); err == nil {
						t.Fatalf("accepted with personalization %q", other)
					}
				}
			}
			if txs == nil {
				return
			}
			if len(txs) != len(b.Txids) {
				t.Fatalf("%d txs, explorer lists %d", len(txs), len(b.Txids))
			}
			ids := make([][32]byte, len(txs))
			for i, tx := range txs {
				ids[i] = tx.TxID()
				if display(ids[i]) != b.Txids[i] {
					t.Fatalf("tx %d (v%d): txid %s, want %s", i, tx.Version, display(ids[i]), b.Txids[i])
				}
				versions[b.Coin+" v"+itoa(int(tx.Version))] = true
				v := b.Coin + " v" + itoa(int(tx.Version))
				for name, n := range map[string]int{" joinsplit": tx.JoinSplits, " sapling-spend": tx.SaplingSpends,
					" sapling-output": tx.SaplingOutputs, " orchard": tx.OrchardActions, " ironwood": tx.IronwoodActions} {
					if n > 0 {
						versions[v+name] = true
					}
				}
				if tx.SaplingSpends+tx.SaplingOutputs+tx.OrchardActions+tx.IronwoodActions+tx.JoinSplits > 0 {
					t.Logf("tx %d v%d: joinsplits %d sapling spends %d outputs %d orchard %d ironwood %d", i, tx.Version,
						tx.JoinSplits, tx.SaplingSpends, tx.SaplingOutputs, tx.OrchardActions, tx.IronwoodActions)
				}
			}
			branch, root := MerkleBranch(ids, 0)
			if root != h.MerkleRoot {
				t.Fatal("merkle root from txids")
			}
			cbRaw := txs[0].Raw
			p, err := ParseZcashParent(h.Raw, cbRaw, branch)
			if err != nil {
				t.Fatal(err)
			}
			if p.HeaderHash != h.Hash() || p.CoinbaseTxID != ids[0] || !bytes.Equal(p.ScriptSig, txs[0].Inputs[0].ScriptSig) {
				t.Fatal("parent fields")
			}
			if !bytes.Equal(p.Input, h.Raw[:108]) || p.Nonce != h.Nonce || !bytes.Equal(p.Solution, h.Solution) {
				t.Fatal("equihash fields")
			}
			if err := p.VerifyPoW(b.N, b.K, pers8(b.Pers)); err != nil {
				t.Fatal(err)
			}
			t.Logf("coinbase v%d, %d txs, branch %d", txs[0].Version, len(txs), len(branch))
			// A wrong branch must not match.
			if len(branch) > 0 {
				bad := append([][32]byte(nil), branch...)
				bad[0][5] ^= 1
				if _, err := ParseZcashParent(h.Raw, cbRaw, bad); !errors.Is(err, ErrMerkleMismatch) {
					t.Fatalf("bad branch: %v", err)
				}
			}
			// A non-coinbase transaction is rejected as parent coinbase.
			if len(txs) > 1 {
				b2, _ := MerkleBranch(ids, 1)
				if _, err := ParseZcashParent(h.Raw, txs[1].Raw, b2); !errors.Is(err, ErrNotCoinbase) {
					t.Fatalf("non-coinbase: %v", err)
				}
			}
		})
	}
	// Every parse / txid path is checked against real txids: Sprout JoinSplits (v2), v5 Sapling + Orchard (ZIP 244),
	// v6 Sapling + Ironwood (ZIP 229), v4 Sapling outputs.
	for _, v := range []string{"ZEC v1", "ZEC v2 joinsplit", "ZEC v3", "ZEC v4", "ZEC v5", "ZEC v6",
		"ZEC v5 sapling-spend", "ZEC v5 sapling-output", "ZEC v5 orchard", "ZEC v6 sapling-spend",
		"ZEC v6 sapling-output", "ZEC v6 ironwood", "GLINK v4", "GLINK v4 sapling-output", "LTZ v4"} {
		if !versions[v] {
			t.Errorf("no %s transaction covered", v)
		}
	}
}

func itoa(i int) string {
	return string(appendInt(nil, i))
}

func appendInt(b []byte, i int) []byte {
	if i >= 10 {
		b = appendInt(b, i/10)
	}
	return append(b, byte('0'+i%10))
}

// realHeader returns the header of the first fixture block of the given coin.
func realHeader(t testing.TB, coin string) (*ZcashHeader, blockFixture) {
	for _, b := range loadBlocks(t) {
		if b.Coin != coin {
			continue
		}
		var h *ZcashHeader
		var err error
		if b.RawBlock != "" {
			h, _, err = ParseZcashBlock(unhex(t, b.RawBlock))
		} else {
			h, err = ParseZcashHeader(unhex(t, b.Header))
		}
		if err != nil {
			t.Fatal(err)
		}
		return h, b
	}
	t.Fatalf("no %s block", coin)
	return nil, blockFixture{}
}

func TestNegative(t *testing.T) {
	for _, coin := range []string{"ZEC", "GLINK", "BTCZ"} {
		h, b := realHeader(t, coin)
		pers := pers8(b.Pers)
		in, nonce, sol := h.EquihashInput(), h.Nonce, h.Solution
		if err := Verify(b.N, b.K, pers, in, nonce, sol); err != nil {
			t.Fatalf("%s: baseline %v", coin, err)
		}
		// Flipped bit in the solution, the input and the nonce.
		for bit := 0; bit < 8*len(sol); bit += 97 {
			s := bytes.Clone(sol)
			s[bit/8] ^= 1 << (bit % 8)
			if Verify(b.N, b.K, pers, in, nonce, s) == nil {
				t.Fatalf("%s: solution bit %d flip accepted", coin, bit)
			}
		}
		in2 := bytes.Clone(in)
		in2[100] ^= 0x10
		if Verify(b.N, b.K, pers, in2, nonce, sol) == nil {
			t.Fatalf("%s: input flip accepted", coin)
		}
		n2 := nonce
		n2[31] ^= 0x80
		if Verify(b.N, b.K, pers, in, n2, sol) == nil {
			t.Fatalf("%s: nonce flip accepted", coin)
		}
		// Wrong personalization, wrong (n,k), wrong size.
		if Verify(b.N, b.K, pers8("Wrong!!!"), in, nonce, sol) == nil {
			t.Fatalf("%s: wrong personalization accepted", coin)
		}
		if err := Verify(b.N, b.K, pers, in, nonce, sol[:len(sol)-1]); !errors.Is(err, ErrSolutionSize) {
			t.Fatalf("%s: short solution: %v", coin, err)
		}
		if err := Verify(b.N, b.K, pers, in, nonce, append(bytes.Clone(sol), 0)); !errors.Is(err, ErrSolutionSize) {
			t.Fatalf("%s: long solution: %v", coin, err)
		}
		if err := Verify(b.N+8, b.K, pers, in, nonce, sol); err == nil {
			t.Fatalf("%s: wrong n accepted", coin)
		}
		idx, err := DecodeSolution(b.N, b.K, sol)
		if err != nil {
			t.Fatal(err)
		}
		// Re-encoding the decoded indices gives back the exact solution (minimal encoding is canonical).
		if re, _ := EncodeSolution(b.N, b.K, idx); !bytes.Equal(re, sol) {
			t.Fatalf("%s: re-encoding differs", coin)
		}
		// Duplicate index: the first leaf twice collides trivially and passes the order check.
		dup := append([]uint32(nil), idx...)
		dup[1] = dup[0]
		enc, _ := EncodeSolution(b.N, b.K, dup)
		if err := Verify(b.N, b.K, pers, in, nonce, enc); !errors.Is(err, ErrDuplicateIdx) {
			t.Fatalf("%s: duplicate index: %v", coin, err)
		}
		// Whole solution duplicated into both halves: every level collides, the root is zero, only distinctness fails.
		half := append(append([]uint32(nil), idx[:len(idx)/2]...), idx[:len(idx)/2]...)
		enc, _ = EncodeSolution(b.N, b.K, half)
		if err := Verify(b.N, b.K, pers, in, nonce, enc); !errors.Is(err, ErrDuplicateIdx) {
			t.Fatalf("%s: duplicated half: %v", coin, err)
		}
		// Wrong order: swapping sibling leaves keeps the collision but breaks the ordering rule.
		sw := append([]uint32(nil), idx...)
		sw[0], sw[1] = sw[1], sw[0]
		enc, _ = EncodeSolution(b.N, b.K, sw)
		if err := Verify(b.N, b.K, pers, in, nonce, enc); !errors.Is(err, ErrOutOfOrder) {
			t.Fatalf("%s: swapped leaves: %v", coin, err)
		}
		// Swapping the two top-level halves: also out of order.
		hs := append(append([]uint32(nil), idx[len(idx)/2:]...), idx[:len(idx)/2]...)
		enc, _ = EncodeSolution(b.N, b.K, hs)
		if err := Verify(b.N, b.K, pers, in, nonce, enc); !errors.Is(err, ErrOutOfOrder) {
			t.Fatalf("%s: swapped halves: %v", coin, err)
		}
		// Changed index: collision failure.
		ch := append([]uint32(nil), idx...)
		ch[2] ^= 1
		enc, _ = EncodeSolution(b.N, b.K, ch)
		if err := Verify(b.N, b.K, pers, in, nonce, enc); !errors.Is(err, ErrCollision) {
			t.Fatalf("%s: changed index: %v", coin, err)
		}
	}
}

func TestHeaderParseErrors(t *testing.T) {
	h, _ := realHeader(t, "ZEC")
	raw := h.Raw
	if _, err := ParseZcashHeader(raw[:len(raw)-1]); !errors.Is(err, ErrTruncated) {
		t.Fatalf("truncated: %v", err)
	}
	if _, err := ParseZcashHeader(append(bytes.Clone(raw), 0)); !errors.Is(err, ErrTrailingBytes) {
		t.Fatalf("trailing: %v", err)
	}
	// 1344 = fd 40 05; a non-canonical fe 40 05 00 00 encoding must be rejected (it would change the hash).
	nc := append(append(bytes.Clone(raw[:140]), 0xfe, 0x40, 0x05, 0, 0), raw[143:]...)
	if _, err := ParseZcashHeader(nc); !errors.Is(err, ErrNonCanonical) {
		t.Fatalf("non-canonical: %v", err)
	}
	big := append(bytes.Clone(raw[:140]), 0xfd, 0x01, 0x10)
	if _, err := ParseZcashHeader(big); !errors.Is(err, ErrSolutionTooLarge) {
		t.Fatalf("too large: %v", err)
	}
}

func TestTxParseErrors(t *testing.T) {
	for _, b := range loadBlocks(t) {
		if b.RawBlock == "" {
			continue
		}
		_, txs, err := ParseZcashBlock(unhex(t, b.RawBlock))
		if err != nil {
			t.Fatal(err)
		}
		for _, tx := range txs {
			raw := tx.Raw
			if _, err := ParseZcashTx(raw[:len(raw)-1]); err == nil {
				t.Fatalf("%d: truncated tx accepted", b.Height)
			}
			if _, err := ParseZcashTx(append(bytes.Clone(raw), 0)); !errors.Is(err, ErrTrailingBytes) {
				t.Fatalf("%d: trailing: %v", b.Height, err)
			}
			re, err := ParseZcashTx(raw)
			if err != nil || re.TxID() != tx.TxID() {
				t.Fatalf("%d: reparse", b.Height)
			}
		}
		// Unknown version group.
		bad := bytes.Clone(txs[0].Raw)
		if bad[3]&0x80 != 0 {
			bad[4] ^= 1
			if _, err := ParseZcashTx(bad); !errors.Is(err, ErrTxVersion) {
				t.Fatalf("bad group: %v", err)
			}
		}
	}
}

func FuzzParseZcashTx(f *testing.F) {
	for _, b := range loadBlocks(f) {
		if b.RawBlock != "" {
			_, txs, err := ParseZcashBlock(unhex(f, b.RawBlock))
			if err != nil {
				f.Fatal(err)
			}
			f.Add(txs[0].Raw)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		tx, err := ParseZcashTx(b)
		if err == nil && !bytes.Equal(tx.Raw, b) {
			t.Fatal("raw mismatch")
		}
	})
}

func benchVerify(bm *testing.B, coin string) {
	h, b := realHeader(bm, coin)
	pers := pers8(b.Pers)
	bm.ReportAllocs()
	bm.ResetTimer()
	for i := 0; i < bm.N; i++ {
		if err := h.VerifyPoW(b.N, b.K, pers); err != nil {
			bm.Fatal(err)
		}
	}
}

func BenchmarkVerify200_9(b *testing.B) { benchVerify(b, "ZEC") }
func BenchmarkVerify144_5(b *testing.B) { benchVerify(b, "GLINK") }
