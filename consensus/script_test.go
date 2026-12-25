package consensus

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/Veinium/veinium/core/types"
)

func mustHex(t testing.TB, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Bitcoin block 170: the first person-to-person transaction (Satoshi -> Hal Finney), spending the P2PK output of
// block 9's coinbase. Its signature verifies only against the correct legacy SIGHASH_ALL hash.
const (
	btcTx170    = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000"
	btcTx170ID  = "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"
	btcBlk9Out0 = "410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac"
)

func TestSignatureHashBitcoinVector(t *testing.T) {
	tx, err := types.DeserializeTx(bytes.NewReader(mustHex(t, btcTx170)))
	if err != nil {
		t.Fatal(err)
	}
	if tx.TxID().String() != btcTx170ID {
		t.Fatalf("txid %s", tx.TxID())
	}
	prev := mustHex(t, btcBlk9Out0)
	pushes, ok := parsePushes(tx.Inputs[0].ScriptSig)
	if !ok || len(pushes) != 1 {
		t.Fatal("scriptSig")
	}
	sigB := pushes[0]
	if sigB[len(sigB)-1] != SigHashAll {
		t.Fatal("hashtype")
	}
	sig, err := ecdsa.ParseDERSignature(sigB[:len(sigB)-1])
	if err != nil {
		t.Fatal(err)
	}
	pub, err := secp256k1.ParsePubKey(prev[1:66])
	if err != nil {
		t.Fatal(err)
	}
	h := SignatureHash(tx, 0, prev)
	if !sig.Verify(h[:], pub) {
		t.Fatalf("block-170 signature does not verify with sighash %x", h)
	}
	// Any change of the signed content breaks it.
	tx.Outputs[0].Value++
	h2 := SignatureHash(tx, 0, prev)
	if sig.Verify(h2[:], pub) {
		t.Fatal("tampered tx verified")
	}
	if SignatureHash(tx, 5, prev) != sigHashOne {
		t.Fatal("out of range index must give the legacy 'one' hash")
	}
}

func TestRemoveCodeSeparators(t *testing.T) {
	tests := []struct{ in, out string }{
		{"76a914" + "0000000000000000000000000000000000000000" + "88ac", "76a914" + "0000000000000000000000000000000000000000" + "88ac"},
		{"ab76ab", "76"},
		{"02abab" + "ab", "02abab"}, // 0xab inside a push is data
		{"4c02abcdab", "4c02abcd"},  // PUSHDATA1
		{"ab05abab", "05abab"},      // malformed push: rest verbatim
		{"4d0100ffab", "4d0100ff"},  // PUSHDATA2
	}
	for _, tc := range tests {
		if got := hex.EncodeToString(removeCodeSeparators(mustHex(t, tc.in))); got != tc.out {
			t.Errorf("%s -> %s want %s", tc.in, got, tc.out)
		}
	}
}

func spendTx(prevScript []byte) *types.Tx {
	return &types.Tx{
		Version: 1,
		Inputs: []types.TxIn{
			{Prev: types.OutPoint{TxID: h32("a"), Index: 0}, Sequence: 0xFFFFFFFF},
			{Prev: types.OutPoint{TxID: h32("b"), Index: 3}, Sequence: 0xFFFFFFFF},
		},
		Outputs: []types.TxOut{{Value: 5 * CoinUnit, ScriptPubKey: prevScript}},
	}
}

func TestP2PKHSignVerify(t *testing.T) {
	key := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{7}, 32))
	other := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{9}, 32))
	pkh := Hash160(key.PubKey().SerializeCompressed())
	prev := P2PKHScript(pkh)
	if got, ok := ExtractP2PKH(prev); !ok || got != pkh || len(prev) != 25 {
		t.Fatal("P2PKH script")
	}

	signed := func(k *secp256k1.PrivateKey, idx int) *types.Tx {
		tx := spendTx(prev)
		for i := range tx.Inputs {
			ss, err := SignP2PKH(tx, i, prev, k)
			if err != nil {
				t.Fatal(err)
			}
			tx.Inputs[i].ScriptSig = ss
		}
		return tx
	}
	tx := signed(key, 0)
	for i := range tx.Inputs {
		if err := VerifyP2PKH(tx, i, prev); err != nil {
			t.Fatalf("input %d: %v", i, err)
		}
	}

	mutate := func(f func(tx *types.Tx)) *types.Tx {
		c := signed(key, 0)
		f(c)
		return c
	}
	sigAndPub := func(tx *types.Tx) ([]byte, []byte) {
		p, _ := parsePushes(tx.Inputs[0].ScriptSig)
		return append([]byte(nil), p[0]...), append([]byte(nil), p[1]...)
	}
	highS := func(tx *types.Tx) {
		s, pub := sigAndPub(tx)
		sig, _ := ecdsa.ParseDERSignature(s[:len(s)-1])
		r, sv := sig.R(), sig.S()
		sv.Negate()
		rb, sb := r.Bytes(), sv.Bytes()
		hs := append(derEncode(rb[:], sb[:]), SigHashAll) // decred's Serialize would re-normalize to low S
		tx.Inputs[0].ScriptSig = append(PushData(hs), PushData(pub)...)
	}
	tests := []struct {
		name string
		tx   *types.Tx
		prev []byte
		idx  int
		want error
	}{
		{"wrong key", signed(other, 0), prev, 0, ErrPubKeyHash},
		{"tampered output", mutate(func(tx *types.Tx) { tx.Outputs[0].Value-- }), prev, 0, ErrSigVerify},
		{"tampered other input", mutate(func(tx *types.Tx) { tx.Inputs[1].Prev.Index = 4 }), prev, 0, ErrSigVerify},
		{"sig from input 1 on input 0", mutate(func(tx *types.Tx) { tx.Inputs[0].ScriptSig = tx.Inputs[1].ScriptSig }), prev, 0, ErrSigVerify},
		{"hashtype NONE", mutate(func(tx *types.Tx) {
			s, pub := sigAndPub(tx)
			s[len(s)-1] = 0x02
			tx.Inputs[0].ScriptSig = append(PushData(s), PushData(pub)...)
		}), prev, 0, ErrSigHashType},
		{"high S", mutate(highS), prev, 0, ErrSigHighS},
		{"uncompressed pubkey", mutate(func(tx *types.Tx) {
			s, _ := sigAndPub(tx)
			tx.Inputs[0].ScriptSig = append(PushData(s), PushData(key.PubKey().SerializeUncompressed())...)
		}), prev, 0, ErrPubKey},
		{"extra push", mutate(func(tx *types.Tx) { tx.Inputs[0].ScriptSig = append(tx.Inputs[0].ScriptSig, 0x01, 0x00) }), prev, 0, ErrScriptSig},
		{"only sig", mutate(func(tx *types.Tx) {
			s, _ := sigAndPub(tx)
			tx.Inputs[0].ScriptSig = PushData(s)
		}), prev, 0, ErrScriptSig},
		{"bad DER", mutate(func(tx *types.Tx) {
			s, pub := sigAndPub(tx)
			s[0] = 0x31
			tx.Inputs[0].ScriptSig = append(PushData(s), PushData(pub)...)
		}), prev, 0, ErrSigEncoding},
		{"not p2pkh", signed(key, 0), append([]byte{0x00}, prev...), 0, ErrScriptNotP2PKH},
		{"index out of range", signed(key, 0), prev, 2, ErrInputIndex},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyP2PKH(tc.tx, tc.idx, tc.prev); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
}

func TestPushData(t *testing.T) {
	for _, n := range []int{0, 1, 75, 76, 255, 256, 65535, 65536} {
		p := PushData(make([]byte, n))
		hdr := len(p) - n
		want := map[bool]int{true: 1}[n < 76]
		switch {
		case n < 76:
			want = 1
		case n <= 255:
			want = 2
		case n <= 65535:
			want = 3
		default:
			want = 5
		}
		if hdr != want {
			t.Errorf("n=%d header %d want %d", n, hdr, want)
		}
	}
}

// derEncode builds a strict DER signature from 32-byte big-endian r and s.
func derEncode(r, s []byte) []byte {
	enc := func(x []byte) []byte {
		for len(x) > 1 && x[0] == 0 && x[1] < 0x80 {
			x = x[1:]
		}
		if x[0] >= 0x80 {
			x = append([]byte{0}, x...)
		}
		return append([]byte{0x02, byte(len(x))}, x...)
	}
	body := append(enc(r), enc(s)...)
	return append([]byte{0x30, byte(len(body))}, body...)
}
