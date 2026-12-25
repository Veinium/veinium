package txutil

import (
	"bytes"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

func TestAddressRoundTrip(t *testing.T) {
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []byte{0x46, 0x7f, 0x00} {
		a := k.Address(v)
		s, ver, err := AddressScript(a)
		if err != nil || ver != v || !bytes.Equal(s, k.Script) {
			t.Fatalf("version %x: %v", v, err)
		}
	}
	if k.Address(0x46)[0] != 'V' {
		t.Fatal("mainnet addresses must start with V (SPEC §9)")
	}
	if _, _, err := Base58CheckDecode(k.Address(0x7f) + "1"); err == nil {
		t.Fatal("corrupted address accepted")
	}
}

func TestSignVerify(t *testing.T) {
	k, _ := NewKey()
	k2, _ := NewKey()
	tx := &types.Tx{Version: 1, Inputs: []types.TxIn{{Prev: types.OutPoint{TxID: types.DoubleSHA256([]byte("a")), Index: 1}, Sequence: 0xffffffff},
		{Prev: types.OutPoint{TxID: types.DoubleSHA256([]byte("b"))}, Sequence: 0xffffffff}},
		Outputs: []types.TxOut{{Value: 5000, ScriptPubKey: k2.Script}}}
	k.SignInput(tx, 0)
	k.SignInput(tx, 1)
	for i := range tx.Inputs {
		if err := VerifyInput(tx, i, k.Script); err != nil {
			t.Fatal(err)
		}
	}
	if VerifyInput(tx, 0, k2.Script) == nil {
		t.Fatal("wrong prev script accepted")
	}
	tx.Outputs[0].Value++
	if VerifyInput(tx, 0, k.Script) == nil {
		t.Fatal("modified tx accepted")
	}
}
