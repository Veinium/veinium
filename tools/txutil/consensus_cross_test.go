package txutil

import (
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
)

func TestCrossSighashAndVerify(t *testing.T) {
	k, _ := NewKey()
	if consensus.Hash160(k.Pub) != k.PKH {
		t.Fatal("hash160 differs")
	}
	tx := &types.Tx{Version: 1, Inputs: []types.TxIn{{Prev: types.OutPoint{TxID: types.DoubleSHA256([]byte("a")), Index: 3}, Sequence: 0xffffffff},
		{Prev: types.OutPoint{TxID: types.DoubleSHA256([]byte("b"))}, Sequence: 0xfffffffe}},
		Outputs: []types.TxOut{{Value: 12345, ScriptPubKey: k.Script}}, LockTime: 7}
	for i := range tx.Inputs {
		if SignatureHash(tx, i, k.Script) != consensus.SignatureHash(tx, i, k.Script) {
			t.Fatalf("sighash differs for input %d", i)
		}
		k.SignInput(tx, i)
	}
	for i := range tx.Inputs {
		if err := consensus.VerifyP2PKH(tx, i, k.Script); err != nil {
			t.Fatalf("consensus rejects our signature on input %d: %v", i, err)
		}
	}
}
