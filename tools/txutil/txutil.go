// Package txutil: minimal P2PKH key/address/signing helpers for the load tester (SPEC §9), written
// independently of node/wallet so the tools can cross-check the node.
package txutil

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/ripemd160" //nolint:staticcheck // Bitcoin HASH160 needs RIPEMD-160

	"github.com/Veinium/veinium/core/types"
)

const SigHashAll = 0x01

// Hash160 = ripemd160(sha256(b)).
func Hash160(b []byte) [20]byte {
	s := sha256.Sum256(b)
	r := ripemd160.New()
	r.Write(s[:])
	var out [20]byte
	copy(out[:], r.Sum(nil))
	return out
}

// P2PKHScript = OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG.
func P2PKHScript(pkh [20]byte) []byte {
	s := []byte{0x76, 0xa9, 0x14}
	s = append(s, pkh[:]...)
	return append(s, 0x88, 0xac)
}

const b58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// Base58CheckEncode(version || payload).
func Base58CheckEncode(version byte, payload []byte) string {
	b := append([]byte{version}, payload...)
	c := types.DoubleSHA256(b)
	b = append(b, c[:4]...)
	x := new(big.Int).SetBytes(b)
	var out []byte
	mod, base := new(big.Int), big.NewInt(58)
	for x.Sign() > 0 {
		x.DivMod(x, base, mod)
		out = append(out, b58[mod.Int64()])
	}
	for _, v := range b {
		if v != 0 {
			break
		}
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

// Base58CheckDecode returns version and payload.
func Base58CheckDecode(s string) (byte, []byte, error) {
	x := new(big.Int)
	for _, ch := range []byte(s) {
		i := bytes.IndexByte([]byte(b58), ch)
		if i < 0 {
			return 0, nil, errors.New("base58: bad char")
		}
		x.Mul(x, big.NewInt(58))
		x.Add(x, big.NewInt(int64(i)))
	}
	b := x.Bytes()
	for _, ch := range []byte(s) {
		if ch != '1' {
			break
		}
		b = append([]byte{0}, b...)
	}
	if len(b) < 5 {
		return 0, nil, errors.New("base58: short")
	}
	c := types.DoubleSHA256(b[:len(b)-4])
	if !bytes.Equal(c[:4], b[len(b)-4:]) {
		return 0, nil, errors.New("base58: bad checksum")
	}
	return b[0], b[1 : len(b)-4], nil
}

// AddressScript decodes a P2PKH address into its scriptPubKey (and version byte).
func AddressScript(addr string) ([]byte, byte, error) {
	v, p, err := Base58CheckDecode(addr)
	if err != nil {
		return nil, 0, err
	}
	if len(p) != 20 {
		return nil, 0, errors.New("address: payload must be 20 bytes")
	}
	var pkh [20]byte
	copy(pkh[:], p)
	return P2PKHScript(pkh), v, nil
}

// Key is a P2PKH key.
type Key struct {
	Priv   *secp256k1.PrivateKey
	Pub    []byte // compressed
	PKH    [20]byte
	Script []byte
}

// NewKey generates a random key.
func NewKey() (*Key, error) {
	p, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	pub := p.PubKey().SerializeCompressed()
	k := &Key{Priv: p, Pub: pub, PKH: Hash160(pub)}
	k.Script = P2PKHScript(k.PKH)
	return k, nil
}

// Address returns the Base58Check address for version.
func (k *Key) Address(version byte) string { return Base58CheckEncode(version, k.PKH[:]) }

// SignatureHash is the legacy SIGHASH_ALL digest: scriptSigs cleared, input inIdx gets prevScript,
// serialization || hashType(u32 LE), sha256d.
func SignatureHash(tx *types.Tx, inIdx int, prevScript []byte) types.Hash {
	c := *tx
	c.Inputs = make([]types.TxIn, len(tx.Inputs))
	for i, in := range tx.Inputs {
		c.Inputs[i] = types.TxIn{Prev: in.Prev, Sequence: in.Sequence}
		if i == inIdx {
			c.Inputs[i].ScriptSig = prevScript
		}
	}
	var b bytes.Buffer
	c.Serialize(&b)
	var ht [4]byte
	binary.LittleEndian.PutUint32(ht[:], SigHashAll)
	b.Write(ht[:])
	return types.DoubleSHA256(b.Bytes())
}

// SignInput fills the scriptSig of input inIdx spending a P2PKH output of k.
func (k *Key) SignInput(tx *types.Tx, inIdx int) {
	h := SignatureHash(tx, inIdx, k.Script)
	sig := ecdsa.Sign(k.Priv, h[:]).Serialize()
	sig = append(sig, SigHashAll)
	ss := append([]byte{byte(len(sig))}, sig...)
	ss = append(ss, byte(len(k.Pub)))
	ss = append(ss, k.Pub...)
	tx.Inputs[inIdx].ScriptSig = ss
}

// VerifyInput checks a P2PKH scriptSig (sig, pubkey) against prevScript (for tests).
func VerifyInput(tx *types.Tx, inIdx int, prevScript []byte) error {
	ss := tx.Inputs[inIdx].ScriptSig
	if len(ss) < 2 || int(ss[0])+1 >= len(ss) {
		return errors.New("bad scriptSig")
	}
	sig := ss[1 : 1+int(ss[0])]
	rest := ss[1+int(ss[0]):]
	if len(rest) < 1 || int(rest[0])+1 != len(rest) {
		return errors.New("bad pubkey push")
	}
	pubB := rest[1:]
	if pkh := Hash160(pubB); !bytes.Equal(P2PKHScript(pkh), prevScript) {
		return errors.New("pubkey hash mismatch")
	}
	pub, err := secp256k1.ParsePubKey(pubB)
	if err != nil {
		return err
	}
	if len(sig) < 2 || sig[len(sig)-1] != SigHashAll {
		return errors.New("bad hashtype")
	}
	s, err := ecdsa.ParseDERSignature(sig[:len(sig)-1])
	if err != nil {
		return err
	}
	h := SignatureHash(tx, inIdx, prevScript)
	if !s.Verify(h[:], pub) {
		return errors.New("signature invalid")
	}
	return nil
}
