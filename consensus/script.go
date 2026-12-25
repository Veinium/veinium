package consensus

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/ripemd160" //nolint:staticcheck // Hash160 is defined with RIPEMD-160.

	"github.com/Veinium/veinium/core/types"
)

const (
	opReturn        = 0x6a
	opDup           = 0x76
	opHash160       = 0xa9
	opEqualVerify   = 0x88
	opCheckSig      = 0xac
	opCodeSeparator = 0xab

	// SigHashAll is the only hash type accepted in v1 (SPEC §9).
	SigHashAll = 0x01
)

var (
	ErrScriptNotP2PKH = errors.New("script: prev output is not P2PKH")
	ErrScriptSig      = errors.New("script: scriptSig must be <sig> <pubkey> pushes")
	ErrSigHashType    = errors.New("script: hash type must be SIGHASH_ALL")
	ErrSigEncoding    = errors.New("script: bad DER signature")
	ErrSigHighS       = errors.New("script: non-canonical high-S signature")
	ErrPubKey         = errors.New("script: pubkey must be a valid compressed secp256k1 key")
	ErrPubKeyHash     = errors.New("script: pubkey hash mismatch")
	ErrSigVerify      = errors.New("script: signature verification failed")
	ErrInputIndex     = errors.New("script: input index out of range")
)

// Hash160 = RIPEMD160(SHA256(b)).
func Hash160(b []byte) [20]byte {
	s := sha256.Sum256(b)
	r := ripemd160.New()
	r.Write(s[:])
	var out [20]byte
	copy(out[:], r.Sum(nil))
	return out
}

// P2PKHScript = OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG.
func P2PKHScript(pubKeyHash [20]byte) []byte {
	s := make([]byte, 0, 25)
	s = append(s, opDup, opHash160, 0x14)
	s = append(s, pubKeyHash[:]...)
	return append(s, opEqualVerify, opCheckSig)
}

// ExtractP2PKH returns the pubkey hash of a P2PKH script.
func ExtractP2PKH(script []byte) ([20]byte, bool) {
	var h [20]byte
	if len(script) != 25 || script[0] != opDup || script[1] != opHash160 || script[2] != 0x14 ||
		script[23] != opEqualVerify || script[24] != opCheckSig {
		return h, false
	}
	copy(h[:], script[3:23])
	return h, true
}

// removeCodeSeparators drops OP_CODESEPARATOR opcodes (legacy sighash scriptCode); a malformed push ends parsing
// and the remaining bytes are kept verbatim.
func removeCodeSeparators(s []byte) []byte {
	if bytes.IndexByte(s, opCodeSeparator) < 0 {
		return s
	}
	out := make([]byte, 0, len(s))
	i := 0
	for i < len(s) {
		op := s[i]
		n := 0
		hdr := 1
		switch {
		case op >= 0x01 && op <= 0x4b:
			n = int(op)
		case op == 0x4c:
			if i+2 > len(s) {
				return append(out, s[i:]...)
			}
			n, hdr = int(s[i+1]), 2
		case op == 0x4d:
			if i+3 > len(s) {
				return append(out, s[i:]...)
			}
			n, hdr = int(binary.LittleEndian.Uint16(s[i+1:])), 3
		case op == 0x4e:
			if i+5 > len(s) {
				return append(out, s[i:]...)
			}
			n, hdr = int(binary.LittleEndian.Uint32(s[i+1:])), 5
		}
		end := i + hdr + n
		if end > len(s) || end < i {
			return append(out, s[i:]...)
		}
		if op != opCodeSeparator {
			out = append(out, s[i:end]...)
		}
		i = end
	}
	return out
}

// sigHashOne is returned for an out-of-range input index (Bitcoin's legacy "1" quirk).
var sigHashOne = types.Hash{1}

// SignatureHash is the legacy (pre-segwit) SIGHASH_ALL signature hash of input inIdx spending prevScript.
func SignatureHash(tx *types.Tx, inIdx int, prevScript []byte) types.Hash {
	return signatureHash(tx, inIdx, prevScript, SigHashAll)
}

func signatureHash(tx *types.Tx, inIdx int, prevScript []byte, hashType uint32) types.Hash {
	if inIdx < 0 || inIdx >= len(tx.Inputs) {
		return sigHashOne
	}
	cp := types.Tx{Version: tx.Version, LockTime: tx.LockTime, Outputs: tx.Outputs}
	cp.Inputs = make([]types.TxIn, len(tx.Inputs))
	code := removeCodeSeparators(prevScript)
	for i, in := range tx.Inputs {
		cp.Inputs[i] = types.TxIn{Prev: in.Prev, Sequence: in.Sequence}
		if i == inIdx {
			cp.Inputs[i].ScriptSig = code
		}
	}
	var buf bytes.Buffer
	cp.Serialize(&buf)
	var ht [4]byte
	binary.LittleEndian.PutUint32(ht[:], hashType)
	buf.Write(ht[:])
	return types.DoubleSHA256(buf.Bytes())
}

// parsePushes parses a push-only script made of direct pushes (1..75 bytes).
func parsePushes(s []byte) ([][]byte, bool) {
	var out [][]byte
	for i := 0; i < len(s); {
		op := s[i]
		if op < 0x01 || op > 0x4b || i+1+int(op) > len(s) {
			return nil, false
		}
		out = append(out, s[i+1:i+1+int(op)])
		i += 1 + int(op)
	}
	return out, true
}

// VerifyP2PKH verifies input inIdx of tx spending a P2PKH output with script prevScript: scriptSig must be exactly
// <DER sig || 0x01> <33-byte compressed pubkey>, low-S, Hash160(pubkey) == hash in prevScript.
func VerifyP2PKH(tx *types.Tx, inIdx int, prevScript []byte) error {
	if inIdx < 0 || inIdx >= len(tx.Inputs) {
		return ErrInputIndex
	}
	pkh, ok := ExtractP2PKH(prevScript)
	if !ok {
		return ErrScriptNotP2PKH
	}
	pushes, ok := parsePushes(tx.Inputs[inIdx].ScriptSig)
	if !ok || len(pushes) != 2 {
		return ErrScriptSig
	}
	sigB, pubB := pushes[0], pushes[1]
	if len(sigB) < 9 || len(sigB) > 73 {
		return ErrSigEncoding
	}
	if sigB[len(sigB)-1] != SigHashAll {
		return ErrSigHashType
	}
	sig, err := ecdsa.ParseDERSignature(sigB[:len(sigB)-1])
	if err != nil {
		return ErrSigEncoding
	}
	s := sig.S()
	if s.IsOverHalfOrder() {
		return ErrSigHighS
	}
	if len(pubB) != 33 || (pubB[0] != 0x02 && pubB[0] != 0x03) {
		return ErrPubKey
	}
	pub, err := secp256k1.ParsePubKey(pubB)
	if err != nil {
		return ErrPubKey
	}
	if Hash160(pubB) != pkh {
		return ErrPubKeyHash
	}
	h := SignatureHash(tx, inIdx, prevScript)
	if !sig.Verify(h[:], pub) {
		return ErrSigVerify
	}
	return nil
}

// SignP2PKH returns the scriptSig spending a P2PKH output (prevScript) for input inIdx with key (RFC6979,
// canonical low-S, compressed pubkey). The caller stores it in tx.Inputs[inIdx].ScriptSig.
func SignP2PKH(tx *types.Tx, inIdx int, prevScript []byte, key *secp256k1.PrivateKey) ([]byte, error) {
	if inIdx < 0 || inIdx >= len(tx.Inputs) {
		return nil, ErrInputIndex
	}
	h := SignatureHash(tx, inIdx, prevScript)
	sig := ecdsa.Sign(key, h[:]).Serialize()
	sig = append(sig, SigHashAll)
	ss := PushData(sig)
	return append(ss, PushData(key.PubKey().SerializeCompressed())...), nil
}
