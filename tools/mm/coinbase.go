package mm

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/Veinium/veinium/core/types"
)

// Commitment returns magic || root (byte-reversed, Namecoin display order) || size LE || nonce LE (44 bytes).
func Commitment(root types.Hash, size, nonce uint32) []byte {
	b := make([]byte, 0, 44)
	b = append(b, MergedMagic...)
	for i := 31; i >= 0; i-- {
		b = append(b, root[i])
	}
	var u [4]byte
	binary.LittleEndian.PutUint32(u[:], size)
	b = append(b, u[:]...)
	binary.LittleEndian.PutUint32(u[:], nonce)
	b = append(b, u[:]...)
	return b
}

// ParseCommitment finds the single fabe6d6d commitment in a script and decodes it.
func ParseCommitment(script []byte) (root types.Hash, size, nonce uint32, err error) {
	i := bytes.Index(script, MergedMagic)
	if i < 0 {
		return root, 0, 0, errors.New("no merged-mining magic")
	}
	if bytes.Index(script[i+4:], MergedMagic) >= 0 {
		return root, 0, 0, errors.New("multiple merged-mining magics")
	}
	p := script[i+4:]
	if len(p) < 40 {
		return root, 0, 0, errors.New("short commitment")
	}
	for k := 0; k < 32; k++ {
		root[k] = p[31-k]
	}
	return root, binary.LittleEndian.Uint32(p[32:]), binary.LittleEndian.Uint32(p[36:]), nil
}

// ScriptNum encodes n as a minimal CScriptNum (little-endian, sign bit).
func ScriptNum(n int64) []byte {
	if n == 0 {
		return nil
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var r []byte
	for n > 0 {
		r = append(r, byte(n&0xff))
		n >>= 8
	}
	if r[len(r)-1]&0x80 != 0 {
		if neg {
			r = append(r, 0x80)
		} else {
			r = append(r, 0)
		}
	} else if neg {
		r[len(r)-1] |= 0x80
	}
	return r
}

// PushData returns a minimal script push of d (d <= 75 bytes uses a direct push; larger uses PUSHDATA1/2).
func PushData(d []byte) []byte {
	switch {
	case len(d) == 0:
		return []byte{0x00}
	case len(d) <= 75:
		return append([]byte{byte(len(d))}, d...)
	case len(d) <= 255:
		return append([]byte{0x4c, byte(len(d))}, d...)
	default:
		return append([]byte{0x4d, byte(len(d)), byte(len(d) >> 8)}, d...)
	}
}

// BIP34Push returns the BIP34 height push exactly like Bitcoin Core's `CScript() << height`
// (OP_0, OP_1..OP_16 for small heights, otherwise a minimal CScriptNum data push). The simulator uses parent
// heights >= 1000 so parents always carry a data push.
func BIP34Push(height int64) []byte {
	switch {
	case height == 0:
		return []byte{0x00}
	case height >= 1 && height <= 16:
		return []byte{0x50 + byte(height)}
	}
	return PushData(ScriptNum(height))
}

// ParseBIP34Height decodes the height at the start of a coinbase scriptSig.
func ParseBIP34Height(script []byte) (int64, bool) {
	if len(script) == 0 {
		return 0, false
	}
	op := script[0]
	switch {
	case op == 0x00:
		return 0, true
	case op >= 0x51 && op <= 0x60:
		return int64(op - 0x50), true
	case op >= 1 && op <= 8 && len(script) >= 1+int(op):
		var n int64
		d := script[1 : 1+int(op)]
		for i := len(d) - 1; i >= 0; i-- {
			n = n<<8 | int64(d[i])
		}
		if d[len(d)-1]&0x80 != 0 {
			n &^= int64(0x80) << (8 * (len(d) - 1))
			n = -n
		}
		return n, true
	}
	return 0, false
}

// CoinbaseParams describes a parent-chain coinbase.
type CoinbaseParams struct {
	Height     int64  // parent height (BIP34)
	ExtraNonce []byte // pool extranonce (extranonce1||extranonce2)
	Commitment []byte // merged-mining commitment (44 bytes), pushed as data
	Tag        string // pool signature, e.g. "/vein-mergesim/"
	Value      int64  // parent coinbase value
	PayScript  []byte // parent payout script (any)
}

// BuildParentCoinbase builds a Bitcoin-format coinbase transaction for the parent chain.
func BuildParentCoinbase(p CoinbaseParams) *types.Tx {
	var ss []byte
	ss = append(ss, BIP34Push(p.Height)...)
	if len(p.ExtraNonce) > 0 {
		ss = append(ss, PushData(p.ExtraNonce)...)
	}
	if len(p.Commitment) > 0 {
		ss = append(ss, PushData(p.Commitment)...)
	}
	if p.Tag != "" {
		ss = append(ss, PushData([]byte(p.Tag))...)
	}
	pay := p.PayScript
	if pay == nil {
		pay = []byte{0x6a} // OP_RETURN placeholder output
	}
	return &types.Tx{
		Version: 1,
		Inputs: []types.TxIn{{
			Prev:      types.OutPoint{Index: 0xffffffff},
			ScriptSig: ss,
			Sequence:  0xffffffff,
		}},
		Outputs:  []types.TxOut{{Value: p.Value, ScriptPubKey: pay}},
		LockTime: 0,
	}
}
