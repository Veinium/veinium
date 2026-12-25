package hd

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/Veinium/veinium/consensus"
)

// HardenedOffset is added to a child index for hardened derivation (written i' or ih).
const HardenedOffset uint32 = 0x80000000

// Serialization version bytes. Veinium has no registered extended-key prefixes, so it uses the BIP32 ones:
// xprv/xpub on mainnet, tprv/tpub on test networks. They only label exported keys; they never reach the chain.
var (
	VersionMainPriv = [4]byte{0x04, 0x88, 0xad, 0xe4} // xprv
	VersionMainPub  = [4]byte{0x04, 0x88, 0xb2, 0x1e} // xpub
	VersionTestPriv = [4]byte{0x04, 0x35, 0x83, 0x94} // tprv
	VersionTestPub  = [4]byte{0x04, 0x35, 0x87, 0xcf} // tpub
)

var (
	ErrSeedLength    = errors.New("hd: seed must be 16..64 bytes")
	ErrInvalidKey    = errors.New("hd: derived key is invalid (skip this index)")
	ErrHardenedPub   = errors.New("hd: cannot derive a hardened child from a public key")
	ErrDepth         = errors.New("hd: maximum depth (255) reached")
	ErrBadExtKey     = errors.New("hd: invalid extended key")
	ErrBadPath       = errors.New("hd: invalid derivation path")
	ErrUnknownPrefix = errors.New("hd: unknown extended key version")
)

// ExtendedKey is a BIP32 node: a private key (32 bytes) or a compressed public key (33 bytes) with its chain
// code and position in the tree.
type ExtendedKey struct {
	key       []byte // 32-byte private scalar or 33-byte compressed public key
	pub       []byte // cached compressed public key
	chainCode [32]byte
	depth     uint8
	parentFP  [4]byte
	childNum  uint32
	private   bool
}

// NewMaster derives the master key from a seed (BIP32: HMAC-SHA512 keyed with "Bitcoin seed").
func NewMaster(seed []byte) (*ExtendedKey, error) {
	if len(seed) < 16 || len(seed) > 64 {
		return nil, ErrSeedLength
	}
	mac := hmac.New(sha512.New, []byte("Bitcoin seed"))
	mac.Write(seed)
	I := mac.Sum(nil)
	defer clear(I)
	var k secp256k1.ModNScalar
	if overflow := k.SetByteSlice(I[:32]); overflow || k.IsZero() {
		return nil, ErrInvalidKey
	}
	ek := &ExtendedKey{key: append([]byte(nil), I[:32]...), private: true}
	copy(ek.chainCode[:], I[32:])
	return ek, nil
}

// IsPrivate reports whether the key holds a private key.
func (k *ExtendedKey) IsPrivate() bool { return k.private }

// Depth, ChildNumber, ParentFingerprint and ChainCode expose the node's position.
func (k *ExtendedKey) Depth() uint8               { return k.depth }
func (k *ExtendedKey) ChildNumber() uint32        { return k.childNum }
func (k *ExtendedKey) ParentFingerprint() [4]byte { return k.parentFP }
func (k *ExtendedKey) ChainCode() [32]byte        { return k.chainCode }

// PubKeyBytes returns the 33-byte compressed public key.
func (k *ExtendedKey) PubKeyBytes() []byte {
	if !k.private {
		return k.key
	}
	if k.pub == nil {
		k.pub = secp256k1.PrivKeyFromBytes(k.key).PubKey().SerializeCompressed()
	}
	return k.pub
}

// PrivKey returns the secp256k1 private key (private keys only).
func (k *ExtendedKey) PrivKey() (*secp256k1.PrivateKey, error) {
	if !k.private {
		return nil, errors.New("hd: not a private key")
	}
	return secp256k1.PrivKeyFromBytes(k.key), nil
}

// PubKeyHash is Hash160 of the compressed public key (the P2PKH payload).
func (k *ExtendedKey) PubKeyHash() [20]byte { return consensus.Hash160(k.PubKeyBytes()) }

// Fingerprint is the first 4 bytes of Hash160(pubkey).
func (k *ExtendedKey) Fingerprint() [4]byte {
	h := k.PubKeyHash()
	var f [4]byte
	copy(f[:], h[:4])
	return f
}

// Child derives child i (i >= HardenedOffset for hardened derivation). ErrInvalidKey is returned for the
// (probability < 2^-127) indices BIP32 declares invalid; callers skip to the next index.
func (k *ExtendedKey) Child(i uint32) (*ExtendedKey, error) {
	if k.depth == 255 {
		return nil, ErrDepth
	}
	hardened := i >= HardenedOffset
	if hardened && !k.private {
		return nil, ErrHardenedPub
	}
	data := make([]byte, 0, 37)
	if hardened {
		data = append(append(data, 0), k.key...)
	} else {
		data = append(data, k.PubKeyBytes()...)
	}
	data = binary.BigEndian.AppendUint32(data, i)
	mac := hmac.New(sha512.New, k.chainCode[:])
	mac.Write(data)
	clear(data)
	I := mac.Sum(nil)
	defer clear(I)
	var il secp256k1.ModNScalar
	if overflow := il.SetByteSlice(I[:32]); overflow {
		return nil, ErrInvalidKey
	}
	child := &ExtendedKey{depth: k.depth + 1, parentFP: k.Fingerprint(), childNum: i, private: k.private}
	copy(child.chainCode[:], I[32:])
	if k.private {
		var kp secp256k1.ModNScalar
		kp.SetByteSlice(k.key)
		il.Add(&kp)
		kp.Zero()
		if il.IsZero() {
			return nil, ErrInvalidKey
		}
		b := il.Bytes()
		child.key = append([]byte(nil), b[:]...)
		clear(b[:])
		il.Zero()
		return child, nil
	}
	parent, err := secp256k1.ParsePubKey(k.key)
	if err != nil {
		return nil, ErrBadExtKey
	}
	var p, t, r secp256k1.JacobianPoint
	parent.AsJacobian(&p)
	secp256k1.ScalarBaseMultNonConst(&il, &t)
	secp256k1.AddNonConst(&t, &p, &r)
	if (r.X.IsZero() && r.Y.IsZero()) || r.Z.IsZero() {
		return nil, ErrInvalidKey
	}
	r.ToAffine()
	child.key = secp256k1.NewPublicKey(&r.X, &r.Y).SerializeCompressed()
	return child, nil
}

// Neuter returns the public version of the key.
func (k *ExtendedKey) Neuter() *ExtendedKey {
	if !k.private {
		return k
	}
	return &ExtendedKey{key: append([]byte(nil), k.PubKeyBytes()...), chainCode: k.chainCode, depth: k.depth,
		parentFP: k.parentFP, childNum: k.childNum}
}

// Zero wipes the private key material held by k.
func (k *ExtendedKey) Zero() {
	if k.private {
		clear(k.key)
	}
	clear(k.chainCode[:])
}

// Derive follows a path of child indices.
func (k *ExtendedKey) Derive(path []uint32) (*ExtendedKey, error) {
	cur := k
	for _, i := range path {
		next, err := cur.Child(i)
		if err != nil {
			return nil, err
		}
		cur = next
	}
	return cur, nil
}

// ParsePath parses "m/44'/5656141'/0'/0/7" (hardened marks ' h H) into child indices.
func ParsePath(s string) ([]uint32, error) {
	s = strings.TrimSpace(s)
	if s == "m" || s == "M" {
		return []uint32{}, nil
	}
	if !strings.HasPrefix(s, "m/") && !strings.HasPrefix(s, "M/") {
		return nil, ErrBadPath
	}
	parts := strings.Split(s[2:], "/")
	out := make([]uint32, 0, len(parts))
	for _, p := range parts {
		h := uint32(0)
		if n := len(p); n > 1 && (p[n-1] == '\'' || p[n-1] == 'h' || p[n-1] == 'H') {
			h, p = HardenedOffset, p[:n-1]
		}
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil || uint32(v) >= HardenedOffset || (len(p) > 1 && p[0] == '0') {
			return nil, ErrBadPath
		}
		out = append(out, uint32(v)+h)
	}
	if len(out) > 255 {
		return nil, ErrBadPath
	}
	return out, nil
}

// FormatPath renders child indices as "m/44'/...".
func FormatPath(path []uint32) string {
	var b strings.Builder
	b.WriteString("m")
	for _, i := range path {
		if i >= HardenedOffset {
			fmt.Fprintf(&b, "/%d'", i-HardenedOffset)
		} else {
			fmt.Fprintf(&b, "/%d", i)
		}
	}
	return b.String()
}

// String serializes the key (BIP32 78-byte format, Base58Check) with mainnet (xprv/xpub) versions.
func (k *ExtendedKey) String() string { return k.Serialize(false) }

// Serialize encodes the key with mainnet (xprv/xpub) or test (tprv/tpub) versions.
func (k *ExtendedKey) Serialize(test bool) string {
	var ver [4]byte
	switch {
	case k.private && test:
		ver = VersionTestPriv
	case k.private:
		ver = VersionMainPriv
	case test:
		ver = VersionTestPub
	default:
		ver = VersionMainPub
	}
	b := make([]byte, 0, 78)
	b = append(b, ver[1:]...) // Base58CheckEncode takes the first byte as "version"
	b = append(b, k.depth)
	b = append(b, k.parentFP[:]...)
	b = binary.BigEndian.AppendUint32(b, k.childNum)
	b = append(b, k.chainCode[:]...)
	if k.private {
		b = append(append(b, 0), k.key...)
	} else {
		b = append(b, k.key...)
	}
	return consensus.Base58CheckEncode(ver[0], b)
}

// ParseExtendedKey decodes an xprv/xpub/tprv/tpub string with every BIP32 validity check (test vector 5):
// known version, key type matching the version, zero depth only with zero parent fingerprint and index,
// private key in [1, n-1], public key on the curve.
func ParseExtendedKey(s string) (*ExtendedKey, error) {
	if len(s) > 120 {
		return nil, ErrBadExtKey
	}
	v0, payload, err := consensus.Base58CheckDecode(s)
	if err != nil {
		return nil, ErrBadExtKey
	}
	if len(payload) != 77 {
		return nil, ErrBadExtKey
	}
	ver := [4]byte{v0, payload[0], payload[1], payload[2]}
	var private bool
	switch ver {
	case VersionMainPriv, VersionTestPriv:
		private = true
	case VersionMainPub, VersionTestPub:
	default:
		return nil, ErrUnknownPrefix
	}
	k := &ExtendedKey{depth: payload[3], childNum: binary.BigEndian.Uint32(payload[8:12]), private: private}
	copy(k.parentFP[:], payload[4:8])
	copy(k.chainCode[:], payload[12:44])
	keyData := payload[44:77]
	if k.depth == 0 && (k.parentFP != [4]byte{} || k.childNum != 0) {
		return nil, ErrBadExtKey
	}
	if private {
		if keyData[0] != 0 {
			return nil, ErrBadExtKey
		}
		var sc secp256k1.ModNScalar
		if overflow := sc.SetByteSlice(keyData[1:]); overflow || sc.IsZero() {
			return nil, ErrBadExtKey
		}
		k.key = append([]byte(nil), keyData[1:]...)
		return k, nil
	}
	if keyData[0] != 0x02 && keyData[0] != 0x03 {
		return nil, ErrBadExtKey
	}
	if _, err := secp256k1.ParsePubKey(keyData); err != nil {
		return nil, ErrBadExtKey
	}
	k.key = append([]byte(nil), keyData...)
	return k, nil
}
