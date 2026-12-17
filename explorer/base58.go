package explorer

import (
	"crypto/sha256"
	"math/big"
)

const b58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var b58Index = func() [256]int8 {
	var t [256]int8
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(b58Alphabet); i++ {
		t[b58Alphabet[i]] = int8(i)
	}
	return t
}()

// DecodeAddress validates a Base58Check P2PKH address (1 version byte + 20-byte hash). It returns the version
// byte. Veinium uses 0x46 on mainnet ('V…') and 0x7f on testnet/regtest ('t…').
func DecodeAddress(s string) (version byte, ok bool) {
	if len(s) < 26 || len(s) > 36 {
		return 0, false
	}
	n := new(big.Int)
	b58 := big.NewInt(58)
	zeros := 0
	for i := 0; i < len(s); i++ {
		v := b58Index[s[i]]
		if v < 0 {
			return 0, false
		}
		if v == 0 && i == zeros {
			zeros++
		}
		n.Mul(n, b58)
		n.Add(n, big.NewInt(int64(v)))
	}
	raw := append(make([]byte, zeros), n.Bytes()...)
	if len(raw) != 25 {
		return 0, false
	}
	h1 := sha256.Sum256(raw[:21])
	h2 := sha256.Sum256(h1[:])
	for i := 0; i < 4; i++ {
		if h2[i] != raw[21+i] {
			return 0, false
		}
	}
	return raw[0], true
}

// EncodeAddress encodes version||hash160 as Base58Check (used by tests).
func EncodeAddress(version byte, h160 [20]byte) string {
	raw := append([]byte{version}, h160[:]...)
	h1 := sha256.Sum256(raw)
	h2 := sha256.Sum256(h1[:])
	raw = append(raw, h2[:4]...)
	n := new(big.Int).SetBytes(raw)
	var out []byte
	b58 := big.NewInt(58)
	m := new(big.Int)
	for n.Sign() > 0 {
		n.DivMod(n, b58, m)
		out = append(out, b58Alphabet[m.Int64()])
	}
	for _, c := range raw {
		if c != 0 {
			break
		}
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}
