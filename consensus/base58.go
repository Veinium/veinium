package consensus

import (
	"bytes"
	"crypto/sha256"
	"errors"
)

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var base58Index = func() [256]int8 {
	var t [256]int8
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(base58Alphabet); i++ {
		t[base58Alphabet[i]] = int8(i)
	}
	return t
}()

var (
	ErrBase58Char     = errors.New("base58: invalid character")
	ErrBase58Checksum = errors.New("base58: bad checksum")
	ErrBase58Length   = errors.New("base58: bad length")
	ErrAddrVersion    = errors.New("address: wrong network version")
)

// Base58Encode encodes b (leading zero bytes become '1').
func Base58Encode(b []byte) string {
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	// log(256)/log(58) ~ 1.366
	buf := make([]byte, (len(b)-zeros)*138/100+1)
	high := len(buf) // buf[high:] holds the significant digits
	for _, c := range b[zeros:] {
		carry := int(c)
		j := len(buf) - 1
		for ; j >= high || carry != 0; j-- {
			carry += 256 * int(buf[j])
			buf[j] = byte(carry % 58)
			carry /= 58
		}
		high = j + 1
	}
	i := 0
	for i < len(buf) && buf[i] == 0 {
		i++
	}
	out := make([]byte, 0, zeros+len(buf)-i)
	for k := 0; k < zeros; k++ {
		out = append(out, '1')
	}
	for ; i < len(buf); i++ {
		out = append(out, base58Alphabet[buf[i]])
	}
	return string(out)
}

// Base58Decode decodes s.
func Base58Decode(s string) ([]byte, error) {
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	buf := make([]byte, (len(s)-zeros)*733/1000+1) // log(58)/log(256)
	high := len(buf)
	for i := zeros; i < len(s); i++ {
		v := base58Index[s[i]]
		if v < 0 {
			return nil, ErrBase58Char
		}
		carry := int(v)
		j := len(buf) - 1
		for ; j >= high || carry != 0; j-- {
			carry += 58 * int(buf[j])
			buf[j] = byte(carry % 256)
			carry /= 256
		}
		high = j + 1
	}
	i := 0
	for i < len(buf) && buf[i] == 0 {
		i++
	}
	out := make([]byte, zeros, zeros+len(buf)-i)
	return append(out, buf[i:]...), nil
}

func checksum4(b []byte) []byte {
	a := sha256.Sum256(b)
	c := sha256.Sum256(a[:])
	return c[:4]
}

// Base58CheckEncode = Base58(version || payload || sha256d(version||payload)[:4]).
func Base58CheckEncode(version byte, payload []byte) string {
	b := append([]byte{version}, payload...)
	return Base58Encode(append(b, checksum4(b)...))
}

// Base58CheckDecode returns version and payload.
func Base58CheckDecode(s string) (byte, []byte, error) {
	b, err := Base58Decode(s)
	if err != nil {
		return 0, nil, err
	}
	if len(b) < 5 {
		return 0, nil, ErrBase58Length
	}
	body, sum := b[:len(b)-4], b[len(b)-4:]
	if !bytes.Equal(checksum4(body), sum) {
		return 0, nil, ErrBase58Checksum
	}
	return body[0], body[1:], nil
}

// EncodeAddress returns the P2PKH address of pubKeyHash for the network (SPEC §9: 0x46 mainnet 'V', 0x7f testnet).
func EncodeAddress(pubKeyHash [20]byte, p *Params) string {
	return Base58CheckEncode(p.AddrVersion, pubKeyHash[:])
}

// MaxAddressLen bounds the text of an address before decoding: a P2PKH address (25 bytes) is at most 35
// characters. Base58 decoding is quadratic in the input length, so unbounded strings (RPC, wallet UI) must never
// reach Base58CheckDecode.
const MaxAddressLen = 64

// DecodeAddress parses a P2PKH address of network p.
func DecodeAddress(addr string, p *Params) ([20]byte, error) {
	var h [20]byte
	if len(addr) > MaxAddressLen {
		return h, ErrBase58Length
	}
	v, payload, err := Base58CheckDecode(addr)
	if err != nil {
		return h, err
	}
	if v != p.AddrVersion {
		return h, ErrAddrVersion
	}
	if len(payload) != 20 {
		return h, ErrBase58Length
	}
	copy(h[:], payload)
	return h, nil
}
