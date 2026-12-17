// Package hd implements hierarchical deterministic keys for Veinium wallets: BIP39 recovery phrases (English
// wordlist), BIP32 key derivation on secp256k1 and the BIP44 account layout m/44'/coin'/account'/change/index
// (SPEC §13). It depends only on the standard library, golang.org/x/crypto and the secp256k1 package the
// node already uses for keys, so it compiles unchanged to WebAssembly for the web wallet.
package hd

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

//go:embed english.txt
var englishTxt []byte

// EnglishSHA256 is the SHA-256 of the official BIP39 english.txt (bitcoin/bips, bip-0039/english.txt).
const EnglishSHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

var (
	// Wordlist is the official BIP39 English wordlist (2048 words).
	Wordlist  []string
	wordIndex map[string]int
)

func init() {
	sum := sha256.Sum256(englishTxt)
	if hex.EncodeToString(sum[:]) != EnglishSHA256 {
		panic("hd: embedded BIP39 English wordlist does not match its official SHA-256")
	}
	Wordlist = strings.Split(strings.TrimSuffix(string(englishTxt), "\n"), "\n")
	if len(Wordlist) != 2048 {
		panic("hd: BIP39 wordlist must have 2048 words")
	}
	wordIndex = make(map[string]int, 2048)
	for i, w := range Wordlist {
		wordIndex[w] = i
	}
}

var (
	ErrEntropyLength = errors.New("entropy must be 128, 160, 192, 224 or 256 bits")
	ErrWordCount     = errors.New("a recovery phrase has 12, 15, 18, 21 or 24 words")
	ErrChecksum      = errors.New("invalid recovery phrase: checksum mismatch (a word is wrong or out of order)")
)

// UnknownWordError reports a word that is not in the BIP39 English wordlist.
type UnknownWordError struct {
	Pos  int // 1-based position in the phrase
	Word string
}

func (e *UnknownWordError) Error() string {
	return fmt.Sprintf("word %d (%q) is not in the BIP39 English wordlist", e.Pos, e.Word)
}

// WordIndex returns the index of a word in the wordlist.
func WordIndex(w string) (int, bool) {
	i, ok := wordIndex[w]
	return i, ok
}

// NormalizeMnemonic lower-cases a phrase and collapses all whitespace to single spaces.
func NormalizeMnemonic(m string) string {
	return strings.Join(strings.Fields(strings.ToLower(m)), " ")
}

// EntropyToMnemonic encodes entropy (16..32 bytes, multiple of 4) as a BIP39 phrase.
func EntropyToMnemonic(entropy []byte) (string, error) {
	n := len(entropy)
	if n < 16 || n > 32 || n%4 != 0 {
		return "", ErrEntropyLength
	}
	h := sha256.Sum256(entropy)
	csBits := n * 8 / 32
	// bit stream = entropy || first csBits of sha256(entropy)
	bits := append(append([]byte{}, entropy...), h[0])
	words := make([]string, 0, (n*8+csBits)/11)
	for i := 0; i < n*8+csBits; i += 11 {
		idx := 0
		for j := 0; j < 11; j++ {
			b := (bits[(i+j)/8] >> (7 - uint((i+j)%8))) & 1
			idx = idx<<1 | int(b)
		}
		words = append(words, Wordlist[idx])
	}
	return strings.Join(words, " "), nil
}

// MnemonicToEntropy decodes and checks a phrase (words separated by whitespace, case-insensitive).
func MnemonicToEntropy(m string) ([]byte, error) {
	ws := strings.Fields(strings.ToLower(m))
	switch len(ws) {
	case 12, 15, 18, 21, 24:
	default:
		return nil, ErrWordCount
	}
	total := len(ws) * 11
	csBits := total / 33
	entBits := total - csBits
	buf := make([]byte, (total+7)/8)
	for i, w := range ws {
		idx, ok := wordIndex[w]
		if !ok {
			return nil, &UnknownWordError{Pos: i + 1, Word: w}
		}
		for j := 0; j < 11; j++ {
			if idx&(1<<(10-j)) != 0 {
				p := i*11 + j
				buf[p/8] |= 1 << (7 - uint(p%8))
			}
		}
	}
	ent := buf[:entBits/8]
	h := sha256.Sum256(ent)
	for k := 0; k < csBits; k++ {
		p := entBits + k
		got := (buf[p/8] >> (7 - uint(p%8))) & 1
		want := (h[0] >> (7 - uint(k))) & 1
		if got != want {
			return nil, ErrChecksum
		}
	}
	return append([]byte(nil), ent...), nil
}

// ValidateMnemonic returns nil if m is a valid BIP39 English phrase.
func ValidateMnemonic(m string) error {
	_, err := MnemonicToEntropy(m)
	return err
}

// NewMnemonic draws words*11*32/33 bits of entropy from r (crypto/rand.Reader in production) and returns the
// phrase. words must be 12 or 24 (the two lengths the wallets offer).
func NewMnemonic(words int, r io.Reader) (string, error) {
	var n int
	switch words {
	case 12:
		n = 16
	case 24:
		n = 32
	default:
		return "", errors.New("a new recovery phrase has 12 or 24 words")
	}
	ent := make([]byte, n)
	if _, err := io.ReadFull(r, ent); err != nil {
		return "", err
	}
	defer clear(ent)
	return EntropyToMnemonic(ent)
}

// Seed derives the 64-byte BIP39 seed: PBKDF2-HMAC-SHA512(mnemonic, "mnemonic"+passphrase, 2048 iterations).
// The phrase is normalized (NormalizeMnemonic; the English wordlist is ASCII so this equals NFKD). The
// passphrase is used as given: BIP39 requires NFKD, which callers apply (the web wallet uses
// String.prototype.normalize("NFKD")); ASCII passphrases are unaffected.
func Seed(mnemonic, passphrase string) []byte {
	k, err := pbkdf2.Key(sha512.New, NormalizeMnemonic(mnemonic), []byte("mnemonic"+passphrase), 2048, 64)
	if err != nil { // only possible for invalid parameters, which are constants here
		panic("hd: pbkdf2: " + err.Error())
	}
	return k
}

// SeedChecked validates the phrase (words and checksum) before deriving the seed.
func SeedChecked(mnemonic, passphrase string) ([]byte, error) {
	if err := ValidateMnemonic(mnemonic); err != nil {
		return nil, err
	}
	return Seed(mnemonic, passphrase), nil
}

// Suggest returns up to max wordlist words starting with prefix (for restore-form autocompletion).
func Suggest(prefix string, max int) []string {
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	out := []string{}
	if prefix == "" {
		return out
	}
	for _, w := range Wordlist {
		if strings.HasPrefix(w, prefix) {
			out = append(out, w)
			if len(out) >= max {
				break
			}
		}
	}
	return out
}
