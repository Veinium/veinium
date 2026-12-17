// Command sign signs and verifies Veinium release checksum files with Ed25519 (Go standard library only).
//
//	sign keygen      -priv veinium-release-signing.key -pub RELEASE-SIGNING-KEY.pub
//	sign sign        -key veinium-release-signing.key [-pub RELEASE-SIGNING-KEY.pub] -in SHA256SUMS
//	sign verify      -pub RELEASE-SIGNING-KEY.pub -in SHA256SUMS [-sig SHA256SUMS.sig] [-checkfiles]
//	sign fingerprint -pub RELEASE-SIGNING-KEY.pub
//
// Formats (all interoperable with OpenSSL 3):
//   - public key: PEM "PUBLIC KEY" (PKIX SubjectPublicKeyInfo);
//   - private key: PEM "PRIVATE KEY" (PKCS #8), written once with mode 0600, never printed;
//   - signature: the raw 64-byte Ed25519 signature of the exact bytes of SHA256SUMS (default: <in>.sig).
//
// Fingerprint = SHA-256 of the DER public key, the same as
// `openssl pkey -pubin -in RELEASE-SIGNING-KEY.pub -outform DER | sha256sum`.
//
// Verify with OpenSSL instead of this tool:
//
//	openssl pkeyutl -verify -pubin -inkey RELEASE-SIGNING-KEY.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "sign":
		err = cmdSign(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "fingerprint":
		err = cmdFingerprint(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: sign keygen|sign|verify|fingerprint [flags]   (sign <command> -h for flags)")
	os.Exit(2)
}

// ---- key files

// MarshalPublic returns the PEM encoding of an Ed25519 public key.
func MarshalPublic(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// ParsePublic reads a PEM "PUBLIC KEY" holding an Ed25519 key.
func ParsePublic(raw []byte) (ed25519.PublicKey, error) {
	b, _ := pem.Decode(raw)
	if b == nil || b.Type != "PUBLIC KEY" {
		return nil, errors.New("not a PEM PUBLIC KEY")
	}
	k, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("not an Ed25519 public key")
	}
	return pub, nil
}

// ParsePrivate reads a PEM "PRIVATE KEY" (PKCS #8) holding an Ed25519 key.
func ParsePrivate(raw []byte) (ed25519.PrivateKey, error) {
	b, _ := pem.Decode(raw)
	if b == nil || b.Type != "PRIVATE KEY" {
		return nil, errors.New("not a PEM PRIVATE KEY")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, errors.New("cannot parse the private key")
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an Ed25519 private key")
	}
	return priv, nil
}

// Fingerprint is the hex SHA-256 of the DER (PKIX) public key.
func Fingerprint(pub ed25519.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

// GroupFingerprint formats a fingerprint in groups of 4 hex digits for reading aloud.
func GroupFingerprint(fp string) string {
	var parts []string
	for i := 0; i < len(fp); i += 4 {
		parts = append(parts, strings.ToUpper(fp[i:min(i+4, len(fp))]))
	}
	return strings.Join(parts, " ")
}

func readPublic(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pub, err := ParsePublic(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pub, nil
}

// ---- commands

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	privPath := fs.String("priv", "", "private key file to create (refuses to overwrite)")
	pubPath := fs.String("pub", "", "public key file to write")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *privPath == "" || *pubPath == "" {
		return errors.New("keygen needs -priv and -pub")
	}
	if _, err := os.Stat(*privPath); err == nil {
		return fmt.Errorf("%s already exists: the release key is generated once", *privPath)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*privPath), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(*privPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	pp, err := MarshalPublic(pub)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*pubPath, pp, 0o644); err != nil {
		return err
	}
	fp := Fingerprint(pub)
	fmt.Printf("private key: %s (keep it secret, back it up offline)\npublic key:  %s\nfingerprint: %s\n             %s\n",
		*privPath, *pubPath, fp, GroupFingerprint(fp))
	return nil
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	keyPath := fs.String("key", "", "private key file (PEM PKCS #8)")
	pubPath := fs.String("pub", "", "optional: refuse to sign unless the key matches this public key")
	in := fs.String("in", "SHA256SUMS", "file to sign")
	out := fs.String("sig", "", "signature file (default <in>.sig)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" {
		return errors.New("sign needs -key")
	}
	if *out == "" {
		*out = *in + ".sig"
	}
	raw, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	priv, err := ParsePrivate(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", *keyPath, err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	if *pubPath != "" {
		want, err := readPublic(*pubPath)
		if err != nil {
			return err
		}
		if !want.Equal(pub) {
			return fmt.Errorf("the private key does not match %s", *pubPath)
		}
	}
	msg, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, msg)
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("self-check of the signature failed")
	}
	if err := os.WriteFile(*out, sig, 0o644); err != nil {
		return err
	}
	fmt.Printf("signed %s -> %s (key %s)\n", *in, *out, Fingerprint(pub))
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubPath := fs.String("pub", "RELEASE-SIGNING-KEY.pub", "public key file")
	in := fs.String("in", "SHA256SUMS", "signed file")
	sigPath := fs.String("sig", "", "signature file (default <in>.sig)")
	check := fs.Bool("checkfiles", false, "also check the SHA-256 of every listed file found next to <in>")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *sigPath == "" {
		*sigPath = *in + ".sig"
	}
	pub, err := readPublic(*pubPath)
	if err != nil {
		return err
	}
	msg, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(*sigPath)
	if err != nil {
		return err
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, msg, sig) {
		return fmt.Errorf("BAD SIGNATURE: %s is not signed by key %s", *in, Fingerprint(pub))
	}
	fmt.Printf("Good signature: %s signed by %s\n", *in, Fingerprint(pub))
	if !*check {
		return nil
	}
	return checkFiles(*in, msg)
}

func checkFiles(sumsPath string, sums []byte) error {
	dir := filepath.Dir(sumsPath)
	sc := bufio.NewScanner(bytes.NewReader(sums))
	ok, missing := 0, 0
	for sc.Scan() {
		h, name, found := strings.Cut(strings.TrimSpace(sc.Text()), "  ")
		if !found {
			continue
		}
		name = strings.TrimPrefix(name, "*")
		if name != filepath.Base(name) {
			return fmt.Errorf("refusing path %q in %s", name, sumsPath)
		}
		f, err := os.Open(filepath.Join(dir, name))
		if os.IsNotExist(err) {
			missing++
			continue
		}
		if err != nil {
			return err
		}
		d := sha256.New()
		_, err = io.Copy(d, f)
		f.Close()
		if err != nil {
			return err
		}
		if hex.EncodeToString(d.Sum(nil)) != strings.ToLower(h) {
			return fmt.Errorf("CHECKSUM MISMATCH: %s", name)
		}
		fmt.Printf("%s: OK\n", name)
		ok++
	}
	if ok == 0 {
		return errors.New("none of the listed files is present")
	}
	fmt.Printf("%d file(s) OK, %d listed file(s) not present\n", ok, missing)
	return nil
}

func cmdFingerprint(args []string) error {
	fs := flag.NewFlagSet("fingerprint", flag.ContinueOnError)
	pubPath := fs.String("pub", "RELEASE-SIGNING-KEY.pub", "public key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pub, err := readPublic(*pubPath)
	if err != nil {
		return err
	}
	fp := Fingerprint(pub)
	fmt.Printf("%s\n%s\n", fp, GroupFingerprint(fp))
	return nil
}
