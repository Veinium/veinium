// Package wallet is a deterministic P2PKH wallet. Keys are derived from a random 32-byte seed:
// key i = HMAC-SHA512(seed, "veinium-wallet-key/"||i)[:32] mod n. The wallet file <datadir>/wallet.dat (JSON,
// mode 0600) holds the seed (or, once encrypted, the seed sealed with AES-256-GCM under a scrypt-derived
// key), the compressed public keys of the key pool (so addresses can be handed out while locked), change key
// indices and address labels. Balances come from the node's UTXO set; the transaction history is kept in
// <datadir>/wallettx.dat (history.go).
package wallet

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/scrypt"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/store"
)

const (
	FileName       = "wallet.dat"
	DefaultFeeRate = 2000 // sat per 1000 bytes (2x the min relay fee)
	DustLimit      = 546
	inputSize      = 149 // upper bound of a signed P2PKH input
	outputSize     = 34
	txOverhead     = 10
	// DefaultKeypoolSize is how many keys an encrypted wallet keeps ready (public keys) for use while locked.
	DefaultKeypoolSize = 100
	// MaxUnlockSeconds bounds walletpassphrase timeouts (Bitcoin Core's limit).
	MaxUnlockSeconds = 100_000_000
	fileVersion      = 2
)

// DefaultScryptN is the scrypt cost for new encryptions and passphrase changes: 2^18 with r=8 is 256 MiB and
// about 0.4 s per guess on a desktop CPU (0.36 s measured on 2026-12-23), so an offline attack on a stolen
// wallet.dat stays expensive (2^15 before). A wallet keeps the parameters it was sealed with until its
// passphrase is changed. Unlocking needs about 256 MiB of free memory for a moment.
const DefaultScryptN = 1 << 18

// ScryptN/R/P are the KDF parameters used when encrypting (stored in the file; tests lower ScryptN).
var (
	ScryptN = DefaultScryptN
	ScryptR = 8
	ScryptP = 1
)

var (
	ErrInsufficientFunds = errors.New("insufficient funds")
	ErrTxTooLarge        = errors.New("transaction too large")
	ErrLocked            = errors.New("wallet is locked: unlock it with walletpassphrase first")
	ErrNotEncrypted      = errors.New("wallet is not encrypted")
	ErrAlreadyEncrypted  = errors.New("wallet is already encrypted")
	ErrBadPassphrase     = errors.New("the wallet passphrase entered was incorrect")
	ErrKeypoolRanOut     = errors.New("keypool ran out, unlock the wallet and call keypoolrefill first")
	// ErrKeypoolTampered: public keys stored in wallet.dat did not come from the wallet seed (see Unlock).
	ErrKeypoolTampered = errors.New("wallet.dat was modified: key pool entries did not match the wallet seed. The pool was rebuilt from the seed and the wallet left locked. Addresses handed out since the last unlock may not belong to this wallet: do not use them, check your recent receiving addresses, then unlock again")
)

// ChainView is what the wallet needs from the chain.
type ChainView interface {
	Utxo() *store.UtxoSet
	Height() int64
	Params() *consensus.Params
	AtHeight(h int64) *consensus.BlockIndex
	GetBlock(h types.Hash) (*types.Block, error)
	InMainChain(h types.Hash) bool
}

// Pool is what the wallet needs from the mempool.
type Pool interface {
	IsSpent(op types.OutPoint) bool
	Accept(tx *types.Tx) error
	Get(id types.Hash) *types.Tx // nil if not pooled
}

type cryptedSeed struct {
	KDF    string `json:"kdf"`    // "scrypt"
	Cipher string `json:"cipher"` // "aes-256-gcm"
	N      int    `json:"n"`
	R      int    `json:"r"`
	P      int    `json:"p"`
	Salt   string `json:"salt"`
	Nonce  string `json:"nonce"`
	CT     string `json:"ct"` // AES-256-GCM(seed), AAD = "veinium-wallet|"+network
}

type fileData struct {
	Version int               `json:"version"`
	Network string            `json:"network"`
	Seed    string            `json:"seed,omitempty"`
	Crypted *cryptedSeed      `json:"crypted,omitempty"`
	Next    uint32            `json:"next"`
	PubKeys []string          `json:"pubkeys,omitempty"` // compressed pubkeys of keys 0..len-1 (key pool)
	Change  []uint32          `json:"change,omitempty"`  // indices handed out as change
	Labels  map[string]string `json:"labels,omitempty"`  // address -> label
}

type key struct {
	priv *secp256k1.PrivateKey // nil while locked
	pub  []byte                // compressed
	pkh  [20]byte
	idx  uint32
}

// Wallet is safe for concurrent use.
type Wallet struct {
	mu       sync.Mutex
	dir      string
	path     string
	network  string
	seed     []byte // nil while locked
	crypted  *cryptedSeed
	next     uint32
	keys     map[[20]byte]*key
	byIdx    []*key // index -> key (key pool included)
	change   map[uint32]bool
	labels   map[string]string
	chain    ChainView
	pool     Pool
	FeeRate  int64
	sendMu   sync.Mutex          // serializes coin selection + mempool submission (no self-conflicts)
	sent     map[types.Hash]bool // txids we created: their unconfirmed change is trusted (Bitcoin Core style)
	until    time.Time           // unlocked until (encrypted wallets)
	lockTmr  *time.Timer
	hist     *history
	poolSize int
}

// Open loads <dir>/wallet.dat or creates it with a fresh random seed, loads the transaction history, catches up
// with blocks connected while the wallet was not loaded, subscribes to chain events (if c supports Subscribe)
// and resubmits the wallet's own unconfirmed transactions to pool.
func Open(dir string, c ChainView, pool Pool) (*Wallet, error) {
	w := &Wallet{dir: dir, path: filepath.Join(dir, FileName), network: c.Params().Name, keys: map[[20]byte]*key{},
		change: map[uint32]bool{}, labels: map[string]string{}, chain: c, pool: pool, FeeRate: DefaultFeeRate,
		sent: map[types.Hash]bool{}, poolSize: DefaultKeypoolSize}
	raw, err := os.ReadFile(w.path)
	fresh := false
	switch {
	case err == nil:
		if err := w.load(raw); err != nil {
			return nil, err
		}
	case os.IsNotExist(err):
		w.seed = make([]byte, 32)
		if _, err := rand.Read(w.seed); err != nil {
			return nil, err
		}
		if err := w.save(); err != nil {
			return nil, err
		}
		fresh = true
	default:
		return nil, err
	}
	if w.hist, err = openHistory(filepath.Join(dir, historyFile)); err != nil {
		return nil, err
	}
	if s, ok := c.(subscriber); ok {
		s.Subscribe(w)
	}
	if err := w.catchUp(fresh); err != nil {
		w.hist.close()
		return nil, err
	}
	w.ResubmitPending()
	return w, nil
}

func (w *Wallet) load(raw []byte) error {
	var fd fileData
	if err := json.Unmarshal(raw, &fd); err != nil {
		return fmt.Errorf("wallet: corrupt %s: %w", w.path, err)
	}
	if fd.Network != "" && fd.Network != w.network {
		return fmt.Errorf("wallet: %s belongs to network %q", w.path, fd.Network)
	}
	if fd.Version > fileVersion {
		return fmt.Errorf("wallet: %s has unsupported version %d", w.path, fd.Version)
	}
	for _, i := range fd.Change {
		w.change[i] = true
	}
	for a, l := range fd.Labels {
		w.labels[a] = l
	}
	w.next = fd.Next
	if fd.Crypted != nil {
		if len(fd.PubKeys) < int(fd.Next) {
			return errors.New("wallet: encrypted wallet without its public key pool")
		}
		w.crypted = fd.Crypted
		for i, ph := range fd.PubKeys {
			pub, err := hex.DecodeString(ph)
			if err != nil || len(pub) != 33 {
				return errors.New("wallet: bad public key in pool")
			}
			w.addKey(&key{pub: pub, pkh: consensus.Hash160(pub), idx: uint32(i)})
		}
		return nil
	}
	seed, err := hex.DecodeString(fd.Seed)
	if err != nil || len(seed) != 32 {
		return errors.New("wallet: bad seed")
	}
	w.seed = seed
	for i := uint32(0); i < max(fd.Next, uint32(len(fd.PubKeys))); i++ {
		w.addKey(w.derive(i))
	}
	// Look-ahead: a backup older than the wallet's last payments knows fewer keys than were used. Watching the
	// next poolSize keys lets the rescan find coins (change included) sent to keys handed out after the backup.
	w.fillPoolLocked(w.poolSize)
	return nil
}

func (w *Wallet) addKey(k *key) {
	w.keys[k.pkh] = k
	for uint32(len(w.byIdx)) <= k.idx {
		w.byIdx = append(w.byIdx, nil)
	}
	w.byIdx[k.idx] = k
}

// save writes wallet.dat atomically (w.mu held or exclusive access).
func (w *Wallet) save() error {
	fd := fileData{Version: fileVersion, Network: w.network, Next: w.next, Crypted: w.crypted, Labels: w.labels}
	if w.crypted == nil {
		fd.Seed = hex.EncodeToString(w.seed)
	}
	for _, k := range w.byIdx {
		fd.PubKeys = append(fd.PubKeys, hex.EncodeToString(k.pub))
	}
	for i := range w.change {
		fd.Change = append(fd.Change, i)
	}
	sort.Slice(fd.Change, func(i, j int) bool { return fd.Change[i] < fd.Change[j] })
	raw, _ := json.MarshalIndent(fd, "", "  ")
	return writeFileAtomic(w.path, raw)
}

func writeFileAtomic(path string, raw []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	return os.Rename(tmp, path)
}

func deriveKey(seed []byte, i uint32) *key {
	mac := hmac.New(sha512.New, seed)
	var ib [4]byte
	binary.BigEndian.PutUint32(ib[:], i)
	mac.Write([]byte("veinium-wallet-key/"))
	mac.Write(ib[:])
	priv := secp256k1.PrivKeyFromBytes(mac.Sum(nil)[:32])
	pub := priv.PubKey().SerializeCompressed()
	return &key{priv: priv, pub: pub, pkh: consensus.Hash160(pub), idx: i}
}

func (w *Wallet) derive(i uint32) *key { return deriveKey(w.seed, i) }

// newKey hands out the next key (from the pool, or derived when the seed is available). w.mu held.
func (w *Wallet) newKey(isChange bool) (*key, error) {
	var k *key
	if int(w.next) < len(w.byIdx) {
		k = w.byIdx[w.next]
	} else {
		if w.seed == nil {
			return nil, ErrKeypoolRanOut
		}
		k = w.derive(w.next)
		w.addKey(k)
	}
	w.next++
	if isChange {
		w.change[k.idx] = true
	}
	if err := w.save(); err != nil {
		w.next--
		delete(w.change, k.idx)
		return nil, err
	}
	return k, nil
}

// NewAddress hands out the next receiving address (with an optional label).
func (w *Wallet) NewAddress(label ...string) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	k, err := w.newKey(false)
	if err != nil {
		return "", err
	}
	addr := consensus.EncodeAddress(k.pkh, w.chain.Params())
	if len(label) > 0 && label[0] != "" {
		w.labels[addr] = label[0]
		if err := w.save(); err != nil {
			return "", err
		}
	}
	return addr, nil
}

func (w *Wallet) newChangeScript() ([]byte, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	k, err := w.newKey(true)
	if err != nil {
		return nil, err
	}
	return consensus.P2PKHScript(k.pkh), nil
}

// IsMine reports whether the key belongs to the wallet (handed out or still in the key pool).
func (w *Wallet) IsMine(pkh [20]byte) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, ok := w.keys[pkh]
	return ok
}

// IsChange reports whether pkh is one of the wallet's change keys.
func (w *Wallet) IsChange(pkh [20]byte) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	k, ok := w.keys[pkh]
	return ok && w.change[k.idx]
}

// PubKey returns the compressed public key of one of our addresses.
func (w *Wallet) PubKey(pkh [20]byte) []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	if k, ok := w.keys[pkh]; ok {
		return k.pub
	}
	return nil
}

// ---- labels

// SetLabel sets (or with "" removes) the label of an address.
func (w *Wallet) SetLabel(addr, label string) error {
	if _, err := consensus.DecodeAddress(addr, w.chain.Params()); err != nil {
		return fmt.Errorf("invalid address: %w", err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if label == "" {
		delete(w.labels, addr)
	} else {
		w.labels[addr] = label
	}
	return w.save()
}

// Label returns the label of an address ("" if none).
func (w *Wallet) Label(addr string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.labels[addr]
}

// Labels returns the distinct labels, sorted.
func (w *Wallet) Labels() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	set := map[string]bool{}
	for _, l := range w.labels {
		set[l] = true
	}
	out := []string{}
	for l := range set {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

// AddressesByLabel returns the addresses carrying label, sorted.
func (w *Wallet) AddressesByLabel(label string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := []string{}
	for a, l := range w.labels {
		if l == label {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

// ---- encryption

func aad(network string) []byte { return []byte("veinium-wallet|" + network) }

func kdf(pass []byte, c *cryptedSeed) ([]byte, error) {
	salt, err := hex.DecodeString(c.Salt)
	if err != nil {
		return nil, err
	}
	if c.KDF != "scrypt" || (c.Cipher != "" && c.Cipher != "aes-256-gcm") || c.N < 2 || c.N > 1<<20 || c.R < 1 || c.R > 32 || c.P < 1 || c.P > 16 {
		return nil, errors.New("wallet: unsupported KDF parameters")
	}
	k, err := scrypt.Key(pass, salt, c.N, c.R, c.P, 32)
	// scrypt's work buffer (128*r*N bytes: 256 MiB at the default cost) is garbage as soon as Key returns, but
	// the Go heap would keep it, and a passphrase change runs two derivations back to back (about 520 MiB
	// measured). Return it to the OS now. Every caller holds w.mu, so derivations never run in parallel.
	if 128*int64(c.R)*int64(c.N) >= kdfFreeBytes {
		debug.FreeOSMemory()
	}
	return k, err
}

// kdfFreeBytes: scrypt buffers from this size up are returned to the OS right after a derivation.
const kdfFreeBytes = 64 << 20

func newAEAD(k []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (w *Wallet) seal(pass []byte) (*cryptedSeed, error) {
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	c := &cryptedSeed{KDF: "scrypt", Cipher: "aes-256-gcm", N: ScryptN, R: ScryptR, P: ScryptP, Salt: hex.EncodeToString(salt), Nonce: hex.EncodeToString(nonce)}
	k, err := kdf(pass, c)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(k)
	if err != nil {
		return nil, err
	}
	c.CT = hex.EncodeToString(aead.Seal(nil, nonce, w.seed, aad(w.network)))
	return c, nil
}

func (w *Wallet) open(pass []byte) ([]byte, error) {
	k, err := kdf(pass, w.crypted)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(k)
	if err != nil {
		return nil, err
	}
	nonce, err1 := hex.DecodeString(w.crypted.Nonce)
	ct, err2 := hex.DecodeString(w.crypted.CT)
	if err1 != nil || err2 != nil || len(nonce) != aead.NonceSize() {
		return nil, errors.New("wallet: corrupt encrypted seed")
	}
	seed, err := aead.Open(nil, nonce, ct, aad(w.network))
	if err != nil || len(seed) != 32 {
		return nil, ErrBadPassphrase
	}
	// The seed is authenticated by the passphrase (AES-GCM). The public keys stored beside it are not: callers
	// compare them with the seed (checkPoolLocked), key 0 included, and repair the file on a mismatch.
	return seed, nil
}

// checkPoolLocked compares every public key loaded from wallet.dat with the key the seed gives at that index
// (w.mu held, wallet locked). The file keeps them in clear so that a locked wallet can hand out addresses, and
// nothing authenticates them: whoever can write the file can put keys of his own there. On any mismatch the pool
// is rebuilt from the seed and saved, the seed is wiped and ErrKeypoolTampered is returned: the caller stays
// locked, and the user is told before anything is signed or any change address is used. Addresses a locked
// wallet handed out from a modified file cannot be taken back: the error says so.
// Reported by cezo484, 2026-12-25.
func (w *Wallet) checkPoolLocked(seed []byte) error {
	bad := 0
	fresh := make([]*key, len(w.byIdx))
	for i, k := range w.byIdx {
		d := deriveKey(seed, uint32(i))
		if k == nil || !bytes.Equal(k.pub, d.pub) {
			bad++
		}
		d.priv.Zero()
		d.priv = nil
		fresh[i] = d
	}
	if bad == 0 {
		return nil
	}
	for i := range seed {
		seed[i] = 0
	}
	old, oldKeys := w.byIdx, w.keys
	w.byIdx, w.keys = fresh, make(map[[20]byte]*key, len(fresh))
	for _, k := range fresh {
		w.keys[k.pkh] = k
	}
	if err := w.save(); err != nil {
		w.byIdx, w.keys = old, oldKeys
		return fmt.Errorf("%w (%d of %d keys; the repaired pool could not be saved: %v)", ErrKeypoolTampered, bad, len(fresh), err)
	}
	return fmt.Errorf("%w (%d of %d keys)", ErrKeypoolTampered, bad, len(fresh))
}

// IsEncrypted reports whether the wallet is encrypted.
func (w *Wallet) IsEncrypted() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.crypted != nil
}

// IsLocked reports whether private keys are unavailable.
func (w *Wallet) IsLocked() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.seed == nil
}

// UnlockedUntil returns when an unlocked encrypted wallet relocks (zero when locked or not encrypted).
func (w *Wallet) UnlockedUntil() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.crypted == nil || w.seed == nil {
		return time.Time{}
	}
	return w.until
}

// fillPoolLocked derives keys up to next+size (seed required).
func (w *Wallet) fillPoolLocked(size int) {
	for uint32(len(w.byIdx)) < w.next+uint32(size) {
		w.addKey(w.derive(uint32(len(w.byIdx))))
	}
}

// KeypoolSize returns the number of pre-generated keys not yet handed out.
func (w *Wallet) KeypoolSize() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.byIdx) - int(w.next)
}

// KeypoolRefill tops the key pool up to size (default DefaultKeypoolSize). Requires an unlocked wallet.
func (w *Wallet) KeypoolRefill(size int) error {
	if size <= 0 {
		size = w.poolSize
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seed == nil {
		return ErrLocked
	}
	w.fillPoolLocked(size)
	return w.save()
}

// Encrypt encrypts the seed with pass and locks the wallet. The key pool is filled first so receiving addresses
// stay available while locked.
func (w *Wallet) Encrypt(pass string) error {
	if pass == "" {
		return errors.New("passphrase must not be empty")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.crypted != nil {
		return ErrAlreadyEncrypted
	}
	w.fillPoolLocked(w.poolSize)
	c, err := w.seal([]byte(pass))
	if err != nil {
		return err
	}
	w.crypted = c
	if err := w.save(); err != nil {
		w.crypted = nil
		return err
	}
	w.lockLocked()
	return nil
}

// Unlock decrypts the seed for timeout (then the wallet relocks by itself).
func (w *Wallet) Unlock(pass string, timeout time.Duration) error {
	if timeout <= 0 || timeout > MaxUnlockSeconds*time.Second {
		return fmt.Errorf("timeout must be between 1 and %d seconds", MaxUnlockSeconds)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.crypted == nil {
		return ErrNotEncrypted
	}
	seed, err := w.open([]byte(pass))
	if err != nil {
		return err
	}
	if err := w.checkPoolLocked(seed); err != nil {
		return err
	}
	w.seed = seed
	for _, k := range w.byIdx {
		k.priv = w.derive(k.idx).priv
	}
	if len(w.byIdx)-int(w.next) < w.poolSize {
		w.fillPoolLocked(w.poolSize)
		if err := w.save(); err != nil {
			w.lockLocked()
			return err
		}
	}
	w.until = time.Now().Add(timeout)
	if w.lockTmr != nil {
		w.lockTmr.Stop()
	}
	w.lockTmr = time.AfterFunc(timeout, func() { w.Lock() })
	return nil
}

// Lock forgets the seed and private keys of an encrypted wallet.
func (w *Wallet) Lock() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.crypted == nil {
		return ErrNotEncrypted
	}
	w.lockLocked()
	return nil
}

func (w *Wallet) lockLocked() {
	for i := range w.seed {
		w.seed[i] = 0
	}
	w.seed = nil
	for _, k := range w.byIdx {
		if k.priv != nil {
			k.priv.Zero()
			k.priv = nil
		}
	}
	w.until = time.Time{}
	if w.lockTmr != nil {
		w.lockTmr.Stop()
		w.lockTmr = nil
	}
}

// ChangePassphrase re-encrypts the seed under a new passphrase.
func (w *Wallet) ChangePassphrase(oldPass, newPass string) error {
	if newPass == "" {
		return errors.New("passphrase must not be empty")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.crypted == nil {
		return ErrNotEncrypted
	}
	seed, err := w.open([]byte(oldPass))
	if err != nil {
		return err
	}
	if w.seed == nil {
		if err := w.checkPoolLocked(seed); err != nil {
			return err
		}
	}
	wasLocked := w.seed == nil
	w.seed = seed
	c, err := w.seal([]byte(newPass))
	if err != nil {
		if wasLocked {
			w.lockLocked()
		}
		return err
	}
	old := w.crypted
	w.crypted = c
	serr := w.save() // its own name: an inner "err" here once hid the failure and reported success
	if serr != nil {
		w.crypted = old
	}
	if wasLocked {
		w.lockLocked()
	}
	return serr
}

// Backup copies wallet.dat to dest (a file path, or a directory receiving wallet.dat).
func (w *Wallet) Backup(dest string) error {
	if st, err := os.Stat(dest); err == nil && st.IsDir() {
		dest = filepath.Join(dest, FileName)
	}
	ad, _ := filepath.Abs(dest)
	ap, _ := filepath.Abs(w.path)
	if ad == ap {
		return errors.New("backup destination is the wallet file itself")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	raw, err := os.ReadFile(w.path)
	if err != nil {
		return err
	}
	return writeFileAtomic(dest, raw)
}

// Close stops the relock timer and closes the history file.
func (w *Wallet) Close() error {
	w.mu.Lock()
	if w.lockTmr != nil {
		w.lockTmr.Stop()
	}
	w.mu.Unlock()
	return w.hist.close()
}

func scriptPKH(s []byte) ([20]byte, bool) {
	var pkh [20]byte
	if len(s) != 25 || s[0] != 0x76 || s[1] != 0xa9 || s[2] != 0x14 || s[23] != 0x88 || s[24] != 0xac {
		return pkh, false
	}
	copy(pkh[:], s[3:23])
	return pkh, true
}

// Unspent is a wallet UTXO.
type Unspent struct {
	OutPoint      types.OutPoint
	Address       string
	Value         int64
	Confirmations int64
	Coinbase      bool
	Spendable     bool
	Script        []byte
}

// ListUnspent returns wallet outputs with at least minConf confirmations that are not spent in the mempool.
func (w *Wallet) ListUnspent(minConf int64) []Unspent {
	tip := w.chain.Height()
	maturity := int64(w.chain.Params().CoinbaseMaturity)
	w.mu.Lock()
	keys := make(map[[20]byte]bool, len(w.keys))
	for k := range w.keys {
		keys[k] = true
	}
	w.mu.Unlock()
	var out []Unspent
	w.chain.Utxo().ForEach(func(op types.OutPoint, e store.UtxoEntry) {
		pkh, ok := scriptPKH(e.Script)
		if !ok || !keys[pkh] {
			return
		}
		conf := tip - e.Height + 1
		if conf < minConf {
			return
		}
		u := Unspent{OutPoint: op, Address: consensus.EncodeAddress(pkh, w.chain.Params()), Value: e.Value, Confirmations: conf,
			Coinbase: e.Coinbase, Script: e.Script}
		u.Spendable = !e.Coinbase || tip+1-e.Height >= maturity
		out = append(out, u)
	})
	res := out[:0]
	for _, u := range out {
		if w.pool == nil || !w.pool.IsSpent(u.OutPoint) {
			res = append(res, u)
		}
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Confirmations != res[j].Confirmations {
			return res[i].Confirmations > res[j].Confirmations
		}
		return lessOutPoint(res[i].OutPoint, res[j].OutPoint)
	})
	return res
}

func lessOutPoint(a, b types.OutPoint) bool {
	for i := 31; i >= 0; i-- {
		if a.TxID[i] != b.TxID[i] {
			return a.TxID[i] < b.TxID[i]
		}
	}
	return a.Index < b.Index
}

// Balance returns (spendable confirmed, immature coinbase) amounts in satoshis.
func (w *Wallet) Balance(minConf int64) (spendable, immature int64) {
	for _, u := range w.ListUnspent(minConf) {
		if u.Spendable {
			spendable += u.Value
		} else {
			immature += u.Value
		}
	}
	return
}

// Payment is one output of a multi-recipient send.
type Payment struct {
	Address string
	Amount  int64
}

// MaxPayments bounds the recipients of one sendmany transaction.
const MaxPayments = 1000

// CreateSend builds and signs a transaction paying amount to address (with change back to a new change key).
func (w *Wallet) CreateSend(address string, amount int64) (*types.Tx, int64, error) {
	return w.CreateSendMany([]Payment{{Address: address, Amount: amount}})
}

// CreateSendMany builds and signs one transaction paying every recipient (each address at most once), with change
// back to a new change key. It returns the transaction and its fee.
func (w *Wallet) CreateSendMany(pays []Payment) (*types.Tx, int64, error) {
	if len(pays) == 0 {
		return nil, 0, errors.New("no recipients")
	}
	if len(pays) > MaxPayments {
		return nil, 0, fmt.Errorf("too many recipients (max %d)", MaxPayments)
	}
	var outs []types.TxOut
	var amount int64
	seen := make(map[string]bool, len(pays))
	for _, p := range pays {
		if p.Amount < DustLimit {
			return nil, 0, fmt.Errorf("amount too small for %s", p.Address)
		}
		if seen[p.Address] {
			return nil, 0, fmt.Errorf("duplicated address: %s", p.Address)
		}
		seen[p.Address] = true
		pkh, err := consensus.DecodeAddress(p.Address, w.chain.Params())
		if err != nil {
			return nil, 0, fmt.Errorf("invalid address %s: %w", p.Address, err)
		}
		if p.Amount > consensus.MaxMoney || amount > consensus.MaxMoney-p.Amount {
			return nil, 0, errors.New("amount out of range")
		}
		amount += p.Amount
		outs = append(outs, types.TxOut{Value: p.Amount, ScriptPubKey: consensus.P2PKHScript(pkh)})
	}
	if w.IsLocked() {
		return nil, 0, ErrLocked
	}
	cands := []Unspent{}
	for _, u := range w.ListUnspent(1) {
		if u.Spendable {
			cands = append(cands, u)
		}
	}
	cands = append(cands, w.trustedChange()...)
	// Confirmed coins first, largest first.
	sort.SliceStable(cands, func(i, j int) bool {
		ci, cj := cands[i].Confirmations > 0, cands[j].Confirmations > 0
		if ci != cj {
			return ci
		}
		return cands[i].Value > cands[j].Value
	})
	var sel []Unspent
	var total, fee int64
	for _, u := range cands {
		sel = append(sel, u)
		total += u.Value
		fee = w.fee(len(sel), len(outs)+1)
		if total >= amount+fee {
			break
		}
	}
	if total < amount+fee {
		return nil, 0, ErrInsufficientFunds
	}
	if size := txOverhead + len(sel)*inputSize + (len(outs)+1)*outputSize; size > consensus.MaxTxSize {
		return nil, 0, fmt.Errorf("%w: this amount needs %d inputs (about %d bytes, max %d); send it in several smaller transactions",
			ErrTxTooLarge, len(sel), size, consensus.MaxTxSize)
	}
	tx := &types.Tx{Version: 1}
	for _, u := range sel {
		tx.Inputs = append(tx.Inputs, types.TxIn{Prev: u.OutPoint, Sequence: 0xFFFFFFFF})
	}
	tx.Outputs = append(tx.Outputs, outs...)
	change := total - amount - fee
	if change >= DustLimit {
		cs, err := w.newChangeScript()
		if err != nil {
			return nil, 0, err
		}
		tx.Outputs = append(tx.Outputs, types.TxOut{Value: change, ScriptPubKey: cs})
	} else {
		fee += change
	}
	if err := w.Sign(tx, sel); err != nil {
		return nil, 0, err
	}
	return tx, fee, nil
}

func (w *Wallet) fee(nIn, nOut int) int64 {
	size := int64(txOverhead + nIn*inputSize + nOut*outputSize)
	f := w.FeeRate * size / 1000
	if f < 1000 {
		f = 1000
	}
	return f
}

// Sign signs every input of tx; prevs[i] must describe input i.
func (w *Wallet) Sign(tx *types.Tx, prevs []Unspent) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seed == nil {
		return ErrLocked
	}
	for i := range tx.Inputs {
		pkh, ok := scriptPKH(prevs[i].Script)
		if !ok {
			return errors.New("wallet: cannot sign non-P2PKH input")
		}
		k, ok := w.keys[pkh]
		if !ok || k.priv == nil {
			return errors.New("wallet: key not found")
		}
		ss, err := consensus.SignP2PKH(tx, i, prevs[i].Script, k.priv)
		if err != nil {
			return err
		}
		tx.Inputs[i].ScriptSig = ss
	}
	return nil
}

// trustedChange lists outputs to our keys of our own still-pooled transactions that are not spent in the pool.
func (w *Wallet) trustedChange() []Unspent {
	if w.pool == nil {
		return nil
	}
	w.mu.Lock()
	ids := make([]types.Hash, 0, len(w.sent))
	for id := range w.sent {
		ids = append(ids, id)
	}
	w.mu.Unlock()
	var out []Unspent
	for _, id := range ids {
		tx := w.pool.Get(id)
		if tx == nil { // confirmed (now in the UTXO set) or dropped
			w.mu.Lock()
			delete(w.sent, id)
			w.mu.Unlock()
			continue
		}
		for i, o := range tx.Outputs {
			pkh, ok := scriptPKH(o.ScriptPubKey)
			if !ok || !w.IsMine(pkh) {
				continue
			}
			op := types.OutPoint{TxID: id, Index: uint32(i)}
			if w.pool.IsSpent(op) {
				continue
			}
			out = append(out, Unspent{OutPoint: op, Address: consensus.EncodeAddress(pkh, w.chain.Params()), Value: o.Value,
				Spendable: true, Script: o.ScriptPubKey})
		}
	}
	sort.Slice(out, func(i, j int) bool { return lessOutPoint(out[i].OutPoint, out[j].OutPoint) })
	return out
}

// PendingChange returns the total of trusted unconfirmed change.
func (w *Wallet) PendingChange() int64 {
	var t int64
	for _, u := range w.trustedChange() {
		t += u.Value
	}
	return t
}

// Send creates, signs and submits a payment; returns the txid. Concurrent calls are serialized so they never
// select the same coins. The transaction is recorded durably in the history, so its trusted change survives a
// restart (ResubmitPending).
func (w *Wallet) Send(address string, amount int64) (types.Hash, error) {
	return w.SendMany([]Payment{{Address: address, Amount: amount}})
}

// SendMany is Send with several recipients in one transaction (pool payouts).
func (w *Wallet) SendMany(pays []Payment) (types.Hash, error) {
	if w.pool == nil {
		return types.Hash{}, errors.New("wallet: no mempool")
	}
	w.sendMu.Lock()
	defer w.sendMu.Unlock()
	tx, _, err := w.CreateSendMany(pays)
	if err != nil {
		return types.Hash{}, err
	}
	id := tx.TxID()
	w.mu.Lock()
	w.sent[id] = true
	w.mu.Unlock()
	if err := w.pool.Accept(tx); err != nil {
		w.mu.Lock()
		delete(w.sent, id)
		w.mu.Unlock()
		return types.Hash{}, fmt.Errorf("transaction rejected: %w", err)
	}
	if err := w.recordTx(tx, nil, true); err != nil {
		return id, fmt.Errorf("transaction sent but not recorded in the wallet history: %w", err)
	}
	return id, nil
}
