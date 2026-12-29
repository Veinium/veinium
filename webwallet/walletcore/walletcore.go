// Package walletcore is the signing logic of the Veinium web wallet. It runs in the browser compiled to
// WebAssembly (webwallet/wasm) and natively in tests, and it reuses the node's own code for everything that
// touches consensus: core/types (transaction serialization), consensus (addresses, P2PKH scripts, legacy
// SIGHASH_ALL signing and verification, coinbase maturity) and hd (BIP39/BIP32/BIP44).
//
// Nothing here talks to the network: the caller gives the UTXOs (from the explorer API) and gets back a signed
// raw transaction to broadcast. Keys exist only in the Session, in the memory of the user's device.
package walletcore

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/hd"
)

// Relay policy of veiniumd's mempool (node/mempool): a wallet must stay inside it or the node refuses the tx.
const (
	MinRelayFeeRate = 1000    // sat per 1000 bytes (mempool.DefaultMinRelayFee)
	MaxFeeRate      = 1000000 // sat per 1000 bytes: refuse absurd fees (0.01 VNM/kB)
	DustLimit       = 546     // smallest standard output (mempool.DustLimit)
	MaxTxSize       = 100000  // mempool.MaxStandardTxSize
	// Size bounds used for the fee (upper bounds, so the fee never falls below the relay minimum):
	txOverhead = 10  // version 4 + locktime 4 + two 1-byte counts
	inputSize  = 149 // outpoint 36 + script len 1 + push(73-byte sig) 74 + push(33-byte key) 34 + sequence 4
	outputSize = 34  // value 8 + script len 1 + P2PKH 25
	// MaxOutputs bounds the recipients of one transaction.
	MaxOutputs = 100
)

var (
	ErrMainnetNotLaunched = fmt.Errorf("mainnet transactions open at the launch (%s UTC)",
		time.Unix(consensus.MainNetLaunchTime, 0).UTC().Format("2006-01-02 15:04"))
	ErrInsufficientFunds = errors.New("insufficient funds for this amount plus the network fee")
	ErrNoSession         = errors.New("wallet is locked")
)

// Now is the clock of the mainnet launch gate (replaced in tests).
var Now = time.Now

// ParamsFor returns the consensus parameters of a network for building transactions. Mainnet is refused before
// its launch time. Addresses are another matter: Open derives mainnet addresses at any time, so that a miner can
// be given a mainnet address before the first block.
func ParamsFor(network string, now time.Time) (*consensus.Params, error) {
	switch network {
	case "mainnet":
		if now.Unix() < consensus.MainNetLaunchTime {
			return nil, ErrMainnetNotLaunched
		}
		return consensus.MainNetParams(), nil
	case "testnet":
		return consensus.TestNetParams(), nil
	case "regtest":
		return consensus.RegTestParams(), nil
	}
	return nil, fmt.Errorf("unknown network %q", network)
}

// NewMnemonic returns a fresh 12- or 24-word recovery phrase from the system CSPRNG (crypto.getRandomValues in
// the browser).
func NewMnemonic(words int) (string, error) { return hd.NewMnemonic(words, rand.Reader) }

// CheckMnemonic validates a recovery phrase and returns it normalized.
func CheckMnemonic(m string) (string, error) {
	n := hd.NormalizeMnemonic(m)
	if err := hd.ValidateMnemonic(n); err != nil {
		return "", err
	}
	return n, nil
}

// ValidateAddress checks that addr is a P2PKH address of network.
func ValidateAddress(addr, network string) error {
	p, err := paramsAnyTime(network)
	if err != nil {
		return err
	}
	addr = strings.TrimSpace(addr)
	if _, err := consensus.DecodeAddress(addr, p); err != nil {
		if errors.Is(err, consensus.ErrAddrVersion) {
			if p.Name == "mainnet" {
				return errors.New("this is not a mainnet address (mainnet addresses start with V)")
			}
			return errors.New("this is not a testnet address (testnet addresses start with t)")
		}
		return errors.New("invalid address (check every character)")
	}
	return nil
}

func paramsAnyTime(network string) (*consensus.Params, error) {
	return ParamsFor(network, time.Unix(consensus.MainNetLaunchTime, 0))
}

// ParseAmount parses a VNM amount ("1", "0.5", "12.34567890") into satoshis, without floating point.
func ParseAmount(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("enter an amount")
	}
	whole, frac, _ := strings.Cut(s, ".")
	if whole == "" {
		whole = "0"
	}
	if len(frac) > 8 {
		return 0, errors.New("at most 8 decimals")
	}
	for _, c := range whole + frac {
		if c < '0' || c > '9' {
			return 0, errors.New("invalid amount")
		}
	}
	if len(whole) > 9 {
		return 0, errors.New("amount too large")
	}
	w, err := strconv.ParseInt(whole, 10, 64)
	if err != nil {
		return 0, errors.New("invalid amount")
	}
	frac += strings.Repeat("0", 8-len(frac))
	f, _ := strconv.ParseInt(frac, 10, 64)
	v := w*consensus.CoinUnit + f
	if v > consensus.MaxMoney {
		return 0, errors.New("amount too large")
	}
	return v, nil
}

// FormatAmount renders satoshis as a VNM string with 8 decimals.
func FormatAmount(sat int64) string {
	sign := ""
	if sat < 0 {
		sign, sat = "-", -sat
	}
	return fmt.Sprintf("%s%d.%08d", sign, sat/consensus.CoinUnit, sat%consensus.CoinUnit)
}

// EstimateSize is the size bound used for fees: 10 + 149 per input + 34 per output.
func EstimateSize(nIn, nOut int) int64 { return int64(txOverhead + nIn*inputSize + nOut*outputSize) }

// FeeFor returns the fee of a transaction of the given shape at feeRate (sat per 1000 bytes), rounded up.
func FeeFor(nIn, nOut int, feeRate int64) int64 {
	size := EstimateSize(nIn, nOut)
	return (feeRate*size + 999) / 1000
}

// ---- session (unlocked wallet)

// Session holds the unlocked account keys of one wallet on one network.
type Session struct {
	params *consensus.Params
	acct   *hd.Account
}

// Info describes an unlocked wallet (no secret).
type Info struct {
	Network     string `json:"network"`
	CoinType    uint32 `json:"coinType"`
	AccountPath string `json:"accountPath"`
	XPub        string `json:"xpub"`
	GapLimit    int    `json:"gapLimit"`
	Maturity    int    `json:"coinbaseMaturity"`
}

// Open validates the phrase and derives account 0 of network. passphrase is the optional BIP39 passphrase
// (NFKD-normalized by the caller). A mainnet wallet opens before the launch too: its addresses can be shown and
// given to a pool, and BuildAndSign refuses to sign until the launch time.
func Open(mnemonic, passphrase, network string) (*Session, error) {
	p, err := paramsAnyTime(network)
	if err != nil {
		return nil, err
	}
	a, err := hd.NewAccountFromMnemonic(mnemonic, passphrase, p, 0)
	if err != nil {
		return nil, err
	}
	return &Session{params: p, acct: a}, nil
}

// Close wipes the keys.
func (s *Session) Close() {
	if s != nil && s.acct != nil {
		s.acct.Zero()
		s.acct = nil
	}
}

// Params returns the session's network parameters.
func (s *Session) Params() *consensus.Params { return s.params }

// Info returns public information about the wallet.
func (s *Session) Info() Info {
	return Info{Network: s.params.Name, CoinType: hd.CoinTypeFor(s.params), AccountPath: hd.FormatPath(hd.AccountPath(s.params, 0)),
		XPub: s.acct.XPub(), GapLimit: hd.GapLimit, Maturity: s.params.CoinbaseMaturity}
}

// Address is one derived address.
type Address struct {
	Address string `json:"address"`
	Chain   uint32 `json:"chain"`
	Index   uint32 `json:"index"`
	Path    string `json:"path"`
}

// Addresses derives count addresses of chain (0 receive, 1 change) from start.
func (s *Session) Addresses(chain, start, count uint32) ([]Address, error) {
	if s == nil || s.acct == nil {
		return nil, ErrNoSession
	}
	if count > 1000 {
		return nil, errors.New("at most 1000 addresses at once")
	}
	out := make([]Address, 0, count)
	for i := start; i < start+count; i++ {
		a, err := s.acct.Address(chain, i)
		if err != nil {
			return nil, err
		}
		out = append(out, Address{Address: a, Chain: chain, Index: i, Path: s.acct.Path(chain, i)})
	}
	return out, nil
}

// ---- building and signing

// UTXO is a spendable output of the wallet, as listed by the explorer (/api/address/{addr}/utxo), plus the
// derivation position of its address.
type UTXO struct {
	TxID          string `json:"txid"`
	Vout          uint32 `json:"vout"`
	Value         int64  `json:"value"` // satoshis
	Address       string `json:"address"`
	Chain         uint32 `json:"chain"`
	Index         uint32 `json:"index"`
	Height        int64  `json:"height"` // -1 while unconfirmed
	Confirmations int64  `json:"confirmations"`
	Coinbase      bool   `json:"coinbase"`
	// Trusted marks an unconfirmed output of the wallet's own transaction (its change), spendable at once.
	Trusted bool `json:"trusted"`
}

// Output is one payment.
type Output struct {
	Address string `json:"address"`
	Value   int64  `json:"value"` // satoshis
}

// SendRequest asks for a signed transaction.
type SendRequest struct {
	UTXOs         []UTXO   `json:"utxos"`
	Outputs       []Output `json:"outputs"`
	FeeRate       int64    `json:"feeRate"` // sat per 1000 bytes
	ChangeAddress string   `json:"changeAddress"`
	ChangeIndex   uint32   `json:"changeIndex"` // position of ChangeAddress on the change chain (m/.../1/i)
	// SendMax spends every spendable UTXO and pays everything minus the fee to the single output (whose Value is
	// ignored).
	SendMax bool `json:"sendMax"`
}

// SignedTx is the result of BuildAndSign.
type SignedTx struct {
	Hex     string   `json:"hex"`
	TxID    string   `json:"txid"`
	Size    int      `json:"size"`
	Fee     int64    `json:"fee"`
	FeeRate int64    `json:"feeRate"`
	Amount  int64    `json:"amount"` // paid to the outputs
	Change  int64    `json:"change"` // 0 when the remainder was too small (added to the fee)
	Inputs  int      `json:"inputs"`
	Outputs []Output `json:"outputs"`
	Spent   []string `json:"spent"` // "txid:vout" of the inputs
}

// Spendable reports whether a UTXO may be spent now: confirmed (or our own trusted change) and, for a
// coinbase, mature (SPEC §6: 100 confirmations; consensus rule tip+1-height >= maturity).
func Spendable(u UTXO, maturity int) bool {
	if u.Confirmations < 1 && !u.Trusted {
		return false
	}
	if u.Coinbase && u.Confirmations < int64(maturity) {
		return false
	}
	return true
}

// Balances sums UTXOs into confirmed (spendable), pending (unconfirmed) and immature (young coinbase).
func Balances(us []UTXO, maturity int) (confirmed, pending, immature int64) {
	for _, u := range us {
		switch {
		case u.Coinbase && u.Confirmations < int64(maturity):
			immature += u.Value
		case u.Confirmations < 1:
			pending += u.Value
		default:
			confirmed += u.Value
		}
	}
	return
}

func (s *Session) checkRequest(r *SendRequest) ([]types.TxOut, int64, error) {
	if r.FeeRate < MinRelayFeeRate {
		r.FeeRate = MinRelayFeeRate
	}
	if r.FeeRate > MaxFeeRate {
		return nil, 0, fmt.Errorf("fee rate too high (max %d sat/kB)", MaxFeeRate)
	}
	if len(r.Outputs) == 0 {
		return nil, 0, errors.New("no recipient")
	}
	if len(r.Outputs) > MaxOutputs {
		return nil, 0, fmt.Errorf("at most %d recipients", MaxOutputs)
	}
	if r.SendMax && len(r.Outputs) != 1 {
		return nil, 0, errors.New("send max needs exactly one recipient")
	}
	var outs []types.TxOut
	var amount int64
	seen := map[string]bool{}
	for _, o := range r.Outputs {
		addr := strings.TrimSpace(o.Address)
		pkh, err := consensus.DecodeAddress(addr, s.params)
		if err != nil {
			return nil, 0, fmt.Errorf("recipient %q: %w", addr, ValidateAddress(addr, s.params.Name))
		}
		if seen[addr] {
			return nil, 0, fmt.Errorf("recipient %s appears twice", addr)
		}
		seen[addr] = true
		if !r.SendMax {
			if o.Value < DustLimit {
				return nil, 0, fmt.Errorf("amount too small: the minimum is %s VNM", FormatAmount(DustLimit))
			}
			if o.Value > consensus.MaxMoney || amount > consensus.MaxMoney-o.Value {
				return nil, 0, errors.New("amount out of range")
			}
			amount += o.Value
		}
		outs = append(outs, types.TxOut{Value: o.Value, ScriptPubKey: consensus.P2PKHScript(pkh)})
	}
	return outs, amount, nil
}

// MaxSendable returns what a send-max to one recipient would pay (0 if the coins do not cover the fee).
func MaxSendable(us []UTXO, feeRate int64, maturity int) int64 {
	if feeRate < MinRelayFeeRate {
		feeRate = MinRelayFeeRate
	}
	var total int64
	n := 0
	for _, u := range us {
		if Spendable(u, maturity) {
			total += u.Value
			n++
		}
	}
	if n == 0 {
		return 0
	}
	v := total - FeeFor(n, 1, feeRate)
	if v < DustLimit {
		return 0
	}
	return v
}

// BuildAndSign selects coins, builds the transaction (payments, then change if not dust), signs every input
// with the key of its address and verifies each signature with the consensus verifier before returning.
func (s *Session) BuildAndSign(r SendRequest) (*SignedTx, error) {
	if s == nil || s.acct == nil {
		return nil, ErrNoSession
	}
	if _, err := ParamsFor(s.params.Name, Now()); err != nil {
		return nil, err
	}
	outs, amount, err := s.checkRequest(&r)
	if err != nil {
		return nil, err
	}
	var cands []UTXO
	seenIn := map[string]bool{}
	for _, u := range r.UTXOs {
		key := fmt.Sprintf("%s:%d", strings.ToLower(u.TxID), u.Vout)
		if seenIn[key] || u.Value <= 0 || !Spendable(u, s.params.CoinbaseMaturity) {
			continue
		}
		seenIn[key] = true
		cands = append(cands, u)
	}
	// Confirmed coins first, largest first (fewest inputs); ties broken by outpoint for determinism.
	sort.SliceStable(cands, func(i, j int) bool {
		ci, cj := cands[i].Confirmations > 0, cands[j].Confirmations > 0
		if ci != cj {
			return ci
		}
		if cands[i].Value != cands[j].Value {
			return cands[i].Value > cands[j].Value
		}
		if cands[i].TxID != cands[j].TxID {
			return cands[i].TxID < cands[j].TxID
		}
		return cands[i].Vout < cands[j].Vout
	})
	var sel []UTXO
	var total, fee int64
	if r.SendMax {
		sel = cands
		for _, u := range sel {
			total += u.Value
		}
		fee = FeeFor(len(sel), 1, r.FeeRate)
		amount = total - fee
		if len(sel) == 0 || amount < DustLimit {
			return nil, ErrInsufficientFunds
		}
		outs[0].Value = amount
	} else {
		for _, u := range cands {
			sel = append(sel, u)
			total += u.Value
			fee = FeeFor(len(sel), len(outs)+1, r.FeeRate)
			if total >= amount+fee {
				break
			}
		}
		if total < amount+fee {
			return nil, ErrInsufficientFunds
		}
	}
	if EstimateSize(len(sel), len(outs)+1) > MaxTxSize {
		return nil, errors.New("this payment needs too many small coins for one transaction: send a smaller amount first")
	}
	tx := &types.Tx{Version: 1}
	for _, u := range sel {
		id, err := types.HashFromString(u.TxID)
		if err != nil {
			return nil, fmt.Errorf("bad txid %q", u.TxID)
		}
		tx.Inputs = append(tx.Inputs, types.TxIn{Prev: types.OutPoint{TxID: id, Index: u.Vout}, Sequence: 0xFFFFFFFF})
	}
	tx.Outputs = outs
	change := int64(0)
	if !r.SendMax {
		change = total - amount - fee
		if change >= DustLimit {
			pkh, err := consensus.DecodeAddress(strings.TrimSpace(r.ChangeAddress), s.params)
			if err != nil {
				return nil, errors.New("invalid change address")
			}
			if mine, err := s.acct.Address(hd.Internal, r.ChangeIndex); err != nil || mine != strings.TrimSpace(r.ChangeAddress) {
				return nil, errors.New("the change address does not belong to this wallet")
			}
			tx.Outputs = append(tx.Outputs, types.TxOut{Value: change, ScriptPubKey: consensus.P2PKHScript(pkh)})
		} else {
			fee += change
			change = 0
		}
	}
	// sign
	scripts := make([][]byte, len(sel))
	for i, u := range sel {
		k, err := s.acct.Key(u.Chain, u.Index)
		if err != nil {
			return nil, err
		}
		pkh := k.PubKeyHash()
		if consensus.EncodeAddress(pkh, s.params) != u.Address {
			k.Zero()
			return nil, fmt.Errorf("coin %s:%d does not belong to this wallet (address %s is not at %s)", u.TxID, u.Vout, u.Address, s.acct.Path(u.Chain, u.Index))
		}
		scripts[i] = consensus.P2PKHScript(pkh)
		priv, err := k.PrivKey()
		k.Zero()
		if err != nil {
			return nil, err
		}
		ss, err := consensus.SignP2PKH(tx, i, scripts[i], priv)
		priv.Zero()
		if err != nil {
			return nil, err
		}
		tx.Inputs[i].ScriptSig = ss
	}
	for i := range tx.Inputs {
		if err := consensus.VerifyP2PKH(tx, i, scripts[i]); err != nil {
			return nil, fmt.Errorf("self-check failed on input %d: %w", i, err)
		}
	}
	raw := tx.Bytes()
	// round trip through the node's parser and check the relay fee against the real size
	back, err := types.DeserializeTx(bytes.NewReader(raw))
	if err != nil || !bytes.Equal(back.Bytes(), raw) {
		return nil, errors.New("self-check failed: serialization")
	}
	if fee*1000 < MinRelayFeeRate*int64(len(raw)) {
		return nil, errors.New("self-check failed: fee below the relay minimum")
	}
	res := &SignedTx{Hex: hex.EncodeToString(raw), TxID: tx.TxID().String(), Size: len(raw), Fee: fee, FeeRate: r.FeeRate,
		Amount: amount, Change: change, Inputs: len(sel)}
	for i, o := range tx.Outputs[:len(outs)] {
		res.Outputs = append(res.Outputs, Output{Address: strings.TrimSpace(r.Outputs[i].Address), Value: o.Value})
	}
	for _, u := range sel {
		res.Spent = append(res.Spent, fmt.Sprintf("%s:%d", strings.ToLower(u.TxID), u.Vout))
	}
	return res, nil
}
