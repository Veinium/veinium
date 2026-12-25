package hd

import (
	"errors"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/Veinium/veinium/consensus"
)

// CoinType is Veinium's BIP44 coin type on mainnet: 0x564E4D, "VNM" read as ASCII (5656141).
//
// PROVISIONAL: SLIP-0044 has no Veinium entry yet (the registry has no free number below 1000, and recent
// registrations use the ticker-as-ASCII convention). Registering it is a pull request to satoshilabs/slips;
// until it is merged this value may still change, and it is defined only here (SPEC §13).
const CoinType uint32 = 0x564E4D

// TestCoinType is the coin type of every test network (testnet, regtest), as SLIP-0044 reserves 1 for them, so
// test keys can never be mistaken for mainnet keys.
const TestCoinType uint32 = 1

// GapLimit is the number of consecutive unused addresses after which a wallet stops scanning a chain (BIP44).
const GapLimit = 20

// Chains of an account.
const (
	External uint32 = 0 // receiving addresses
	Internal uint32 = 1 // change addresses
)

// CoinTypeFor returns the BIP44 coin type of a network.
func CoinTypeFor(p *consensus.Params) uint32 {
	if p.Name == "mainnet" {
		return CoinType
	}
	return TestCoinType
}

// AccountPath returns m/44'/coin'/account'.
func AccountPath(p *consensus.Params, account uint32) []uint32 {
	return []uint32{44 + HardenedOffset, CoinTypeFor(p) + HardenedOffset, account + HardenedOffset}
}

// Account is one BIP44 account of a wallet (m/44'/coin'/account'), with its two chains.
type Account struct {
	Params *consensus.Params
	Index  uint32
	key    *ExtendedKey    // account key (private, or public for a watch-only account)
	chains [2]*ExtendedKey // m/.../0 and m/.../1
}

// NewAccount derives account `index` from a BIP39 seed for network p.
func NewAccount(seed []byte, p *consensus.Params, index uint32) (*Account, error) {
	if index >= HardenedOffset {
		return nil, errors.New("hd: account index out of range")
	}
	m, err := NewMaster(seed)
	if err != nil {
		return nil, err
	}
	defer m.Zero()
	ak, err := m.Derive(AccountPath(p, index))
	if err != nil {
		return nil, err
	}
	a := &Account{Params: p, Index: index, key: ak}
	for c := External; c <= Internal; c++ {
		if a.chains[c], err = ak.Child(c); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// NewAccountFromMnemonic validates the phrase and derives the account.
func NewAccountFromMnemonic(mnemonic, passphrase string, p *consensus.Params, index uint32) (*Account, error) {
	seed, err := SeedChecked(mnemonic, passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return NewAccount(seed, p, index)
}

// XPub returns the account's extended public key (watch-only export).
func (a *Account) XPub() string { return a.key.Neuter().Serialize(a.Params.Name != "mainnet") }

// Path returns the full path of address (chain, i).
func (a *Account) Path(chain, i uint32) string {
	return FormatPath(append(AccountPath(a.Params, a.Index), chain, i))
}

// Key derives the key of address (chain, i).
func (a *Account) Key(chain, i uint32) (*ExtendedKey, error) {
	if chain > Internal {
		return nil, fmt.Errorf("hd: chain must be 0 (receive) or 1 (change)")
	}
	if i >= HardenedOffset {
		return nil, errors.New("hd: address index out of range")
	}
	return a.chains[chain].Child(i)
}

// Address returns the P2PKH address of (chain, i) in the node's encoding (consensus.EncodeAddress).
func (a *Account) Address(chain, i uint32) (string, error) {
	k, err := a.Key(chain, i)
	if err != nil {
		return "", err
	}
	return consensus.EncodeAddress(k.PubKeyHash(), a.Params), nil
}

// PrivKey returns the private key of (chain, i).
func (a *Account) PrivKey(chain, i uint32) (*secp256k1.PrivateKey, error) {
	k, err := a.Key(chain, i)
	if err != nil {
		return nil, err
	}
	defer k.Zero()
	return k.PrivKey()
}

// Zero wipes the account's private material.
func (a *Account) Zero() {
	a.key.Zero()
	for _, c := range a.chains {
		if c != nil {
			c.Zero()
		}
	}
}
