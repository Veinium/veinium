package consensus

import (
	"bytes"
	"errors"
	"fmt"

	"vein/core/types"
)

// Protocol development fund (SPEC §6.1): every block with a non-zero subsidy S, at or above the network's
// activation height, pays F = floor(S * DevFundNumerator / DevFundDenominator) satoshis to the network's fund
// script. Fees are excluded (miners keep 100 % of them). The fund is part of the subsidy, so it changes neither
// the emission nor the 21,024,000 VNM cap.
const (
	DevFundNumerator   int64 = 3
	DevFundDenominator int64 = 100
)

// Development fund addresses (P2PKH, SPEC §6.1).
//
// MainNetDevFundAddress MUST be set before mainnet ships: the address is generated on the owner's PC (never on a
// server) and pasted here. While it holds this placeholder, TestMainnetDevFundAddressSet fails, veiniumd refuses to
// start on mainnet and no mainnet block above genesis can be validated or templated (ErrDevFundUnset).
const MainNetDevFundAddress = "SET-ME-mainnet-development-fund-P2PKH-address"

// TestNetDevFundAddress and RegTestDevFundAddress were generated with vein/hd (BIP44 coin type 1, receive
// addresses 0 and 1 of account 0 of one recovery phrase). The key is kept off-repo.
const (
	TestNetDevFundAddress = "tUn77gwVyCzeTWNZCkFhL7Z7HpKRXKNsrP"
	RegTestDevFundAddress = "tHBaqBBSjdVN1rSnBFdJ5J4BVjoRuABoRC"
)

// Activation heights of the development fund rule: mainnet from the first block after genesis (the launch),
// testnet3 at the algos 8-12 upgrade height (TestNetNewAlgosHeight, so the testnet3 chain mined before it stays
// valid), regtest from height 1.
const (
	MainNetDevFundHeight int64 = 1
	TestNetDevFundHeight       = TestNetNewAlgosHeight
	RegTestDevFundHeight int64 = 1
)

var (
	// ErrDevFund: the coinbase has no output paying at least F to the development fund script (BIP22 reason
	// "bad-cb-devfund").
	ErrDevFund = errors.New("block: coinbase does not pay the development fund (bad-cb-devfund)")
	// ErrDevFundUnset: the network's fund script is not configured (mainnet placeholder address).
	ErrDevFundUnset = errors.New("block: development fund address not configured for this network")
)

// DevFundAmount is floor(subsidy * 3 / 100); 0 when subsidy <= 0. subsidy is at most MaxMoney, so the product
// cannot overflow.
func DevFundAmount(subsidy int64) int64 {
	if subsidy <= 0 {
		return 0
	}
	return subsidy * DevFundNumerator / DevFundDenominator
}

// DevFundActive reports whether the fund rule applies to a block at height.
func (p *Params) DevFundActive(height int64) bool {
	return p.DevFundHeight >= 1 && height >= p.DevFundHeight
}

// DevFundConfigured reports whether the network has a fund script (false only for the mainnet placeholder).
func (p *Params) DevFundConfigured() bool { return len(p.DevFundScript) > 0 }

// DevFundAt is the amount a block at height with final subsidy S must pay to the fund (0 before activation).
func DevFundAt(height, subsidy int64, p *Params) int64 {
	if !p.DevFundActive(height) {
		return 0
	}
	return DevFundAmount(subsidy)
}

// CheckDevFund enforces the fund rule on block b at height whose final subsidy is subsidy (BlockReward): when
// F = DevFundAt(height, subsidy) > 0, at least one coinbase output must have scriptPubKey == p.DevFundScript
// exactly and value >= F. Other outputs are unconstrained here (CheckCoinbaseValue bounds the total).
func CheckDevFund(b *types.Block, height, subsidy int64, p *Params) error {
	f := DevFundAt(height, subsidy, p)
	if f == 0 {
		return nil
	}
	if !p.DevFundConfigured() {
		return ErrDevFundUnset
	}
	if len(b.Txs) == 0 {
		return ErrNoTxs
	}
	for _, o := range b.Txs[0].Outputs {
		if o.Value >= f && bytes.Equal(o.ScriptPubKey, p.DevFundScript) {
			return nil
		}
	}
	return fmt.Errorf("%w: needs %d sat to %x at height %d", ErrDevFund, f, p.DevFundScript, height)
}

// CreateCoinbaseWithDevFund builds the coinbase of a block at height with final subsidy and fees: output 0 pays
// subsidy + fees - F to pkScript, output 1 pays F to the fund script (only when F > 0). Every coinbase builder of
// the node and the tools uses it.
func CreateCoinbaseWithDevFund(height, subsidy, fees int64, pkScript, extra []byte, p *Params) *types.Tx {
	cb := CreateCoinbase(height, subsidy+fees, pkScript, extra)
	if f := DevFundAt(height, subsidy, p); f > 0 && p.DevFundConfigured() {
		cb.Outputs[0].Value -= f
		cb.Outputs = append(cb.Outputs, types.TxOut{Value: f, ScriptPubKey: append([]byte(nil), p.DevFundScript...)})
	}
	return cb
}

// DevFundOutputIndex returns the index of the first coinbase output paying the fund script (-1 if none).
func DevFundOutputIndex(cb *types.Tx, p *Params) int {
	if cb == nil || !p.DevFundConfigured() {
		return -1
	}
	for i, o := range cb.Outputs {
		if bytes.Equal(o.ScriptPubKey, p.DevFundScript) {
			return i
		}
	}
	return -1
}

// devFundScript decodes a network fund address; nil for an unset (placeholder) address.
func devFundScript(addr string, p *Params) []byte {
	pkh, err := DecodeAddress(addr, p)
	if err != nil {
		return nil
	}
	return P2PKHScript(pkh)
}

// mustDevFundScript is devFundScript for the test networks, whose addresses are fixed in the code.
func mustDevFundScript(addr string, p *Params) []byte {
	s := devFundScript(addr, p)
	if s == nil {
		panic("consensus: invalid " + p.Name + " development fund address " + addr)
	}
	return s
}

// DevFundAddress returns the fund address of the network ("" when unset).
func (p *Params) DevFundAddress() string {
	if pkh, ok := ExtractP2PKH(p.DevFundScript); ok {
		return EncodeAddress(pkh, p)
	}
	return ""
}
