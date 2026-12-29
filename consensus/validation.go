package consensus

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/Veinium/veinium/core/types"
)

var (
	ErrBadAlgo          = errors.New("block: unknown algo")
	ErrAlgoDisabled     = errors.New("block: algo not enabled on this network at this height")
	ErrNoTxs            = errors.New("block: no transactions")
	ErrBlockTooLarge    = errors.New("block: too large")
	ErrFirstNotCoinbase = errors.New("block: first tx is not coinbase")
	ErrMultiCoinbase    = errors.New("block: more than one coinbase")
	ErrBadMerkleRoot    = errors.New("block: merkle root mismatch")
	ErrDuplicateTx      = errors.New("block: duplicate transaction")
	ErrPrevMismatch     = errors.New("block: prev hash does not match parent")
	ErrBadBits          = errors.New("block: incorrect difficulty bits")
	ErrTimeTooOld       = errors.New("block: time not after median time past")
	ErrTimeTooNew       = errors.New("block: time too far in the future")
	ErrBeforeLaunch     = errors.New("block: time before the network launch")
	ErrMaxConsecutive   = errors.New("block: too many consecutive blocks of the same algo")
	ErrBadHeight        = errors.New("block: coinbase does not start with BIP34 height")
	ErrNonFinalTx       = errors.New("block: contains a non-final transaction")
	ErrCoinbaseValue    = errors.New("block: coinbase pays more than reward + fees")
	ErrNoParent         = errors.New("block: missing parent")

	ErrTxNoInputs       = errors.New("tx: no inputs")
	ErrTxNoOutputs      = errors.New("tx: no outputs")
	ErrTxTooLarge       = errors.New("tx: too large")
	ErrTxBadValue       = errors.New("tx: output value out of range")
	ErrTxDupInput       = errors.New("tx: duplicate input")
	ErrTxCoinbaseScript = errors.New("tx: coinbase scriptSig length out of [2,100]")
	ErrTxNullPrevout    = errors.New("tx: null prevout in non-coinbase")
)

// CheckHeaderPow checks the proof of work of a header: direct (algo hash over the 80-byte header, Direct algos
// only) or AuxPoW (SPEC §3). bits must be valid and not easier than the algo's powLimit. Algos never enabled on the
// network are rejected here, before any hashing (the height-dependent rule is in CheckHeaderContextual).
func CheckHeaderPow(h *types.Header, aux *types.AuxPow, p *Params) error {
	algo := h.Algo()
	if !types.ValidAlgo(algo) {
		return ErrBadAlgo
	}
	if !p.AlgoEverEnabled(algo) {
		return fmt.Errorf("%w: %s", ErrAlgoDisabled, types.AlgoName(algo))
	}
	if h.IsAuxPow() {
		return CheckAuxPowHeader(h, aux, p)
	}
	if aux != nil {
		return ErrAuxDataOnDirect
	}
	if !types.AlgoDirect(algo) {
		return fmt.Errorf("%w (%s)", ErrAuxDirectKawPow, types.AlgoName(algo))
	}
	target, err := targetForAlgo(h.Bits, algo, p)
	if err != nil {
		return err
	}
	ok, err := powVerify(algo, h.Bytes(), target)
	if err != nil {
		return err
	}
	if !ok {
		return ErrHighHash
	}
	return nil
}

// CheckBlockSanity performs context-free block checks: pow (direct or auxpow), at least one tx, coinbase first and
// only first, tx sanity, no duplicate txids, merkle root, size.
func CheckBlockSanity(b *types.Block, p *Params) error {
	if err := CheckHeaderPow(&b.Header, b.AuxPow, p); err != nil {
		return err
	}
	if len(b.Txs) == 0 {
		return ErrNoTxs
	}
	if len(b.Txs) > MaxBlockSize/10 || len(b.Bytes()) > MaxBlockSize {
		return ErrBlockTooLarge
	}
	if !b.Txs[0].IsCoinbase() {
		return ErrFirstNotCoinbase
	}
	seen := make(map[types.Hash]struct{}, len(b.Txs))
	hs := make([]types.Hash, len(b.Txs))
	for i, tx := range b.Txs {
		if i > 0 && tx.IsCoinbase() {
			return ErrMultiCoinbase
		}
		if err := CheckTxSanity(tx); err != nil {
			return fmt.Errorf("tx %d: %w", i, err)
		}
		id := tx.TxID()
		if _, dup := seen[id]; dup {
			return ErrDuplicateTx
		}
		seen[id] = struct{}{}
		hs[i] = id
	}
	if types.MerkleRoot(hs) != b.Header.MerkleRoot {
		return ErrBadMerkleRoot
	}
	return nil
}

// CheckHeaderContextual checks a header against its parent: algo, bits == NextBits (LWMA per algo), time >
// median time past, time <= now + MaxFutureTime, and MaxConsecutive (invalid if the MaxConsecutive previous
// blocks all use the same algo). now is the network-adjusted time (pass a huge value when re-loading own blocks).
func CheckHeaderContextual(h *types.Header, prev *BlockIndex, p *Params, now int64) error {
	if prev == nil {
		return ErrNoParent
	}
	if h.PrevBlock != prev.Hash {
		return ErrPrevMismatch
	}
	algo := h.Algo()
	if !types.ValidAlgo(algo) {
		return ErrBadAlgo
	}
	if !p.AlgoEnabled(algo, prev.Height+1) {
		return fmt.Errorf("%w: %s at height %d", ErrAlgoDisabled, types.AlgoName(algo), prev.Height+1)
	}
	if want := NextBits(prev, algo, p); h.Bits != want {
		return fmt.Errorf("%w: got %08x want %08x", ErrBadBits, h.Bits, want)
	}
	if p.LaunchTime > 0 && int64(h.Time) < p.LaunchTime {
		return fmt.Errorf("%w (launch %s)", ErrBeforeLaunch, time.Unix(p.LaunchTime, 0).UTC().Format(time.RFC3339))
	}
	if int64(h.Time) <= prev.MedianTimePast() {
		return ErrTimeTooOld
	}
	if int64(h.Time) > now+p.MaxFutureTime {
		return ErrTimeTooNew
	}
	// MaxConsecutive (6, unchanged for 8 algos: at a 1/8 share six in a row happen by chance about once per 33k
	// blocks per algo) needs a second algo to alternate with, so it only applies with >= 2 enabled algos.
	if p.MaxConsecutive > 0 && p.NumEnabled(prev.Height+1) >= 2 {
		n := 0
		for x := prev; x != nil && n < p.MaxConsecutive && x.Algo == algo; x = x.Parent {
			n++
		}
		if n >= p.MaxConsecutive {
			return ErrMaxConsecutive
		}
	}
	return nil
}

// CheckContextual = CheckHeaderContextual + BIP34 height in the coinbase + transaction finality (locktime vs
// height / median time past) + the development fund output (CheckDevFund). Coinbase value and UTXO checks are the
// node's job (see CheckCoinbaseValue).
func CheckContextual(b *types.Block, prev *BlockIndex, p *Params, now int64) error {
	if err := CheckHeaderContextual(&b.Header, prev, p, now); err != nil {
		return err
	}
	if err := CheckAuxContextual(&b.Header, b.AuxPow, prev, p); err != nil {
		return err
	}
	if len(b.Txs) == 0 || !b.Txs[0].IsCoinbase() {
		return ErrFirstNotCoinbase
	}
	height := prev.Height + 1
	if !bytes.HasPrefix(b.Txs[0].Inputs[0].ScriptSig, BIP34HeightScript(height)) {
		return ErrBadHeight
	}
	if height >= p.CoinbaseNoAuxMagicHeight && bytes.Contains(b.Txs[0].Inputs[0].ScriptSig, MergedMiningMagic) {
		return ErrCoinbaseAuxMagic
	}
	if height >= p.MaxTxSizeHeight {
		for _, tx := range b.Txs[1:] {
			if len(tx.Bytes()) > MaxTxSize {
				return fmt.Errorf("%w: %d bytes (max %d)", ErrTxTooLarge, len(tx.Bytes()), MaxTxSize)
			}
		}
	}
	mtp := prev.MedianTimePast()
	for _, tx := range b.Txs {
		if !IsFinalTx(tx, height, mtp) {
			return ErrNonFinalTx
		}
	}
	if err := CheckLaunchAnchor(b, height, p); err != nil {
		return err
	}
	// Development fund (SPEC §6.1): needs only the subsidy, so it is checked here, before any UTXO work.
	return CheckDevFund(b, height, BlockReward(prev, b.Header.Algo(), p), p)
}

// CheckCoinbaseValue enforces coinbase value <= reward + fees (SPEC §6). The development fund output counts in
// the coinbase value (it is part of the reward); CheckDevFund enforces its presence.
func CheckCoinbaseValue(b *types.Block, reward, fees int64) error {
	if len(b.Txs) == 0 {
		return ErrNoTxs
	}
	var sum int64
	for _, o := range b.Txs[0].Outputs {
		sum += o.Value
		if o.Value < 0 || sum > MaxMoney {
			return ErrTxBadValue
		}
	}
	if sum > reward+fees {
		return ErrCoinbaseValue
	}
	return nil
}

// IsFinalTx is Bitcoin's locktime rule (BIP113: time locks compare against median time past).
func IsFinalTx(tx *types.Tx, height, blockTime int64) bool {
	if tx.LockTime == 0 {
		return true
	}
	lt := int64(tx.LockTime)
	limit := blockTime
	if lt < 500_000_000 {
		limit = height
	}
	if lt < limit {
		return true
	}
	for _, in := range tx.Inputs {
		if in.Sequence != 0xFFFFFFFF {
			return false
		}
	}
	return true
}

// CheckTxSanity performs context-free transaction checks.
func CheckTxSanity(tx *types.Tx) error {
	if tx == nil || len(tx.Inputs) == 0 {
		return ErrTxNoInputs
	}
	if len(tx.Outputs) == 0 {
		return ErrTxNoOutputs
	}
	if len(tx.Bytes()) > MaxBlockSize {
		return ErrTxTooLarge
	}
	var total int64
	for _, o := range tx.Outputs {
		if o.Value < 0 || o.Value > MaxMoney {
			return ErrTxBadValue
		}
		total += o.Value
		if total > MaxMoney {
			return ErrTxBadValue
		}
	}
	seen := make(map[types.OutPoint]struct{}, len(tx.Inputs))
	for _, in := range tx.Inputs {
		if _, dup := seen[in.Prev]; dup {
			return ErrTxDupInput
		}
		seen[in.Prev] = struct{}{}
	}
	if tx.IsCoinbase() {
		if n := len(tx.Inputs[0].ScriptSig); n < 2 || n > 100 {
			return ErrTxCoinbaseScript
		}
		return nil
	}
	for _, in := range tx.Inputs {
		if in.Prev.IsNull() {
			return ErrTxNullPrevout
		}
	}
	return nil
}

// ---- BIP34 / coinbase helpers

// scriptNum encodes v as a Bitcoin CScriptNum (minimal little-endian, sign bit in the top byte).
func scriptNum(v int64) []byte {
	if v == 0 {
		return nil
	}
	neg := v < 0
	u := uint64(v)
	if neg {
		u = uint64(-v)
	}
	var out []byte
	for u > 0 {
		out = append(out, byte(u))
		u >>= 8
	}
	if out[len(out)-1]&0x80 != 0 {
		if neg {
			out = append(out, 0x80)
		} else {
			out = append(out, 0x00)
		}
	} else if neg {
		out[len(out)-1] |= 0x80
	}
	return out
}

// BIP34HeightScript returns `CScript() << height` (OP_0, OP_1..OP_16, or a minimal push).
func BIP34HeightScript(height int64) []byte {
	if height == 0 {
		return []byte{0x00}
	}
	if height >= 1 && height <= 16 {
		return []byte{byte(0x50 + height)}
	}
	n := scriptNum(height)
	return append([]byte{byte(len(n))}, n...)
}

// ParseBIP34Height parses the height at the start of a coinbase scriptSig (inverse of BIP34HeightScript).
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
	case op >= 0x01 && op <= 0x08:
		n := int(op)
		if len(script) < 1+n {
			return 0, false
		}
		b := script[1 : 1+n]
		var v uint64
		for i := n - 1; i >= 0; i-- {
			v = v<<8 | uint64(b[i])
		}
		if b[n-1]&0x80 != 0 { // negative heights are not heights
			return 0, false
		}
		return int64(v), true
	}
	return 0, false
}

// PushData returns a minimal script push of data.
func PushData(data []byte) []byte {
	n := len(data)
	var out []byte
	switch {
	case n < 0x4c:
		out = []byte{byte(n)}
	case n <= 0xff:
		out = []byte{0x4c, byte(n)}
	case n <= 0xffff:
		out = []byte{0x4d, byte(n), byte(n >> 8)}
	default:
		out = []byte{0x4e, byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24)}
	}
	return append(out, data...)
}

// CreateCoinbase builds a coinbase paying value to pkScript; scriptSig = BIP34 height || extra (padded to 2 bytes).
func CreateCoinbase(height, value int64, pkScript, extra []byte) *types.Tx {
	ss := append(BIP34HeightScript(height), extra...)
	for len(ss) < 2 {
		ss = append(ss, 0x00)
	}
	return &types.Tx{
		Version: 1,
		Inputs: []types.TxIn{{
			Prev:      types.OutPoint{Index: 0xFFFFFFFF},
			ScriptSig: ss,
			Sequence:  0xFFFFFFFF,
		}},
		Outputs: []types.TxOut{{Value: value, ScriptPubKey: append([]byte(nil), pkScript...)}},
	}
}
