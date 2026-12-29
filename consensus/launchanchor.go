package consensus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/Veinium/veinium/core/types"
)

// Launch anchor (SPEC §6). LaunchTime alone only constrains the time a miner writes in its own header, so blocks
// stamped "launch + n seconds" could be computed days ahead and released in the launch second. On a network with a
// launch anchor, block 1 must therefore carry something nobody can know before the launch: the header of a real
// Bitcoin block whose own timestamp is at or after LaunchTime. The header is checked for what a light client can
// check without Bitcoin's chain: its proof of work, against a difficulty no lower than half of Bitcoin's difficulty
// when this rule was written. Every later block builds on block 1, so no block of the chain can exist before that
// Bitcoin block does.
//
// A Bitcoin miner sets its header time itself (Bitcoin accepts up to two hours ahead of its nodes' clocks), so the
// qualifying Bitcoin block can appear a little before LaunchTime on the wall clock. That gives no usable head
// start beyond what the time rules already allow: a Veinium block must still be stamped at or after LaunchTime, and
// nodes refuse blocks stamped more than MaxFutureTime ahead of their clock.

const (
	// LaunchAnchorHeight is the only height the rule applies to.
	LaunchAnchorHeight = 1
	// BitcoinHeaderSize is the size of a serialized Bitcoin block header.
	BitcoinHeaderSize = 80
	// launchAnchorBitcoinBits is Bitcoin's difficulty target (nBits) at block 982,144, 2026-12-29. The anchor's
	// target may be at most twice this value (half that difficulty): Bitcoin's difficulty moves a few percent per
	// two-week period, and producing a header at half of it costs half of a Bitcoin block.
	launchAnchorBitcoinBits = 0x170238da
)

// LaunchAnchorMagic starts the anchor's coinbase output data: "VNM" + format version 1.
var LaunchAnchorMagic = []byte{'V', 'N', 'M', 0x01}

var (
	ErrLaunchAnchorMissing = errors.New("launch anchor: block 1 needs exactly one coinbase output carrying a Bitcoin header")
	ErrLaunchAnchorForm    = errors.New("launch anchor: malformed output")
	ErrLaunchAnchorTime    = errors.New("launch anchor: the Bitcoin header is older than the launch time")
	ErrLaunchAnchorWork    = errors.New("launch anchor: the Bitcoin header's difficulty is too low")
	ErrLaunchAnchorPoW     = errors.New("launch anchor: the Bitcoin header's proof of work is invalid")
)

// mainNetLaunchAnchorMaxTarget is the easiest target a mainnet anchor header may have.
func mainNetLaunchAnchorMaxTarget() *big.Int {
	return new(big.Int).Lsh(CompactToBig(launchAnchorBitcoinBits), 1)
}

// LaunchAnchorActive reports whether a block at height must carry the launch anchor.
func (p *Params) LaunchAnchorActive(height int64) bool {
	return p.LaunchAnchorMaxTarget != nil && p.LaunchTime > 0 && height == LaunchAnchorHeight
}

// LaunchAnchorScript is the scriptPubKey of the anchor output: OP_RETURN, then one push of LaunchAnchorMagic
// followed by the 80-byte Bitcoin header. It is unspendable and must carry no value.
func LaunchAnchorScript(btcHeader []byte) []byte {
	data := append(append([]byte(nil), LaunchAnchorMagic...), btcHeader...)
	return append([]byte{0x6a}, PushData(data)...)
}

// launchAnchorPrefix is what every anchor script starts with (the push length is fixed by the header size).
var launchAnchorPrefix = LaunchAnchorScript(make([]byte, BitcoinHeaderSize))[:3+len(LaunchAnchorMagic)]

// CheckLaunchAnchorHeader checks a serialized Bitcoin header as a launch anchor for p: 80 bytes, header time >=
// LaunchTime, a valid target no easier than LaunchAnchorMaxTarget, and sha256d(header) <= target.
func CheckLaunchAnchorHeader(h []byte, p *Params) error {
	if len(h) != BitcoinHeaderSize {
		return fmt.Errorf("%w: a Bitcoin header is %d bytes, got %d", ErrLaunchAnchorForm, BitcoinHeaderSize, len(h))
	}
	if p.LaunchAnchorMaxTarget == nil {
		return errors.New("launch anchor: not used on this network")
	}
	if t := int64(binary.LittleEndian.Uint32(h[68:72])); t < p.LaunchTime {
		return fmt.Errorf("%w: header time %s, launch %s", ErrLaunchAnchorTime,
			time.Unix(t, 0).UTC().Format(time.RFC3339), time.Unix(p.LaunchTime, 0).UTC().Format(time.RFC3339))
	}
	target, err := TargetFromBits(binary.LittleEndian.Uint32(h[72:76]))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrLaunchAnchorWork, err)
	}
	if target.Cmp(p.LaunchAnchorMaxTarget) > 0 {
		return ErrLaunchAnchorWork
	}
	if HashToBig(types.DoubleSHA256(h)).Cmp(target) > 0 {
		return ErrLaunchAnchorPoW
	}
	return nil
}

// LaunchAnchorFromCoinbase returns the Bitcoin header carried by a coinbase: exactly one output must start with
// the anchor prefix, and that output must be exactly an anchor script with zero value.
func LaunchAnchorFromCoinbase(cb *types.Tx) ([]byte, error) {
	var found []byte
	n := 0
	for _, o := range cb.Outputs {
		if !bytes.HasPrefix(o.ScriptPubKey, launchAnchorPrefix) {
			continue
		}
		n++
		if o.Value != 0 || len(o.ScriptPubKey) != len(launchAnchorPrefix)+BitcoinHeaderSize {
			return nil, ErrLaunchAnchorForm
		}
		found = o.ScriptPubKey[len(launchAnchorPrefix):]
	}
	if n != 1 {
		return nil, ErrLaunchAnchorMissing
	}
	return found, nil
}

// CheckLaunchAnchor enforces the rule on block b at height (a no-op at every other height and on networks without
// an anchor).
func CheckLaunchAnchor(b *types.Block, height int64, p *Params) error {
	if !p.LaunchAnchorActive(height) {
		return nil
	}
	if len(b.Txs) == 0 {
		return ErrNoTxs
	}
	h, err := LaunchAnchorFromCoinbase(b.Txs[0])
	if err != nil {
		return err
	}
	return CheckLaunchAnchorHeader(h, p)
}

// SetRehearsalLaunch gives a regtest network the mainnet launch rules, for rehearsals of the launch: no block
// before launchTime, and block 1 anchored to a real Bitcoin header stamped at or after it, with the mainnet
// difficulty bound. Every node of the rehearsal needs the same launchTime.
func SetRehearsalLaunch(p *Params, launchTime int64) {
	p.LaunchTime = launchTime
	p.LaunchAnchorMaxTarget = mainNetLaunchAnchorMaxTarget()
}
