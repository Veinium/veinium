package chain

import (
	"encoding/binary"
	"os"
	"path/filepath"

	"github.com/Veinium/veinium/consensus"
)

// Finality hold (private report GHSA-2jxp-w4gf-v8jh, 2026-12-24).
//
// Sticky finality says: this branch is settled, a heavier one that forks below it is refused for good. That is
// only sound while the node has looked at every block it was offered. The light-cache and RandomX DoS policies
// (lightctx_policy.go, randomx_policy.go) set blocks aside unverified when their build budget is spent, and an
// attacker can spend that budget with cheap fakes. A node kept from verifying one valid block K then built on a
// competing block, made that branch final after FinalityDepth blocks, and refused the majority chain (built on K)
// even after the attack had stopped.
//
// Rule: finality does not advance while a block is waiting unverified, nor during FinalityHoldAfterDeferral
// seconds after the last block was deferred or dropped unverified. During a hold the node follows the heaviest
// valid chain like a node without finality, so it rejoins the majority as soon as it can verify K. Blocks that
// are final already stay final. The hold survives a restart (file "finality-hold" in the data directory): a node
// restarted under attack must not settle its branch either.
//
// Cost: whoever can keep a node's build budget spent keeps its finality from advancing. That removes the reorg
// protection finality adds on that node for as long as the attack lasts; it never makes the node accept an
// invalid block, and never splits it from the heaviest chain.
const FinalityHoldAfterDeferral = 3600

const finalityHoldFile = "finality-hold"

// finalityHeldUntil returns the clock value until which finality must not advance (c.mu held).
func (c *Chain) finalityHeldUntil() int64 {
	p := max(c.lp.pressure, c.rx.pressure)
	if p == 0 {
		return c.holdUntil
	}
	return max(c.holdUntil, p+FinalityHoldAfterDeferral)
}

// FinalityHeld reports whether finality is on hold now, and until when.
func (c *Chain) FinalityHeld() (bool, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.finalityHeld(), c.finalityHeldUntil()
}

func (c *Chain) finalityHeld() bool {
	return len(c.lp.deferred) > 0 || len(c.rx.deferred) > 0 || c.Now() < c.finalityHeldUntil()
}

// setApplied is consensus.Chain.SetApplied behind the finality hold (c.mu held). When the hold ends, the next
// applied block settles finality on everything that is deep enough by then.
func (c *Chain) setApplied(idx *consensus.BlockIndex) {
	if c.finalityHeld() {
		c.saveFinalityHold()
		return
	}
	c.cc.SetApplied(idx)
}

// saveFinalityHold writes the end of the hold when it moved by a minute or more (c.mu held). A failed write only
// loses the hold across a restart.
func (c *Chain) saveFinalityHold() {
	until := c.finalityHeldUntil()
	if len(c.lp.deferred) > 0 || len(c.rx.deferred) > 0 {
		until = max(until, c.Now()+FinalityHoldAfterDeferral)
	}
	if until < c.holdSaved+60 {
		return
	}
	if err := os.WriteFile(filepath.Join(c.dir, finalityHoldFile), binary.LittleEndian.AppendUint64(nil, uint64(until)), 0o600); err != nil {
		c.Log.Printf("chain: finality hold not saved: %v", err)
		return
	}
	c.holdSaved = until
}

// loadFinalityHold restores a hold saved by a previous run (called while the chain loads).
func (c *Chain) loadFinalityHold() {
	raw, err := os.ReadFile(filepath.Join(c.dir, finalityHoldFile))
	if err != nil || len(raw) != 8 {
		return
	}
	until := int64(binary.LittleEndian.Uint64(raw))
	// A hold never exceeds its own length: a value further in the future (corrupt file, clock change) is cut down.
	if now := c.Now(); until > now {
		until = min(until, now+FinalityHoldAfterDeferral)
		c.holdUntil, c.holdSaved = until, until
		c.Log.Printf("chain: finality on hold for %d s more (blocks were set aside unverified before the restart)", until-now)
	}
}
