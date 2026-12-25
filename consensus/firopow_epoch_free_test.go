package consensus

import (
	"testing"

	"github.com/Veinium/veinium/core/types"
)

// Below FiroPowMinParentFrom the firopow parent epoch must not depend on the parent height recorded for an earlier
// firopow block: that height comes from the AuxPoW, which the block hash does not cover, so two nodes can hold
// different values for one block (GHSA-6v9g-vm28-hgqf: lockout of honest Firo parents, and a chain split).
func TestFiroPowEpochIgnoresRecordedParentHeight(t *testing.T) {
	mk := func(height uint32) *types.AuxPow {
		hdr := make([]byte, ParentHeaderLenKawPow)
		hdr[80], hdr[81], hdr[82], hdr[83] = byte(height), byte(height>>8), byte(height>>16), byte(height>>24)
		return &types.AuxPow{ParentHeader: hdr}
	}
	tp := TestNetParams()
	h := tp.FiroPowMinParentFrom - 100
	if h < 1 {
		t.Skip("no height below FiroPowMinParentFrom on this network")
	}
	// The same chain as seen by two nodes that stored different proofs for the last firopow block
	// (Firo epochs 648 and 654), and by a node whose last firopow parents drifted to epoch 654.
	for _, recorded := range []int64{648 * 1300, 652 * 1300, 654 * 1300} {
		prev := &BlockIndex{Height: h, Algo: types.AlgoFiroPow, HasAuxPow: true, ParentHeight: recorded}
		for _, parent := range []uint32{1205100, 648 * 1300, 654 * 1300} { // honest terminal epoch 650, and both others
			if err := checkFiroPowContext(mk(parent), prev, tp); err != nil {
				t.Fatalf("recorded parent height %d, new parent %d: %v", recorded, parent, err)
			}
		}
	}
	// The epoch bound itself still holds.
	if err := checkFiroPowContext(mk(4_000_000_000), &BlockIndex{Height: h}, tp); err == nil {
		t.Fatal("parent above the maximum firopow height accepted")
	}
}
