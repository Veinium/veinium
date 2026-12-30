package node

import (
	"encoding/hex"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
)

// The header of Bitcoin block 982,144 (stamped 2026-12-29 10:04:39 UTC).
const testBTCHeader = "0000002e300bebd590facb0ed83367a3e54305ce67a2e45674cd000000000000000000000ccb0a84f455bbd7870180a5c13378de41ddfec078ff3e96bb2191318a8a5918b785336bda3802179a1392b3"

func TestLaunchAnchorLine(t *testing.T) {
	h, err := hex.DecodeString(testBTCHeader)
	if err != nil {
		t.Fatal(err)
	}
	b := &types.Block{Txs: []*types.Tx{{Outputs: []types.TxOut{{Value: 1}, {ScriptPubKey: consensus.LaunchAnchorScript(h)}}}}}
	got := launchAnchorLine(b)
	if got != "Bitcoin block 000000000000000000017bfa42d4226bdee9295bcfbe7d8d6c4b40bc4af2a26c stamped 2026-12-29 10:04:39 UTC" {
		t.Fatalf("anchor line: %q", got)
	}
	if got := launchAnchorLine(&types.Block{Txs: []*types.Tx{{Outputs: []types.TxOut{{Value: 1}}}}}); got != "" {
		t.Fatalf("a block without an anchor: %q", got)
	}
	if got := launchAnchorLine(&types.Block{}); got != "" {
		t.Fatalf("an empty block: %q", got)
	}
}
