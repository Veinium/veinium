package consensus

import (
	"os"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

// TestMineGenesis re-mines the genesis blocks of every network (first valid nonce from 0) and prints the values
// to paste into params.go. Run with: VEINIUM_MINE_GENESIS=1 go test -run TestMineGenesis -v ./consensus/
func TestMineGenesis(t *testing.T) {
	if os.Getenv("VEINIUM_MINE_GENESIS") != "1" {
		t.Skip("set VEINIUM_MINE_GENESIS=1 to re-mine the genesis blocks")
	}
	for _, n := range []struct {
		name string
		bits uint32
	}{
		{"mainnet", mainNetPowLimitBits[types.AlgoSHA256D]},
		{"testnet", testNetPowLimitBits[types.AlgoSHA256D]},
		{"regtest", regTestPowLimitBits[types.AlgoSHA256D]},
	} {
		msg := genesisNonces[n.name].message
		b := BuildGenesisWithMessage(msg, n.bits, 0, true)
		t.Logf("%s: msg=%q bits=%08x nonce=%d hash=%s merkle=%s", n.name, msg, n.bits, b.Header.Nonce, b.Hash(),
			b.Header.MerkleRoot)
	}
}
