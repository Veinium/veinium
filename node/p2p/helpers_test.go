package p2p_test

import (
	"testing"

	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/mining"
)

func solveBlock(t *testing.T, b *types.Block) {
	t.Helper()
	if err := mining.SolveDirect(b, 1<<24); err != nil {
		t.Fatal(err)
	}
}
