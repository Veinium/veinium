package p2p_test

import (
	"testing"

	"vein/core/types"
	"vein/node/mining"
)

func solveBlock(t *testing.T, b *types.Block) {
	t.Helper()
	if err := mining.SolveDirect(b, 1<<24); err != nil {
		t.Fatal(err)
	}
}
