package mempool_test

import (
	"vein/core/types"
	"vein/node/mining"
)

func solve(b *types.Block) error { return mining.SolveDirect(b, 1<<24) }
