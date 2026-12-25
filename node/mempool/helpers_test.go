package mempool_test

import (
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/mining"
)

func solve(b *types.Block) error { return mining.SolveDirect(b, 1<<24) }
