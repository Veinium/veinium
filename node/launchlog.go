package node

import (
	"encoding/binary"
	"log"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
)

// launchLogger writes one log line when the launch block (the block that carries the Bitcoin header) joins or
// leaves the best chain, whether this node made it (launchblock) or received it from a peer. Logging only.
type launchLogger struct {
	p   *consensus.Params
	log *log.Logger
}

// launchAnchorLine describes the anchor of a launch block, or "" when the block carries none.
func launchAnchorLine(b *types.Block) string {
	if len(b.Txs) == 0 {
		return ""
	}
	h, err := consensus.LaunchAnchorFromCoinbase(b.Txs[0])
	if err != nil || len(h) != consensus.BitcoinHeaderSize {
		return ""
	}
	t := time.Unix(int64(binary.LittleEndian.Uint32(h[68:72])), 0).UTC()
	return "Bitcoin block " + types.DoubleSHA256(h).String() + " stamped " + t.Format("2006-01-02 15:04:05 UTC")
}

func (l launchLogger) BlockConnected(b *types.Block, idx *consensus.BlockIndex) {
	if !l.p.LaunchAnchorActive(idx.Height) {
		return
	}
	if a := launchAnchorLine(b); a != "" {
		l.log.Printf("chain: launch block %s connected at height %d, anchored to %s: mining is open", b.Hash(), idx.Height, a)
	}
}

func (l launchLogger) BlockDisconnected(b *types.Block, idx *consensus.BlockIndex) {
	if l.p.LaunchAnchorActive(idx.Height) {
		l.log.Printf("chain: launch block %s disconnected at height %d (reorganisation)", b.Hash(), idx.Height)
	}
}
