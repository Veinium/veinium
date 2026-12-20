package consensus

import (
	"encoding/binary"
	"fmt"

	"vein/core/types"
	"vein/pow"
)

// Context rules of the 2026-12-16 algos (SPEC §3.5). Both run in CheckAuxContextual, before any parent PoW work.

// MaxOdocryptParentDrift bounds |parent nTime - Veinium header time| for odocrypt AuxPoW parents (seconds). The
// Odocrypt key is derived from the parent's own nTime (DigiByte: nTime - nTime % 10 days); without this rule a
// miner could keep one fixed key for ever (an old DigiByte timestamp), which is exactly what DigiByte's key rotation
// exists to prevent (fixed-function hardware). With it the key follows real time, as on DigiByte.
const MaxOdocryptParentDrift = 2 * 3600

// MaxFiroPowEpochDelta bounds |epoch(new firopow parent) - epoch(last firopow parent on our chain)| (DoS: every new
// epoch forces a light-cache build). Firo mainnet clamps every block from height 1,205,100 to epoch 650, so honest
// parents never change epoch any more; the first firopow aux block of a chain may use any epoch (<= 926).
const MaxFiroPowEpochDelta = 2

func checkOdocryptContext(h *types.Header, aux *types.AuxPow) error {
	if len(aux.ParentHeader) != ParentHeaderLenStd {
		return fmt.Errorf("%w: %d for odocrypt", ErrAuxParentHeader, len(aux.ParentHeader))
	}
	pt := int64(binary.LittleEndian.Uint32(aux.ParentHeader[68:72]))
	if d := pt - int64(h.Time); d > MaxOdocryptParentDrift || d < -MaxOdocryptParentDrift {
		return fmt.Errorf("%w: odocrypt parent %d, block %d", ErrAuxParentTime, pt, h.Time)
	}
	return nil
}

// FiroPowParentEpoch returns the (clamped) FiroPoW epoch of a firopow parent header, -1 if malformed or if its height
// is above pow.FiroPowMaxHeight.
func FiroPowParentEpoch(aux *types.AuxPow) int {
	if aux == nil || len(aux.ParentHeader) != ParentHeaderLenKawPow {
		return -1
	}
	h := binary.LittleEndian.Uint32(aux.ParentHeader[80:84])
	if h > pow.FiroPowMaxHeight {
		return -1
	}
	return pow.FiroPowEpoch(h)
}

// progPowParentEpoch returns the epoch of a kawpow-format parent and the largest acceptable epoch for its algo.
func progPowParentEpoch(algo int, aux *types.AuxPow) (epoch, maxEpoch int) {
	if algo == types.AlgoFiroPow {
		return FiroPowParentEpoch(aux), pow.FiroPowMaxEpoch
	}
	return KawPowParentEpoch(aux), pow.KawPowMaxEpoch
}

func checkFiroPowContext(aux *types.AuxPow, prev *BlockIndex, p *Params) error {
	e := FiroPowParentEpoch(aux)
	if e < 0 || e > pow.FiroPowMaxEpoch {
		return ErrAuxKawPowEpoch
	}
	if p != nil && p.FiroPowMinParentHeight > 0 && prev.Height+1 >= p.FiroPowMinParentFrom {
		if ph := int64(binary.LittleEndian.Uint32(aux.ParentHeader[80:84])); ph < p.FiroPowMinParentHeight {
			return fmt.Errorf("%w: firopow parent height %d below %d (only the terminal epoch is accepted)",
				ErrAuxKawPowEpoch, ph, p.FiroPowMinParentHeight)
		}
		return nil // every such parent uses the terminal epoch: no epoch can drift
	}
	for x := prev.LastOfAlgo(types.AlgoFiroPow); x != nil; x = x.prevSameAlgo() {
		if !x.HasAuxPow || x.ParentHeight < 0 || x.ParentHeight > pow.FiroPowMaxHeight {
			continue
		}
		last := pow.FiroPowEpoch(uint32(x.ParentHeight))
		if d := e - last; d > MaxFiroPowEpochDelta || d < -MaxFiroPowEpochDelta {
			return fmt.Errorf("%w: firopow epoch %d, last recorded %d", ErrAuxKawPowEpoch, e, last)
		}
		return nil
	}
	return nil
}
