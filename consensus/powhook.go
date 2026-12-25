package consensus

import "github.com/Veinium/veinium/pow"

// powVerify checks a PoW header against a target (SPEC §1, §3.4). pow.Verify does the cheap kawpow final-hash
// check before touching the light cache. It is a package variable only so tests can inject a cheap kawpow
// stand-in; production code never changes it.
var powVerify = pow.Verify

// KawPowEpochLength is the Ravencoin KAWPOW epoch length in blocks.
const KawPowEpochLength = 7500

// Retired kawpow parent-epoch rules (public testnet history below Params.KawPowFreeEpochHeight; mainnet never used
// them). They compared a new parent's epoch with the parent epochs recorded from earlier kawpow aux blocks:
// single window = within ±MaxKawPowEpochDelta of the last one; multi-parent (from Params.KawPowMultiParentHeight) =
// within ±MaxKawPowEpochDelta of any epoch among the last KawPowEpochLookback kawpow aux blocks, or fewer than
// MaxKawPowParentEpochs distinct epochs there. Two flaws retired them (2026-12-21): eight made-up epochs shut real
// parents out for good (reported by Mehmet), and, because the block hash does not cover the AuxPoW, two valid
// proofs for one block recorded two different epochs on two nodes, which then disagreed on later blocks.
const (
	MaxKawPowEpochDelta   = 2
	KawPowEpochLookback   = 120
	MaxKawPowParentEpochs = 8
)
