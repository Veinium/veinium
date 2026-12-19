package consensus

import "vein/pow"

// powVerify checks a PoW header against a target (SPEC §1, §3.4). pow.Verify does the cheap kawpow final-hash
// check before touching the light cache. It is a package variable only so tests can inject a cheap kawpow
// stand-in; production code never changes it.
var powVerify = pow.Verify

// KawPowEpochLength is the Ravencoin KAWPOW epoch length in blocks.
const KawPowEpochLength = 7500

// MaxKawPowEpochDelta bounds |epoch(new parent) - epoch(last kawpow parent on our chain)| (DoS: every new epoch
// forces a light-cache build). The first kawpow aux blocks on a chain may use any epoch <= pow.KawPowMaxEpoch.
const MaxKawPowEpochDelta = 2

// Multi-parent kawpow epoch rule (from Params.KawPowMultiParentHeight, SPEC §3.3). The epochs of the kawpow parents
// among the last KawPowEpochLookback kawpow aux blocks of the branch are the "recent epochs". A new parent is
// accepted if its epoch is within ±MaxKawPowEpochDelta of a recent epoch (a parent coin advancing), or, as a new
// parent coin, if fewer than MaxKawPowParentEpochs distinct recent epochs exist. This bounds the light caches a
// node needs at once (pow keeps the same number of contexts), while the cheap final-hash check in pow.Verify still
// runs before any cache is built.
const (
	KawPowEpochLookback   = 120
	MaxKawPowParentEpochs = 8
)
