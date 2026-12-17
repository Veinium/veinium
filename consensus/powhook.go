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
