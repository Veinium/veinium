package mm

import "github.com/Veinium/veinium/pow"

// The kawpow / firopow parent PoW is the pow package's light KawPow / FiroPoW implementation (same code the node
// validates with); the other bitcoin80 algos added on 2026-12-16 hash through pow.Hash.
func init() {
	KawPowCompute = pow.KawPowCompute
	FiroPowCompute = pow.FiroPowCompute
	powHash = pow.Hash
	firoBlockHash = pow.FiroBlockHash
}
