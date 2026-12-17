package consensus

import (
	"errors"
	"fmt"
	"math/big"

	"vein/core/types"
	"vein/pow/equihash"
)

// Zcash-family parents (algos equihash200, equihash144), SPEC §3.2:
//
//	ParentHeader   = the full Zcash header: 140 bytes + CompactSize + Equihash solution
//	ParentCoinbase = the raw parent coinbase transaction (v1..v6; v5/v6 txids are ZIP 244 / ZIP 229 digests)
//	CoinbaseBranch = sha256d merkle branch of the coinbase txid (index 0) to the header merkle root
//	ChainBranch/ChainIndex = Namecoin aux tree; the fabe6d6d commitment is searched in the coinbase input script
//	ParentChainTag = the parent coin tag; it selects the Equihash personalization from ZcashParents (allowlist)
//
// The parent PoW: sha256d(full header) <= Veinium target (cheap, checked first), then the Equihash solution is
// verified with (n, k) of the algo and the allowlisted personalization.

var (
	// ErrAuxZcashParent: the parent coin tag is not in the personalization allowlist of the algo.
	ErrAuxZcashParent = errors.New("auxpow: parent coin tag not allowed for this equihash algo")
)

// ZcashParentCoin is an allowlisted Zcash-family parent chain.
type ZcashParentCoin struct {
	Tag      string // ParentChainTag (NUL padded to 8 bytes)
	Personal string // 8-byte BLAKE2b personalization prefix (n and k are appended by the Equihash verifier)
}

// ZcashParents is the personalization allowlist per algo. Adding a coin is a consensus change. Sources: zcashd
// (ZcashPoW), BitcoinZ (BitcoinZ), Gemlink (sngemPoW), LitecoinZ (ZcashPoW); all checked on real blocks in
// pow/equihash/testdata/blocks.json. Horizen (ZEN) is not listed: its mainchain no longer produces PoW blocks.
var ZcashParents = map[int][]ZcashParentCoin{
	types.AlgoEquihash200: {{Tag: "ZEC", Personal: "ZcashPoW"}},
	types.AlgoEquihash144: {{Tag: "BTCZ", Personal: "BitcoinZ"}, {Tag: "GLINK", Personal: "sngemPoW"},
		{Tag: "LTZ", Personal: "ZcashPoW"}},
}

// ZcashPersonalization returns the allowlisted personalization for (algo, tag).
func ZcashPersonalization(algo int, tag [8]byte) ([8]byte, bool) {
	for _, c := range ZcashParents[algo] {
		var t [8]byte
		copy(t[:], c.Tag)
		if t == tag {
			var p [8]byte
			copy(p[:], c.Personal)
			return p, true
		}
	}
	return [8]byte{}, false
}

type zcashParent struct{}

func (zcashParent) Format() types.ParentFormat { return types.ParentZcash }

func zcashBranch(b []types.Hash) [][32]byte {
	out := make([][32]byte, len(b))
	for i, h := range b {
		out[i] = h
	}
	return out
}

func parseZcashAux(aux *types.AuxPow) (*equihash.ZcashParent, error) {
	zp, err := equihash.ParseZcashParent(aux.ParentHeader, aux.ParentCoinbase, zcashBranch(aux.CoinbaseBranch))
	switch {
	case err == nil:
		return zp, nil
	case errors.Is(err, equihash.ErrMerkleMismatch):
		return nil, ErrAuxParentMerkle
	case errors.Is(err, equihash.ErrNotCoinbase), errors.Is(err, equihash.ErrTxVersion):
		return nil, fmt.Errorf("%w: %v", ErrAuxCoinbase, err)
	}
	// ParseZcashParent prefixes header errors with "parent header:" and coinbase errors with "parent coinbase:".
	if _, herr := equihash.ParseZcashHeader(aux.ParentHeader); herr != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuxParentHeader, err)
	}
	return nil, fmt.Errorf("%w: %v", ErrAuxCoinbase, err)
}

func (zcashParent) CheckLink(algo int, aux *types.AuxPow, blockHash types.Hash, ids AuxIDs) error {
	info, _ := types.Algo(algo)
	if _, ok := ZcashPersonalization(algo, aux.ParentChainTag); !ok {
		return fmt.Errorf("%w: %q for %s", ErrAuxZcashParent, tagText(aux.ParentChainTag), info.Name)
	}
	zp, err := parseZcashAux(aux)
	if err != nil {
		return err
	}
	if len(zp.Solution) != equihash.SolutionSize(info.EquihashN, info.EquihashK) {
		return fmt.Errorf("%w: equihash solution %d bytes for %s", ErrAuxParentHeader, len(zp.Solution), info.Name)
	}
	return checkNamecoinCommitment(zp.ScriptSig, aux, blockHash, ids.ChainID)
}

func (zcashParent) CheckPow(algo int, aux *types.AuxPow, target *big.Int) error {
	info, _ := types.Algo(algo)
	h, err := equihash.ParseZcashHeader(aux.ParentHeader)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuxParentHeader, err)
	}
	if HashToBig(types.Hash(h.Hash())).Cmp(target) > 0 {
		return ErrAuxParentPow // cheap: the header hash must meet the target before any Equihash work
	}
	pers, ok := ZcashPersonalization(algo, aux.ParentChainTag)
	if !ok {
		return ErrAuxZcashParent
	}
	return cachedPow(aux, algo, func() error {
		if err := h.VerifyPoW(info.EquihashN, info.EquihashK, pers); err != nil {
			return fmt.Errorf("%w: equihash: %v", ErrAuxParentPow, err)
		}
		return nil
	})
}

// Info: parent identity = sha256d of the full header (the Zcash block hash), prev hash, BIP34 height of the
// coinbase script.
func (zcashParent) Info(algo int, aux *types.AuxPow) (hash, prev types.Hash, height int64) {
	height = -1
	h, err := equihash.ParseZcashHeader(aux.ParentHeader)
	if err != nil {
		return
	}
	hash, prev = types.Hash(h.Hash()), types.Hash(h.PrevBlock)
	if tx, err := equihash.ParseZcashTx(aux.ParentCoinbase); err == nil && len(tx.Inputs) > 0 {
		if v, ok := ParseBIP34Height(tx.Inputs[0].ScriptSig); ok {
			height = v
		}
	}
	return
}

func tagText(t [8]byte) string {
	n := len(t)
	for n > 0 && t[n-1] == 0 {
		n--
	}
	return string(t[:n])
}
