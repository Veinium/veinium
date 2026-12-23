package consensus

import (
	"bytes"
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
//	ChainBranch/ChainIndex = Namecoin aux tree; from Params.ZcashOutputCommitHeight the fabe6d6d commitment must
//	                         be in exactly one coinbase OUTPUT, a zero-value OP_RETURN script
//	                         (zcashCommitmentScript); below that height the input script is still read.
//	ParentChainTag = the parent coin tag; it selects the Equihash personalization from ZcashParents (allowlist)
//
// The parent PoW: sha256d(full header) <= Veinium target (cheap, checked first), then the Equihash solution is
// verified with (n, k) of the algo and the allowlisted personalization.

var (
	// ErrAuxZcashParent: the parent coin tag is not in the personalization allowlist of the algo.
	ErrAuxZcashParent = errors.New("auxpow: parent coin tag not allowed for this equihash algo")
	// ErrAuxZcashCommitOutput: the output carrying the commitment is not a zero-value OP_RETURN script.
	ErrAuxZcashCommitOutput = errors.New("auxpow: zcash parent commitment must be in a zero-value OP_RETURN coinbase output")
)

// MaxZcashParentDrift is the allowed distance, in seconds, between a Zcash-family parent timestamp and the
// Veinium header time. It keeps old parent blocks (whose work was done long ago) out.
const MaxZcashParentDrift = 2 * 60 * 60

// zcashCommitmentScript returns the script in which the merged-mining commitment of a Zcash-family parent is
// read: the single coinbase output whose script contains the magic. It must be a zero-value OP_RETURN script.
//
// The input script is not used. Since NU5 the txid of a v5/v6 transaction (ZIP 244, ZIP 229) does not cover
// input scripts, so the coinbase merkle branch does not bind them to the header: a commitment read there
// could be rewritten on any real parent block without work. Output scripts and values are covered by the txid
// of every transaction version.
func zcashCommitmentScript(cb *equihash.ZcashTx) ([]byte, error) {
	var script []byte
	n := 0
	for _, o := range cb.Outputs {
		if !bytes.Contains(o.ScriptPubKey, MergedMiningMagic) {
			continue
		}
		n++
		if o.Value != 0 || o.ScriptPubKey[0] != opReturn {
			return nil, ErrAuxZcashCommitOutput
		}
		script = o.ScriptPubKey
	}
	switch n {
	case 0:
		return nil, ErrAuxNoMagic
	case 1:
		return script, nil
	}
	return nil, ErrAuxMultipleMagic
}

// checkZcashContext applies, from Params.ZcashOutputCommitHeight (p == nil: current rules), the two rules that
// close the v5/v6 input-script forgery: the commitment is in a coinbase output (zcashCommitmentScript), and the
// parent timestamp is within MaxZcashParentDrift of the Veinium header time.
//
// There is deliberately no "parent already used" rule. The block hash does not cover the AuxPoW, so a rule that
// reads the parent recorded from an earlier block's proof can give two honest nodes two verdicts on a later
// block (see CheckAuxContextual). Reuse is closed by the commitment itself: a parent coinbase carries exactly
// one aux root, and with a Namecoin tree one chain id has one slot in it.
func checkZcashContext(h *types.Header, aux *types.AuxPow, prev *BlockIndex, p *Params) error {
	if p != nil && prev.Height+1 < p.ZcashOutputCommitHeight {
		return nil
	}
	zp, err := parseZcashAux(aux)
	if err != nil {
		return err
	}
	if _, err := zcashCommitmentScript(zp.Coinbase); err != nil {
		return err
	}
	if d := int64(zp.Header.Time) - int64(h.Time); d > MaxZcashParentDrift || d < -MaxZcashParentDrift {
		return fmt.Errorf("%w: zcash parent %d, block %d", ErrAuxParentTime, zp.Header.Time, h.Time)
	}
	return nil
}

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
	// An output commitment, when there is one, is the only one read. With none, the input script is read as
	// before: that form is refused from Params.ZcashOutputCommitHeight (checkZcashContext), and stays readable
	// below it so the chain mined before the rule remains valid.
	script, err := zcashCommitmentScript(zp.Coinbase)
	if errors.Is(err, ErrAuxNoMagic) {
		script, err = zp.ScriptSig, nil
	}
	if err != nil {
		return err
	}
	return checkNamecoinCommitment(script, aux, blockHash, ids.ChainID)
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
