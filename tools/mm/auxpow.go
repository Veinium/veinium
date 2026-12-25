package mm

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"math/rand/v2"

	"github.com/Veinium/veinium/core/types"
)

// Job is one Veinium aux block to merge-mine (from createauxblock).
type Job struct {
	Algo     int
	VeinHash types.Hash // internal byte order
	Bits     uint32
	Target   *big.Int
	Height   int64
	// Extra aux chains merged-mined alongside Veinium (dummy chains in the simulator).
	Others []AuxChain
}

// Work is a candidate parent block committing to the job.
type Work struct {
	Algo         int
	Tree         *ChainTree
	Coinbase     []byte       // serialized parent coinbase
	TxHashes     []types.Hash // parent block txids, coinbase first
	Header       []byte       // 80 or 124 bytes
	ParentHeight int64
	ParentPrev   types.Hash
	ParentTag    [8]byte
}

// WorkParams customizes BuildWork.
type WorkParams struct {
	ParentHeight int64
	ParentPrev   types.Hash
	ParentTag    [8]byte
	ParentBits   uint32
	Time         uint32
	ExtraNonce   []byte
	ExtraTxs     int    // number of fake non-coinbase parent txs (exercises CoinbaseBranch)
	PoolTag      string // coinbase signature
	MerkleNonce  uint32
}

// BuildWork supports the bitcoin80 (sha256d, scrypt, x11, groestl, sha512256d, skein, qubit, odocrypt) and kawpow
// (kawpow, firopow) parent formats.
//
// BuildWork builds the parent coinbase (with the fabe6d6d commitment over Veinium + other aux chains), the parent
// tx list and the parent header with nonce 0.
func BuildWork(job *Job, wp WorkParams) (*Work, error) {
	if f := types.AlgoParentFormat(job.Algo); f != types.ParentBitcoin80 && f != types.ParentKawPow {
		return nil, fmt.Errorf("mm: %s parents (%s format) are not simulated", types.AlgoName(job.Algo), f)
	}
	chains := append([]AuxChain{{ChainID: VeinChainID, BlockHash: job.VeinHash}}, job.Others...)
	tree, err := BuildChainTree(chains, wp.MerkleNonce)
	if err != nil {
		return nil, err
	}
	cb := BuildParentCoinbase(CoinbaseParams{
		Height:     wp.ParentHeight,
		ExtraNonce: wp.ExtraNonce,
		Commitment: Commitment(tree.Root, tree.Size(), tree.Nonce),
		Tag:        wp.PoolTag,
		Value:      625000000,
	})
	w := &Work{Algo: job.Algo, Tree: tree, Coinbase: cb.Bytes(), ParentHeight: wp.ParentHeight,
		ParentPrev: wp.ParentPrev, ParentTag: wp.ParentTag}
	w.TxHashes = append(w.TxHashes, TxLeaf(job.Algo, w.Coinbase))
	for i := 0; i < wp.ExtraTxs; i++ {
		w.TxHashes = append(w.TxHashes, types.DoubleSHA256([]byte(fmt.Sprintf("ptx-%d-%d-%x", wp.ParentHeight, i, wp.ExtraNonce))))
	}
	root := types.MerkleRoot(w.TxHashes)
	h := types.Header{Version: 0x20000000, PrevBlock: wp.ParentPrev, MerkleRoot: root, Time: wp.Time, Bits: wp.ParentBits}
	w.Header = h.Bytes()
	if types.AlgoParentFormat(job.Algo) == types.ParentKawPow {
		ext := make([]byte, KawPowHeaderLen-BitcoinHeaderLen)
		binary.LittleEndian.PutUint32(ext[0:], uint32(wp.ParentHeight))
		w.Header = append(w.Header, ext...)
	}
	return w, nil
}

// SetNonce writes the nonce (nonce32 at 76 for Bitcoin headers, nonce64 at 84 for kawpow).
func (w *Work) SetNonce(n uint64) {
	if types.AlgoParentFormat(w.Algo) == types.ParentKawPow {
		binary.LittleEndian.PutUint64(w.Header[84:], n)
		return
	}
	binary.LittleEndian.PutUint32(w.Header[76:], uint32(n))
}

// TryNonce sets nonce n, computes the PoW hash (filling the kawpow mix) and reports whether it meets target.
func (w *Work) TryNonce(n uint64, target *big.Int) (bool, types.Hash, error) {
	w.SetNonce(n)
	if types.AlgoParentFormat(w.Algo) == types.ParentKawPow {
		compute := ProgPowCompute(w.Algo)
		if compute == nil {
			return false, types.Hash{}, errors.New(types.AlgoName(w.Algo) + " not available")
		}
		mix, final, err := compute(w.Header[:80], uint32(w.ParentHeight), n)
		if err != nil {
			return false, types.Hash{}, err
		}
		copy(w.Header[92:124], mix[:])
		return MeetsTarget(final, target), final, nil
	}
	h, err := ParentPoWHash(w.Algo, w.Header)
	if err != nil {
		return false, h, err
	}
	return MeetsTarget(h, target), h, nil
}

// Grind tries up to maxTries nonces starting at start. Returns found, tries done, the pow hash.
func (w *Work) Grind(ctx context.Context, target *big.Int, start, maxTries uint64) (bool, uint64, types.Hash, error) {
	var tries uint64
	for tries < maxTries {
		if tries&0xff == 0 && ctx.Err() != nil {
			return false, tries, types.Hash{}, ctx.Err()
		}
		n := start + tries
		if types.AlgoParentFormat(w.Algo) != types.ParentKawPow && n > 0xffffffff {
			return false, tries, types.Hash{}, nil // nonce32 space exhausted: caller rolls extranonce
		}
		ok, h, err := w.TryNonce(n, target)
		tries++
		if err != nil {
			return false, tries, h, err
		}
		if ok {
			return true, tries, h, nil
		}
	}
	return false, tries, types.Hash{}, nil
}

// AuxPow assembles the AuxPow for the Veinium chain from solved work (SPEC §3).
func (w *Work) AuxPow() (*types.AuxPow, error) {
	cbBranch := MerkleBranch(w.TxHashes, 0)
	chBranch, idx, err := w.Tree.Branch(VeinChainID)
	if err != nil {
		return nil, err
	}
	if cbBranch == nil {
		cbBranch = []types.Hash{}
	}
	if chBranch == nil {
		chBranch = []types.Hash{}
	}
	return &types.AuxPow{
		ParentCoinbase: append([]byte(nil), w.Coinbase...),
		CoinbaseBranch: cbBranch,
		CoinbaseIndex:  0,
		ChainBranch:    chBranch,
		ChainIndex:     idx,
		ParentHeader:   append([]byte(nil), w.Header...),
		ParentChainTag: w.ParentTag,
	}, nil
}

// HeaderHash returns the parent identity hash of the work's header.
func (w *Work) HeaderHash() types.Hash { return ParentBlockHash(w.Algo, w.Header) }

// VerifyAuxPow independently re-checks SPEC §3 rules 1-4 for Veinium block hash veinHash (internal order).
// Used by unit tests and as a pre-submit sanity check in the simulator.
func VerifyAuxPow(a *types.AuxPow, veinHash types.Hash, algo int, target *big.Int) error {
	if a.CoinbaseIndex != 0 {
		return errors.New("coinbase index must be 0")
	}
	want := BitcoinHeaderLen
	if types.AlgoParentFormat(algo) == types.ParentKawPow {
		want = KawPowHeaderLen
	}
	if len(a.ParentHeader) != want {
		return fmt.Errorf("parent header length %d, want %d", len(a.ParentHeader), want)
	}
	cbTx, err := types.DeserializeTx(bytes.NewReader(a.ParentCoinbase))
	if err != nil {
		return fmt.Errorf("parent coinbase: %w", err)
	}
	if !cbTx.IsCoinbase() {
		return errors.New("parent coinbase is not a coinbase")
	}
	hdr, _ := types.HeaderFromBytes(a.ParentHeader[:80])
	if types.MerkleBranchRoot(TxLeaf(algo, a.ParentCoinbase), a.CoinbaseBranch, 0) != hdr.MerkleRoot {
		return errors.New("coinbase branch does not reach parent merkle root")
	}
	root := types.MerkleBranchRoot(veinHash, a.ChainBranch, a.ChainIndex)
	cr, size, nonce, err := ParseCommitment(cbTx.Inputs[0].ScriptSig)
	if err != nil {
		return err
	}
	if cr != root {
		return errors.New("chain merkle root mismatch")
	}
	if size != uint32(1)<<len(a.ChainBranch) {
		return errors.New("merkle size mismatch")
	}
	if a.ChainIndex != ExpectedIndex(nonce, VeinChainID, uint(len(a.ChainBranch))) {
		return errors.New("chain index != expected index")
	}
	if target != nil {
		h, err := ParentPoWHash(algo, a.ParentHeader)
		if err != nil {
			return err
		}
		if !MeetsTarget(h, target) {
			return errors.New("parent pow above Veinium target")
		}
	}
	return nil
}

// RandomExtraNonce returns n random bytes.
func RandomExtraNonce(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rand.Uint32())
	}
	return b
}
