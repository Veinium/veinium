package mm

import (
	"errors"
	"math/rand/v2"

	"github.com/Veinium/veinium/core/types"
)

// VeinChainID is the AuxPoW chain id of Veinium (SPEC §3), 0x564E = "VN"; must equal consensus.VeinChainID.
const VeinChainID uint32 = 0x564E

// MergedMagic is the coinbase commitment marker (Namecoin "fabe6d6d").
var MergedMagic = []byte{0xfa, 0xbe, 0x6d, 0x6d}

// ExpectedIndex is Namecoin's getExpectedIndex (uint32 arithmetic, SPEC §3.3).
func ExpectedIndex(nonce, chainID uint32, h uint) uint32 {
	rand := nonce
	rand = rand*1103515245 + 12345
	rand += chainID
	rand = rand*1103515245 + 12345
	return rand % (uint32(1) << h)
}

// MerkleBranch returns the Bitcoin merkle branch (siblings, leaf to root) of hashes[index], consistent with
// types.MerkleRoot (odd levels duplicate their last element) and types.MerkleBranchRoot.
func MerkleBranch(hashes []types.Hash, index int) []types.Hash {
	if len(hashes) <= 1 {
		return nil
	}
	var branch []types.Hash
	level := append([]types.Hash(nil), hashes...)
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		branch = append(branch, level[index^1])
		next := make([]types.Hash, len(level)/2)
		for i := range next {
			var buf [64]byte
			copy(buf[:32], level[2*i][:])
			copy(buf[32:], level[2*i+1][:])
			next[i] = types.DoubleSHA256(buf[:])
		}
		level = next
		index >>= 1
	}
	return branch
}

// AuxChain is one merged-mined chain committed in the parent coinbase.
type AuxChain struct {
	ChainID   uint32
	BlockHash types.Hash // internal byte order
}

// ChainTree is a Namecoin-style multi-aux-chain merkle tree of size 2^Height.
type ChainTree struct {
	Height uint // len(branch); size = 1<<Height
	Nonce  uint32
	Leaves []types.Hash
	Slots  map[uint32]uint32 // chainID -> slot
	Root   types.Hash        // internal byte order
}

// Size returns the tree size (merkleSize in the commitment).
func (t *ChainTree) Size() uint32 { return uint32(1) << t.Height }

// Branch returns the chain merkle branch for chainID and its index.
func (t *ChainTree) Branch(chainID uint32) ([]types.Hash, uint32, error) {
	slot, ok := t.Slots[chainID]
	if !ok {
		return nil, 0, errors.New("chain not in tree")
	}
	if t.Height == 0 {
		return nil, 0, nil
	}
	return MerkleBranch(t.Leaves, int(slot)), slot, nil
}

// BuildChainTree places every chain at its expected slot, searching (height, nonce) so slots do not collide,
// exactly like merged-mining proxies do. Empty slots are filled with zero hashes. A single chain yields a
// height-0 tree (root = block hash). startNonce seeds the nonce search (use rand for realism).
func BuildChainTree(chains []AuxChain, startNonce uint32) (*ChainTree, error) {
	if len(chains) == 0 {
		return nil, errors.New("no aux chains")
	}
	ids := map[uint32]bool{}
	for _, c := range chains {
		if ids[c.ChainID] {
			return nil, errors.New("duplicate chain id")
		}
		ids[c.ChainID] = true
	}
	minH := uint(0)
	for (1 << minH) < len(chains) {
		minH++
	}
	for h := minH; h <= 16; h++ {
		for try := uint32(0); try < 4096; try++ {
			nonce := startNonce + try
			slots := map[uint32]uint32{}
			used := map[uint32]bool{}
			ok := true
			for _, c := range chains {
				s := ExpectedIndex(nonce, c.ChainID, h)
				if used[s] {
					ok = false
					break
				}
				used[s] = true
				slots[c.ChainID] = s
			}
			if !ok {
				continue
			}
			t := &ChainTree{Height: h, Nonce: nonce, Slots: slots, Leaves: make([]types.Hash, 1<<h)}
			for _, c := range chains {
				t.Leaves[slots[c.ChainID]] = c.BlockHash
			}
			t.Root = types.MerkleRoot(t.Leaves)
			return t, nil
		}
	}
	return nil, errors.New("could not place aux chains")
}

// RandomNonce returns a random merkle nonce.
func RandomNonce() uint32 { return rand.Uint32() }
