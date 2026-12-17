package types

// MerkleBranch returns the Bitcoin-style merkle branch for leaves[index] (siblings from the bottom up), such that
// MerkleBranchRoot(leaves[index], MerkleBranch(leaves, index), uint32(index)) == MerkleRoot(leaves).
// Additive helper (used by miners, pools, the auxpow builder and tests). Returns nil for a single leaf or a bad index.
func MerkleBranch(leaves []Hash, index int) []Hash {
	if index < 0 || index >= len(leaves) {
		return nil
	}
	var branch []Hash
	level := append([]Hash(nil), leaves...)
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		branch = append(branch, level[index^1])
		next := make([]Hash, len(level)/2)
		for i := range next {
			var buf [64]byte
			copy(buf[:32], level[2*i][:])
			copy(buf[32:], level[2*i+1][:])
			next[i] = DoubleSHA256(buf[:])
		}
		level = next
		index >>= 1
	}
	return branch
}
