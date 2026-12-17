package types

import "testing"

func TestMerkleBranch(t *testing.T) {
	for n := 1; n <= 17; n++ {
		leaves := make([]Hash, n)
		for i := range leaves {
			leaves[i] = DoubleSHA256([]byte{byte(i), byte(n)})
		}
		root := MerkleRoot(leaves)
		for i := 0; i < n; i++ {
			if got := MerkleBranchRoot(leaves[i], MerkleBranch(leaves, i), uint32(i)); got != root {
				t.Fatalf("n=%d i=%d", n, i)
			}
		}
	}
	if MerkleBranch(nil, 0) != nil || MerkleBranch([]Hash{{1}}, 1) != nil || MerkleBranch([]Hash{{1}}, 0) != nil {
		t.Fatal("edge cases")
	}
}
