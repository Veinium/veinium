package pow

import "testing"

// TestLightPinnedEpochsSurvive (audit A1): blocks naming many other epochs must not evict the pinned (main-chain)
// epochs. Uses tiny full-dataset sizes so the contexts build instantly.
func TestLightPinnedEpochsSurvive(t *testing.T) {
	c := newCtxLRU(3, 1<<10)
	c.get(5)
	c.pin([]int{5})
	for e := 10; e < 20; e++ {
		c.get(e)
	}
	if !c.resident(5) {
		t.Fatal("pinned epoch 5 was evicted")
	}
	if c.lru.Len() != 3 {
		t.Fatalf("LRU holds %d entries, want 3", c.lru.Len())
	}
	c.pin(nil)
	for e := 20; e < 24; e++ {
		c.get(e)
	}
	if c.resident(5) {
		t.Fatal("unpinned epoch 5 should be evictable")
	}
}
