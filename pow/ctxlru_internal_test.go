package pow

import "testing"

// The LRU keeps at most ctxCacheMaxBytes of light caches and at most its entry count; the newest always stays.
func TestCtxLRUByteBudget(t *testing.T) {
	c := newCtxLRU(8, fullDatasetInitSize)
	add := func(epoch int) { // bookkeeping only: no cache is built
		c.Lock()
		c.insert(epoch)
		c.Unlock()
	}
	for e := 1193; e <= 1200; e++ {
		add(e)
	}
	if c.bytes > ctxCacheMaxBytes || c.lru.Len() != 3 {
		t.Fatalf("eight caches at the maximum epoch: %d entries, %d MiB", c.lru.Len(), c.bytes>>20)
	}
	if _, ok := c.m[1200]; !ok {
		t.Fatal("newest evicted")
	}
	c = newCtxLRU(8, fullDatasetInitSize)
	for _, e := range []int{623, 170, 120, 300, 60, 450, 10, 250, 90} {
		add(e)
	}
	if c.lru.Len() != 8 || c.bytes > ctxCacheMaxBytes {
		t.Fatalf("eight real coins: %d entries, %d MiB", c.lru.Len(), c.bytes>>20)
	}
}
