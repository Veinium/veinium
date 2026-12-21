package pow

// Ethash light-cache / dataset-item generation with Ravencoin KAWPOW parameters
// (RavenProject/Ravencoin src/crypto/ethash, identical to RavenCommunity/cpp-kawpow):
//   epoch length 7500 blocks, light cache 2^24 + epoch*2^17 bytes (largest prime item count),
//   full dataset 2^30 + epoch*2^23 bytes (largest prime count of 128-byte items), 3 cache rounds,
//   512 parents per dataset item (Ethereum uses 256).
// Only the light cache is ever stored; DAG items are recomputed on the fly (light verification).

import (
	"container/list"
	"encoding/binary"
	"fmt"
	"sync"
	"sync/atomic"
)

const (
	kawpowEpochLength     = 7500
	lightCacheInitSize    = 1 << 24
	lightCacheGrowth      = 1 << 17
	lightCacheRounds      = 3
	fullDatasetInitSize   = 1 << 30
	fullDatasetGrowth     = 1 << 23
	fullDatasetItemParent = 512
	lightCacheItemSize    = 64
	fullDatasetItemSize   = 128

	fnvPrime       = 0x01000193
	fnvOffsetBasis = 0x811c9dc5
)

// KawPowMaxEpoch bounds the epoch accepted from (untrusted) parent headers. Epoch 1200 = Ravencoin height
// 9,000,000 (~2034 at 1 block/min), light cache ~170 MB. Raise it in a future release if needed.
var KawPowMaxEpoch = 1200

// kawpowCacheEntries is the number of epoch light caches kept in memory (LRU): with several KawPow parent coins
// merge-mining at once (each at its own epoch), a smaller LRU would rebuild a cache on almost every kawpow block
// during sync. Memory: ~16 MB + 128 KB per epoch each (Ravencoin epoch 623: ~96 MB; the smaller KawPow coins:
// ~30-50 MB), built only for epochs actually seen.
const kawpowCacheEntries = 8

// ctxCacheMaxBytes bounds the light caches kept by one LRU (the most recent one always stays). The parent epoch is
// not restricted by consensus, so eight caches at pow.KawPowMaxEpoch would hold 1.3 GB; eight real coins need
// about 400 MB.
const ctxCacheMaxBytes = 512 << 20

// maxPinnedEpochs bounds the epochs PinLightEpochs keeps resident per variant.
const maxPinnedEpochs = 4

// lightCacheBytes is the size of the light cache of epoch (before rounding down to a prime item count).
func lightCacheBytes(epoch int) int { return lightCacheInitSize + epoch*lightCacheGrowth }

func fnv1(u, v uint32) uint32  { return (u * fnvPrime) ^ v }
func fnv1a(u, v uint32) uint32 { return (u ^ v) * fnvPrime }

func isOddPrime(n int) bool {
	for d := 3; int64(d)*int64(d) <= int64(n); d += 2 {
		if n%d == 0 {
			return false
		}
	}
	return true
}

func findLargestPrime(upper int) int {
	n := upper
	if n < 2 {
		return 0
	}
	if n == 2 {
		return 2
	}
	if n%2 == 0 {
		n--
	}
	for !isOddPrime(n) {
		n -= 2
	}
	return n
}

func lightCacheNumItems(epoch int) int {
	return findLargestPrime(lightCacheInitSize/lightCacheItemSize + epoch*(lightCacheGrowth/lightCacheItemSize))
}

func fullDatasetNumItems(epoch int) int { return fullDatasetNumItemsInit(fullDatasetInitSize, epoch) }

// fullDatasetNumItemsInit is fullDatasetNumItems for another initial dataset size (FiroPoW: 1.5 GiB).
func fullDatasetNumItemsInit(initSize, epoch int) int {
	return findLargestPrime(initSize/fullDatasetItemSize + epoch*(fullDatasetGrowth/fullDatasetItemSize))
}

func epochSeed(epoch int) [32]byte {
	var s [32]byte
	for i := 0; i < epoch; i++ {
		s = keccak256(s[:])
	}
	return s
}

// k512 hashes 64-byte inputs with legacy Keccak-512, converting to/from little-endian words.
type k512 struct {
	in  [64]byte
	out [64]byte
}

func newK512() *k512 { return &k512{} }

// words: dst (16 LE words) = keccak512(src as 16 LE words). dst may alias src.
func (k *k512) words(dst, src []uint32) {
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(k.in[4*i:], src[i])
	}
	k.bytes(dst, k.in[:])
}

func (k *k512) bytes(dst []uint32, src []byte) {
	keccakLegacy(k.out[:], src)
	for i := 0; i < 16; i++ {
		dst[i] = binary.LittleEndian.Uint32(k.out[4*i:])
	}
}

// epochContext is the light-verification context of one epoch.
type epochContext struct {
	epoch     int
	numItems  uint32   // light cache items (64 bytes each)
	cache     []uint32 // numItems*16 little-endian words
	fullItems uint32   // full dataset items (128 bytes each)
	l1        [4096]uint32
}

func buildLightCache(numItems int, seed [32]byte) []uint32 {
	c := make([]uint32, numItems*16)
	k := newK512()
	k.bytes(c[0:16], seed[:])
	for i := 1; i < numItems; i++ {
		k.words(c[i*16:i*16+16], c[(i-1)*16:i*16])
	}
	var x [16]uint32
	n := uint32(numItems)
	for r := 0; r < lightCacheRounds; r++ {
		for i := 0; i < numItems; i++ {
			v := c[i*16] % n
			w := uint32(numItems+i-1) % n
			for j := 0; j < 16; j++ {
				x[j] = c[int(v)*16+j] ^ c[int(w)*16+j]
			}
			k.words(c[i*16:i*16+16], x[:])
		}
	}
	return c
}

func newEpochContext(epoch int) *epochContext { return newEpochContextInit(fullDatasetInitSize, epoch) }

// newEpochContextInit builds the light context of epoch for a dataset of initial size fullInit (the light cache
// and the epoch seed are the same for KAWPOW and FiroPoW; only the dataset item count differs).
func newEpochContextInit(fullInit, epoch int) *epochContext {
	n := lightCacheNumItems(epoch)
	ctx := &epochContext{
		epoch:     epoch,
		numItems:  uint32(n),
		cache:     buildLightCache(n, epochSeed(epoch)),
		fullItems: uint32(fullDatasetNumItemsInit(fullInit, epoch)),
	}
	// L1 cache = first 16 KiB of the dataset = first 64 items of 2048 bits.
	k := newK512()
	var item [64]uint32
	for i := 0; i < 64; i++ {
		ctx.datasetItem2048(k, uint32(i), &item)
		copy(ctx.l1[i*64:], item[:])
	}
	return ctx
}

// datasetItem2048 computes the 2048-bit dataset item index (= 512-bit items 4*index .. 4*index+3)
// into out as 64 LE words.
func (ctx *epochContext) datasetItem2048(k *k512, index uint32, out *[64]uint32) {
	var mix [4][16]uint32
	var seeds [4]uint32
	n := ctx.numItems
	for s := 0; s < 4; s++ {
		idx := int64(index)*4 + int64(s)
		seeds[s] = uint32(idx)
		base := int(uint64(idx)%uint64(n)) * 16
		copy(mix[s][:], ctx.cache[base:base+16])
		mix[s][0] ^= seeds[s]
		k.words(mix[s][:], mix[s][:])
	}
	for j := uint32(0); j < fullDatasetItemParent; j++ {
		for s := 0; s < 4; s++ {
			m := &mix[s]
			t := fnv1(seeds[s]^j, m[j%16])
			p := ctx.cache[int(t%n)*16 : int(t%n)*16+16]
			for w := 0; w < 16; w++ {
				m[w] = fnv1(m[w], p[w])
			}
		}
	}
	for s := 0; s < 4; s++ {
		k.words(out[s*16:s*16+16], mix[s][:])
	}
}

// ---- per-epoch LRU of light caches

type ctxEntry struct {
	epoch int
	once  sync.Once
	ctx   *epochContext
	built atomic.Bool // ctx is ready (set after the build, read without the LRU lock)
}

// ctxLRU is a per-variant LRU of epoch light contexts (KAWPOW and FiroPoW keep separate caches: their dataset
// sizes differ, so a context of one variant is never valid for the other).
type ctxLRU struct {
	sync.Mutex
	m        map[int]*list.Element
	lru      *list.List
	entries  int
	fullInit int
	bytes    int // sum of lightCacheBytes over the entries
	// pinned epochs are never evicted (the epochs the main chain uses, see PinLightEpochs): blocks naming other
	// epochs cannot push them out. At most maxPinnedEpochs; they still count in entries and bytes.
	pinned map[int]bool
	builds atomic.Int64 // contexts built by this LRU (monitoring)
}

func newCtxLRU(entries, fullInit int) *ctxLRU {
	return &ctxLRU{m: map[int]*list.Element{}, lru: list.New(), entries: entries, fullInit: fullInit,
		pinned: map[int]bool{}}
}

var ctxCache = newCtxLRU(kawpowCacheEntries, fullDatasetInitSize)

// insert adds an entry for epoch (not built yet) and evicts the least recently used ones beyond the entry count
// or the byte budget; the new entry always stays. The caller holds the lock.
func (c *ctxLRU) insert(epoch int) *ctxEntry {
	e := &ctxEntry{epoch: epoch}
	c.m[epoch] = c.lru.PushFront(e)
	c.bytes += lightCacheBytes(epoch)
	for c.lru.Len() > 1 && (c.lru.Len() > c.entries || c.bytes > ctxCacheMaxBytes) {
		old := c.lru.Back()
		for old != nil && (old == c.m[epoch] || c.pinned[old.Value.(*ctxEntry).epoch]) {
			old = old.Prev() // keep the new entry and the pinned ones
		}
		if old == nil {
			break
		}
		c.lru.Remove(old)
		oe := old.Value.(*ctxEntry).epoch
		delete(c.m, oe)
		c.bytes -= lightCacheBytes(oe)
	}
	return e
}

// resident reports whether the context of epoch is built and kept (no build, no LRU change).
func (c *ctxLRU) resident(epoch int) bool {
	c.Lock()
	defer c.Unlock()
	el, ok := c.m[epoch]
	return ok && el.Value.(*ctxEntry).built.Load()
}

// pin replaces the pinned set (at most maxPinnedEpochs, the first ones win).
func (c *ctxLRU) pin(epochs []int) {
	c.Lock()
	defer c.Unlock()
	c.pinned = map[int]bool{}
	for _, e := range epochs {
		if len(c.pinned) >= maxPinnedEpochs {
			break
		}
		c.pinned[e] = true
	}
}

// get returns the (cached) context of epoch; concurrent callers for the same epoch share a single build.
func (c *ctxLRU) get(epoch int) *epochContext {
	c.Lock()
	var e *ctxEntry
	if el, ok := c.m[epoch]; ok {
		c.lru.MoveToFront(el)
		e = el.Value.(*ctxEntry)
	} else {
		e = c.insert(epoch)
	}
	c.Unlock()
	e.once.Do(func() {
		e.ctx = newEpochContextInit(c.fullInit, epoch)
		e.built.Store(true)
		c.builds.Add(1)
	})
	return e.ctx
}

// getEpochContext returns the (cached) KAWPOW light-verification context of epoch. At most kawpowCacheEntries
// contexts are retained; concurrent callers for the same epoch share a single build.
func getEpochContext(epoch int) (*epochContext, error) {
	if epoch < 0 || epoch > KawPowMaxEpoch {
		return nil, fmt.Errorf("pow: kawpow epoch %d out of range [0,%d]", epoch, KawPowMaxEpoch)
	}
	return ctxCache.get(epoch), nil
}
