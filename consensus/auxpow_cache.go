package consensus

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"

	"github.com/Veinium/veinium/core/types"
)

// Expensive parent PoW (Equihash ~0.2 ms, RandomX light ~0.26 s) is verified once per AuxPoW and remembered: a
// node checks the same proof at header acceptance and again in CheckBlockSanity. Keys are sha256(algo ||
// serialized AuxPow), so a cached entry is exactly the computation it stands for; it is a pure memo of a
// deterministic function and cannot change any validation result. Bounded FIFO.

const powMemoSize = 4096

type powMemo struct {
	mu    sync.Mutex
	m     map[[32]byte]types.Hash
	order [][32]byte
}

var expensivePow = &powMemo{m: make(map[[32]byte]types.Hash)}

func powMemoKey(aux *types.AuxPow, algo int) [32]byte {
	h := sha256.New()
	var a [4]byte
	binary.LittleEndian.PutUint32(a[:], uint32(algo))
	h.Write(a[:])
	aux.Serialize(h)
	var k [32]byte
	h.Sum(k[:0])
	return k
}

func (c *powMemo) get(k [32]byte) (types.Hash, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[k]
	return v, ok
}

func (c *powMemo) put(k [32]byte, v types.Hash) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.m[k]; ok {
		return
	}
	for len(c.order) >= powMemoSize {
		delete(c.m, c.order[0])
		c.order = c.order[1:]
	}
	c.m[k] = v
	c.order = append(c.order, k)
}

// cachedPow runs verify (which must succeed only for a valid parent PoW) unless the same proof already passed.
func cachedPow(aux *types.AuxPow, algo int, verify func() error) error {
	k := powMemoKey(aux, algo)
	if _, ok := expensivePow.get(k); ok {
		return nil
	}
	if err := verify(); err != nil {
		return err
	}
	expensivePow.put(k, types.Hash{})
	return nil
}

// cachedHash returns compute() for this proof, memoized (the RandomX hash of the parent hashing blob).
func cachedHash(aux *types.AuxPow, algo int, compute func() (types.Hash, error)) (types.Hash, error) {
	k := powMemoKey(aux, algo)
	k[0] ^= 0x80 // separate key space from cachedPow
	if v, ok := expensivePow.get(k); ok {
		return v, nil
	}
	v, err := compute()
	if err != nil {
		return v, err
	}
	expensivePow.put(k, v)
	return v, nil
}
