package explorer

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"strings"
	"testing"
)

// Fuzz targets for the explorer's index record decoding (blocks.dat frames, replay into the in-memory state) and
// its address decoder.

func frame(payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	binary.LittleEndian.PutUint32(b[:4], uint32(len(payload)))
	binary.LittleEndian.PutUint32(b[4:8], crc32.ChecksumIEEE(payload))
	copy(b[8:], payload)
	return b
}

func sampleRecs() []*BlockRec {
	id := strings.Repeat("ab", 32)
	g := &BlockRec{Height: 0, Hash: strings.Repeat("00", 32), Algo: "sha256d", Txs: []TxRec{{ID: id, Coinbase: true,
		Outs: []IO{{Addr: testAddr(1), Value: 1e9, N: 0, Type: "pubkeyhash"}}}}}
	b1 := &BlockRec{Height: 1, Hash: strings.Repeat("11", 32), Prev: g.Hash, Algo: "scrypt", Aux: true, Tag: "LTC",
		Txs: []TxRec{
			{ID: strings.Repeat("cd", 32), Coinbase: true, Outs: []IO{{Addr: testAddr(2), Value: 5e8, Type: "pubkeyhash"},
				{Value: 0, N: 1, Type: "nulldata"}}},
			{ID: strings.Repeat("ef", 32), Ins: []IO{{Addr: testAddr(2), Value: 5e8, TxID: strings.Repeat("cd", 32)}},
				Outs: []IO{{Addr: testAddr(3), Value: 4e8, Type: "pubkeyhash"}}},
		}}
	return []*BlockRec{g, b1}
}

func FuzzReadFrame(f *testing.F) {
	var all []byte
	for _, r := range sampleRecs() {
		p, _ := json.Marshal(r)
		f.Add(frame(p))
		all = append(all, frame(p)...)
	}
	f.Add(all)
	f.Add([]byte{0xff, 0xff, 0xff, 0x03, 0, 0, 0, 0}) // 64 MB length, no payload
	f.Fuzz(func(t *testing.T, data []byte) {
		ix := &Index{}
		ix.reset()
		r := bytes.NewReader(data)
		for {
			rec, n, err := readFrame(r)
			if err != nil {
				return
			}
			if n < 9 || n > int64(len(data)) {
				t.Fatalf("frame length %d", n)
			}
			// Replay applies whatever a valid frame holds: it must not panic.
			ix.applyRec(rec)
			_ = ix.Supply()
			_, _, _ = ix.Stats()
		}
	})
}

func FuzzDecodeAddress(f *testing.F) {
	for i := byte(0); i < 4; i++ {
		f.Add(testAddr(i))
	}
	f.Add(EncodeAddress(0x46, [20]byte{}))
	f.Add(strings.Repeat("1", 36))
	f.Fuzz(func(t *testing.T, s string) {
		v, ok := DecodeAddress(s)
		if !ok {
			return
		}
		// Re-encode: a valid address has exactly one encoding.
		var h [20]byte
		raw := decodeRaw(t, s)
		copy(h[:], raw[1:21])
		if v != raw[0] || EncodeAddress(v, h) != s {
			t.Fatalf("%q not canonical", s)
		}
	})
}

func decodeRaw(t *testing.T, s string) []byte {
	var out []byte
	n := make([]int, 0, 25)
	for i := 0; i < len(s); i++ {
		c := int(b58Index[s[i]])
		for j := range n {
			c += n[j] * 58
			n[j] = c & 0xff
			c >>= 8
		}
		for c > 0 {
			n = append(n, c&0xff)
			c >>= 8
		}
	}
	for i := 0; i < len(s) && s[i] == '1'; i++ {
		out = append(out, 0)
	}
	for i := len(n) - 1; i >= 0; i-- {
		out = append(out, byte(n[i]))
	}
	if len(out) != 25 {
		t.Fatalf("%q decodes to %d bytes", s, len(out))
	}
	return out
}
