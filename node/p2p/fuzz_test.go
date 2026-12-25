package p2p

import (
	"bytes"
	"net"
	"reflect"
	"testing"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
)

// Fuzz targets for the P2P wire format: framing and every payload decoder. Seeds: real encodings of each message
// type, with the mainnet and regtest genesis headers.

func wireSeeds() map[string][]byte {
	g := consensus.MainNetParams().Genesis
	r := consensus.RegTestParams().Genesis
	v := &VersionMsg{Version: ProtocolVersion, Services: 1, Timestamp: 1798909200, Nonce: 42, UserAgent: "/veiniumd:1.0.0/",
		StartHeight: 12345, ListenPort: 9333}
	loc := &LocatorMsg{Locator: []types.Hash{g.Hash(), r.Hash()}, Stop: types.Hash{1}}
	return map[string][]byte{
		"version":    v.Encode(),
		"verack":     nil,
		"getheaders": loc.Encode(),
		"getblocks":  loc.Encode(),
		"headers":    EncodeHeaders([]types.Header{g.Header, r.Header}),
		"inv":        EncodeInv([]InvVect{{InvBlock, g.Hash()}, {InvTx, g.Txs[0].TxID()}}),
		"getdata":    EncodeInv([]InvVect{{InvBlock, r.Hash()}}),
		"notfound":   EncodeInv(nil),
		"addr": EncodeAddr([]NetAddr{{Time: 1798909200, Services: 1, IP: net.ParseIP("203.0.113.7"), Port: 9333},
			{Time: 1, IP: net.ParseIP("2001:db8::1"), Port: 1}}),
		"getaddr": nil,
		"ping":    encodeU64(7),
		"pong":    encodeU64(7),
		"block":   g.Bytes(),
		"tx":      g.Txs[0].Bytes(),
	}
}

// decodeAll runs every decoder on payload and checks that what decodes re-encodes to the same bytes (or, for
// formats that ignore some bytes, decodes again to the same value).
func decodeAll(t *testing.T, payload []byte) {
	if v, err := DecodeVersion(payload); err == nil {
		if len(v.UserAgent) > 256 {
			t.Fatal("user agent over 256 bytes")
		}
		v2, err := DecodeVersion(v.Encode())
		if err != nil || !reflect.DeepEqual(v, v2) {
			t.Fatal("version roundtrip")
		}
	}
	if m, err := DecodeLocator(payload); err == nil {
		if len(m.Locator) > MaxLocator || !bytes.Equal(m.Encode()[4:], payload[4:]) {
			t.Fatal("locator roundtrip")
		}
	}
	if hs, err := DecodeHeaders(payload); err == nil {
		if len(hs) > MaxHeadersMsg {
			t.Fatal("too many headers")
		}
		hs2, err := DecodeHeaders(EncodeHeaders(hs))
		if err != nil || !reflect.DeepEqual(hs, hs2) {
			t.Fatal("headers roundtrip")
		}
	}
	if inv, err := DecodeInv(payload); err == nil {
		// CompactSize counts are read non-canonically (as everywhere in core/types; hashes always use the canonical
		// re-serialization), so compare values, not bytes.
		inv2, err := DecodeInv(EncodeInv(inv))
		if len(inv) > MaxInvMsg || err != nil || len(inv2) != len(inv) || (len(inv) > 0 && !reflect.DeepEqual(inv, inv2)) {
			t.Fatal("inv roundtrip")
		}
	}
	if as, err := DecodeAddr(payload); err == nil {
		if len(as) > MaxAddrMsg {
			t.Fatal("too many addrs")
		}
		as2, err := DecodeAddr(EncodeAddr(as))
		if err != nil || len(as2) != len(as) {
			t.Fatal("addr roundtrip")
		}
		for _, a := range as {
			_ = a.String()
		}
	}
	if n, err := decodeU64(payload); err == nil && !bytes.Equal(encodeU64(n), payload) {
		t.Fatal("u64 roundtrip")
	}
	if b, err := types.DeserializeBlock(bytes.NewReader(payload)); err == nil {
		_ = b.Hash()
	}
	if tx, err := types.DeserializeTx(bytes.NewReader(payload)); err == nil {
		_ = tx.TxID()
	}
}

func FuzzReadMessage(f *testing.F) {
	magic := consensus.MainNetParams().Magic
	for cmd, p := range wireSeeds() {
		var buf bytes.Buffer
		if err := WriteMessage(&buf, magic, cmd, p); err != nil {
			f.Fatal(err)
		}
		f.Add(buf.Bytes())
	}
	f.Add(append(magic[:], []byte("block\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\x00\x00\x00\x00")...))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		for i := 0; i < 4; i++ {
			before := r.Len()
			m, err := ReadMessage(r, magic)
			if err != nil {
				return
			}
			if len(m.Payload) > MaxPayload || len(m.Command) > 12 {
				t.Fatal("limits")
			}
			var w bytes.Buffer
			if err := WriteMessage(&w, magic, m.Command, m.Payload); err != nil {
				t.Fatal(err)
			}
			start := len(data) - before
			if !bytes.Equal(w.Bytes(), data[start:start+w.Len()]) {
				t.Fatal("framing not canonical")
			}
			decodeAll(t, m.Payload)
		}
	})
}

func FuzzDecodePayload(f *testing.F) {
	for _, p := range wireSeeds() {
		f.Add(p)
	}
	f.Add([]byte{0xfe, 0x50, 0xc3, 0x00, 0x00}) // inv count 50,000 with no items
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, payload []byte) {
		decodeAll(t, payload)
	})
}
