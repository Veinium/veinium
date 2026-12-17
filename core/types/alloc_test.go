package types

import (
	"bytes"
	"runtime"
	"testing"
)

// A transaction of many minimal inputs (empty scripts) must not allocate far more than its own size: the decoder
// used to allocate a 64 KiB buffer per script.
func TestDeserializeTxAllocationBounded(t *testing.T) {
	const inputs = 40_000 // ~1.6 MB of inputs, within one 2 MB block
	tx := &Tx{Version: 1, Inputs: make([]TxIn, inputs), Outputs: []TxOut{{Value: 1, ScriptPubKey: []byte{0x51}}}}
	raw := tx.Bytes()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got, err := DeserializeTx(bytes.NewReader(raw))
	runtime.ReadMemStats(&after)
	if err != nil || len(got.Inputs) != inputs {
		t.Fatal(err)
	}
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("%d-byte tx with %d empty-script inputs: %d bytes allocated while decoding", len(raw), inputs, alloc)
	if alloc > 20*uint64(len(raw)) {
		t.Fatalf("decoding allocated %d bytes for a %d-byte tx", alloc, len(raw))
	}
}
