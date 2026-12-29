package consensus

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

// Bitcoin block 982,144 (2026-12-29), header time 1798538679, bits 0x170238da.
const btc982144 = "0000002e300bebd590facb0ed83367a3e54305ce67a2e45674cd000000000000000000000ccb0a84f455bbd7870180a5c13378de41ddfec078ff3e96bb2191318a8a5918b785336bda3802179a1392b3"

const btc982144Time = 1798538679

func anchorParams(launch int64) *Params {
	p := MainNetParams()
	p.LaunchTime = launch
	return p
}

func TestLaunchAnchorHeader(t *testing.T) {
	h, err := hex.DecodeString(btc982144)
	if err != nil || len(h) != BitcoinHeaderSize {
		t.Fatal("bad vector")
	}
	if got := types.DoubleSHA256(h).String(); got != "000000000000000000017bfa42d4226bdee9295bcfbe7d8d6c4b40bc4af2a26c" {
		t.Fatalf("vector hash %s", got)
	}
	if err := CheckLaunchAnchorHeader(h, anchorParams(btc982144Time)); err != nil {
		t.Fatalf("a real Bitcoin header stamped at the launch second: %v", err)
	}
	// one second too old: this is what makes block 1 impossible before the launch
	if err := CheckLaunchAnchorHeader(h, anchorParams(btc982144Time+1)); !errors.Is(err, ErrLaunchAnchorTime) {
		t.Fatalf("header older than the launch: %v", err)
	}
	// the real mainnet parameters refuse it for the same reason
	if err := CheckLaunchAnchorHeader(h, MainNetParams()); !errors.Is(err, ErrLaunchAnchorTime) {
		t.Fatalf("mainnet: %v", err)
	}
	// a later time written into the same header breaks its proof of work
	forged := append([]byte(nil), h...)
	binary.LittleEndian.PutUint32(forged[68:72], uint32(MainNetLaunchTime))
	if err := CheckLaunchAnchorHeader(forged, MainNetParams()); !errors.Is(err, ErrLaunchAnchorPoW) {
		t.Fatalf("re-stamped header: %v", err)
	}
	// a header anyone can grind on a CPU (regtest difficulty), stamped after the launch, with valid work for its
	// own bits: refused for its difficulty
	easy := make([]byte, BitcoinHeaderSize)
	binary.LittleEndian.PutUint32(easy[68:72], uint32(MainNetLaunchTime+5))
	binary.LittleEndian.PutUint32(easy[72:76], 0x207fffff)
	target, _ := TargetFromBits(0x207fffff)
	for n := uint32(0); HashToBig(types.DoubleSHA256(easy)).Cmp(target) > 0; n++ {
		binary.LittleEndian.PutUint32(easy[76:80], n)
	}
	if err := CheckLaunchAnchorHeader(easy, MainNetParams()); !errors.Is(err, ErrLaunchAnchorWork) {
		t.Fatalf("easy header: %v", err)
	}
	// the bound: twice the target of the reference bits passes, one more does not (checked on the comparison,
	// with a header whose bits encode a target just above the bound)
	above := append([]byte(nil), h...)
	binary.LittleEndian.PutUint32(above[72:76], 0x17047200) // 0x047200 > 2 * 0x0238da = 0x0471b4
	if err := CheckLaunchAnchorHeader(above, anchorParams(btc982144Time)); !errors.Is(err, ErrLaunchAnchorWork) {
		t.Fatalf("target above the bound: %v", err)
	}
	for _, bits := range []uint32{0, 0x17800001, 0xff123456} { // zero, negative, overflow
		bad := append([]byte(nil), h...)
		binary.LittleEndian.PutUint32(bad[72:76], bits)
		if err := CheckLaunchAnchorHeader(bad, anchorParams(btc982144Time)); !errors.Is(err, ErrLaunchAnchorWork) {
			t.Fatalf("bits %08x: %v", bits, err)
		}
	}
	if err := CheckLaunchAnchorHeader(h[:79], anchorParams(btc982144Time)); !errors.Is(err, ErrLaunchAnchorForm) {
		t.Fatalf("short header: %v", err)
	}
	if err := CheckLaunchAnchorHeader(h, TestNetParams()); err == nil {
		t.Fatal("a network without an anchor accepted one")
	}
}

func TestLaunchAnchorCoinbase(t *testing.T) {
	h, _ := hex.DecodeString(btc982144)
	p := anchorParams(btc982144Time)
	pay := P2PKHScript([20]byte{7})
	mk := func(outs ...types.TxOut) *types.Block {
		cb := CreateCoinbaseWithDevFund(1, 6*CoinUnit, 0, pay, nil, p)
		cb.Outputs = append(cb.Outputs, outs...)
		return &types.Block{Txs: []*types.Tx{cb}}
	}
	good := types.TxOut{ScriptPubKey: LaunchAnchorScript(h)}
	if len(good.ScriptPubKey) != 1+2+4+80 || good.ScriptPubKey[0] != 0x6a {
		t.Fatalf("script form: %x", good.ScriptPubKey)
	}
	if err := CheckLaunchAnchor(mk(good), 1, p); err != nil {
		t.Fatalf("good block 1: %v", err)
	}
	if err := CheckLaunchAnchor(mk(), 1, p); !errors.Is(err, ErrLaunchAnchorMissing) {
		t.Fatalf("no anchor: %v", err)
	}
	if err := CheckLaunchAnchor(mk(good, good), 1, p); !errors.Is(err, ErrLaunchAnchorMissing) {
		t.Fatalf("two anchors: %v", err)
	}
	paid := good
	paid.Value = 1
	if err := CheckLaunchAnchor(mk(paid), 1, p); !errors.Is(err, ErrLaunchAnchorForm) {
		t.Fatalf("anchor with a value: %v", err)
	}
	long := types.TxOut{ScriptPubKey: append(append([]byte(nil), good.ScriptPubKey...), 0x00)}
	if err := CheckLaunchAnchor(mk(long), 1, p); !errors.Is(err, ErrLaunchAnchorForm) {
		t.Fatalf("trailing byte: %v", err)
	}
	old := types.TxOut{ScriptPubKey: LaunchAnchorScript(h)}
	if err := CheckLaunchAnchor(mk(old), 1, anchorParams(btc982144Time+1)); !errors.Is(err, ErrLaunchAnchorTime) {
		t.Fatalf("old header in block 1: %v", err)
	}
	// only block 1, only networks with the rule
	if err := CheckLaunchAnchor(mk(), 2, p); err != nil {
		t.Fatalf("block 2: %v", err)
	}
	if err := CheckLaunchAnchor(mk(), 1, TestNetParams()); err != nil {
		t.Fatalf("testnet block 1: %v", err)
	}
	if !MainNetParams().LaunchAnchorActive(1) || MainNetParams().LaunchAnchorActive(2) || MainNetParams().MinPeerVersion != 2 {
		t.Fatal("mainnet must anchor block 1 and refuse peers below protocol version 2")
	}
	for _, q := range []*Params{TestNetParams(), RegTestParams()} {
		if q.LaunchAnchorActive(1) || q.MinPeerVersion > 1 {
			t.Fatalf("%s must not have the launch rules", q.Name)
		}
	}
}
