package consensus

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

func TestParamsSpecValues(t *testing.T) {
	for _, p := range []*Params{MainNetParams(), TestNetParams(), RegTestParams()} {
		t.Run(p.Name, func(t *testing.T) {
			if p.TargetSpacing != 60 || p.TargetSpacingAlgo(1) != 60*int64(p.NumEnabled(1)) || p.LWMAWindow != 45 || p.MaxConsecutive != 6 {
				t.Fatal("difficulty params")
			}
			if p.BaseSubsidy != 10*CoinUnit || p.CoinbaseMaturity != 100 || p.BalanceWindow != 360 {
				t.Fatal("reward params")
			}
			if p.FinalityDepth != 10 || p.FinalityPerFamily != 2 || p.FinalityFamilies != 2 {
				t.Fatal("finality params")
			}
			if p.ChainID != 0x564E || p.MaxFutureTime != 120 {
				t.Fatal("chain id / future time")
			}
			if p.MaxMoney != 2*p.BaseSubsidy*p.HalvingInterval {
				t.Fatalf("MaxMoney %d", p.MaxMoney)
			}
			for a := 0; a < types.NumAlgos; a++ {
				if BigToCompact(p.PowLimit[a]) != p.PowLimitBits[a] {
					t.Fatalf("powLimit %d not canonical", a)
				}
			}
		})
	}
	m, tn := MainNetParams(), TestNetParams()
	if m.HalvingInterval != 1_051_200 || m.MaxMoney != 21_024_000*CoinUnit {
		t.Fatal("mainnet emission")
	}
	rt := RegTestParams()
	if m.Magic != [4]byte{0xf7, 0x56, 0x4e, 0x4d} || tn.Magic != [4]byte{0xf7, 0x76, 0x6e, 0x33} ||
		rt.Magic != [4]byte{0xf7, 0x72, 0x6e, 0x6d} {
		t.Fatal("magic")
	}
	if m.P2PPort != 7740 || m.RPCPort != 7741 || tn.P2PPort != 17740 || tn.RPCPort != 17741 {
		t.Fatal("ports")
	}
	if m.AddrVersion != 0x46 || tn.AddrVersion != 0x7f {
		t.Fatal("addr versions")
	}
}

func TestGenesis(t *testing.T) {
	for _, p := range []*Params{MainNetParams(), TestNetParams(), RegTestParams()} {
		t.Run(p.Name, func(t *testing.T) {
			g := p.Genesis
			if g.Hash() != p.GenesisHash {
				t.Fatal("GenesisHash")
			}
			if g.Header.Algo() != types.AlgoSHA256D || g.Header.IsAuxPow() || !g.Header.PrevBlock.IsZero() {
				t.Fatal("genesis header shape")
			}
			if g.Header.Time != GenesisTime || g.Header.Bits != p.PowLimitBits[0] {
				t.Fatal("genesis time/bits")
			}
			if err := CheckBlockSanity(g, p); err != nil {
				t.Fatalf("sanity: %v", err)
			}
			// real pow package too
			ok, err := realPowVerify(types.AlgoSHA256D, g.Header.Bytes(), CompactToBig(g.Header.Bits))
			if err != nil || !ok {
				t.Fatal("genesis fails real pow.Verify")
			}
			cb := g.Txs[0]
			msg := GenesisMessage
			if p.Name == "testnet" {
				msg = TestNet3GenesisMessage
			}
			if !cb.IsCoinbase() || !bytes.Contains(cb.Inputs[0].ScriptSig, []byte(msg)) {
				t.Fatal("genesis coinbase message")
			}
			if h, ok := ParseBIP34Height(cb.Inputs[0].ScriptSig); !ok || h != 0 {
				t.Fatal("genesis BIP34 height")
			}
			if len(cb.Outputs) != 1 || cb.Outputs[0].Value != 0 || cb.Outputs[0].ScriptPubKey[0] != opReturn {
				t.Fatal("genesis coinbase must be unspendable")
			}
		})
	}
	for _, c := range []struct {
		p    *Params
		hash string
	}{{MainNetParams(), MainNetGenesisHash}, {TestNetParams(), TestNetGenesisHash}, {RegTestParams(), RegTestGenesisHash}} {
		if c.p.GenesisHash.String() != c.hash {
			t.Fatalf("%s genesis %s, want %s", c.p.Name, c.p.GenesisHash, c.hash)
		}
	}
	if MainNetGenesisHash != "000005be73c73cba9d724e76e78aaf0c69c2e5ad3da9841bbd0f93e2eb3b9ece" ||
		TestNetGenesisHash != "000002623f8042f052785dfad0ce922e4b049109fbd64f26c26133e6651ee1cd" ||
		RegTestGenesisHash != "48eedf93acb4404b2fe61604ea88827169382d978880019a4c80b3160b476b7a" {
		t.Fatal("genesis hash constants changed")
	}
	if GenesisMessage != "Veinium 2026-12-16 - mine what you want, protect small chains" {
		t.Fatal("genesis message")
	}
	if MainNetParams().GenesisHash == TestNetParams().GenesisHash {
		t.Fatal("mainnet and testnet genesis must differ (different bits)")
	}
}

func TestParamsAreIndependentCopies(t *testing.T) {
	a := RegTestParams()
	a.Genesis.Header.Nonce = 12345
	a.PowLimit[0].SetInt64(1)
	b := RegTestParams()
	if b.Genesis.Hash() != b.GenesisHash || b.PowLimit[0].Cmp(CompactToBig(b.PowLimitBits[0])) != 0 {
		t.Fatal("params share mutable state")
	}
}

func TestAddressPrefixes(t *testing.T) {
	m, tn, rt := MainNetParams(), TestNetParams(), RegTestParams()
	for _, pkh := range [][20]byte{{}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, Hash160([]byte("x")), Hash160([]byte("veinium"))} {
		am, at, ar := EncodeAddress(pkh, m), EncodeAddress(pkh, tn), EncodeAddress(pkh, rt)
		if !strings.HasPrefix(am, "V") {
			t.Fatalf("mainnet address %s does not start with V", am)
		}
		if !strings.HasPrefix(at, "t") || !strings.HasPrefix(ar, "t") {
			t.Fatalf("testnet/regtest address %s / %s does not start with t", at, ar)
		}
		if am[0] == at[0] {
			t.Fatal("mainnet and testnet prefixes must differ")
		}
	}
}
