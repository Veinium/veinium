package types

import "testing"

func TestAlgoRegistry(t *testing.T) {
	want := []struct {
		id     int
		name   string
		family int
		parent ParentFormat
		direct bool
	}{
		{0, "sha256d", FamilyASIC, ParentBitcoin80, true},
		{1, "scrypt", FamilyASIC, ParentBitcoin80, true},
		{2, "kawpow", FamilyGPU, ParentKawPow, false},
		{3, "x11", FamilyASIC, ParentBitcoin80, true},
		{4, "groestl", FamilyGPU, ParentBitcoin80, true},
		{5, "equihash200", FamilyASIC, ParentZcash, false},
		{6, "equihash144", FamilyGPU, ParentZcash, false},
		{7, "randomx", FamilyCPU, ParentMonero, false},
		{8, "sha512256d", FamilyASIC, ParentBitcoin80, true},
		{9, "skein", FamilyASIC, ParentBitcoin80, true},
		{10, "qubit", FamilyASIC, ParentBitcoin80, true},
		{11, "odocrypt", FamilyGPU, ParentBitcoin80, true},
		{12, "firopow", FamilyGPU, ParentKawPow, false},
	}
	if NumAlgos != len(want) || NumAlgos > MaxAlgoID+1 {
		t.Fatalf("NumAlgos %d", NumAlgos)
	}
	for _, w := range want {
		a, ok := Algo(w.id)
		if !ok || a.ID != w.id || a.Name != w.name || a.Family != w.family || a.Parent != w.parent || a.Direct != w.direct {
			t.Fatalf("algo %d: %+v", w.id, a)
		}
		if AlgoName(w.id) != w.name || AlgoFamily(w.id) != w.family || AlgoParentFormat(w.id) != w.parent ||
			AlgoDirect(w.id) != w.direct {
			t.Fatalf("algo %d accessors", w.id)
		}
		if id, ok := AlgoFromName(w.name); !ok || id != w.id {
			t.Fatalf("AlgoFromName(%s)", w.name)
		}
		// The id round-trips through the header version bits 8..11 without touching other bits.
		h := Header{Version: 0x20000000 | VersionAuxPow}
		h.SetAlgo(w.id)
		if h.Algo() != w.id || !h.IsAuxPow() || uint32(h.Version)&0xF0000000 != 0x20000000 {
			t.Fatalf("version bits for %d: %08x", w.id, h.Version)
		}
	}
	if Algos[AlgoEquihash200].EquihashN != 200 || Algos[AlgoEquihash200].EquihashK != 9 ||
		Algos[AlgoEquihash144].EquihashN != 144 || Algos[AlgoEquihash144].EquihashK != 5 {
		t.Fatal("equihash parameters")
	}
	for _, bad := range []int{-1, NumAlgos, MaxAlgoID} {
		if ValidAlgo(bad) || AlgoName(bad) != "unknown" || AlgoFamily(bad) != -1 || AlgoDirect(bad) {
			t.Fatalf("invalid id %d accepted", bad)
		}
	}
	if _, ok := AlgoFromName("SHA256D"); ok {
		t.Fatal("names are exact lower case")
	}
	if ParentZcash.String() != "zcash" || ParentMonero.String() != "monero" || FamilyName(FamilyCPU) != "cpu" {
		t.Fatal("strings")
	}
}

func TestAlgoMask(t *testing.T) {
	m := MaskOf(AlgoSHA256D, AlgoKawPow, AlgoRandomX, 99, -1)
	if m.Count() != 3 || !m.Has(AlgoRandomX) || m.Has(AlgoScrypt) || m.Has(99) {
		t.Fatalf("mask %b", m)
	}
	if l := m.List(); len(l) != 3 || l[0] != 0 || l[1] != 2 || l[2] != 7 {
		t.Fatalf("list %v", l)
	}
	if n := m.Names(); n[2] != "randomx" {
		t.Fatalf("names %v", n)
	}
	if AllAlgos.Count() != NumAlgos {
		t.Fatal("AllAlgos")
	}
}
