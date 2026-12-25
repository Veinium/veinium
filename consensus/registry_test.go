package consensus

import (
	"testing"

	"github.com/Veinium/veinium/core/types"
)

func ent(tagS string, height int64, prev, self string) RegistryEntry {
	return RegistryEntry{Tag: tag(tagS), ParentHeight: height, ParentPrev: h32(prev), ParentHash: h32(self)}
}

func TestRegistryConflicts(t *testing.T) {
	tests := []struct {
		name   string
		seq    []RegistryEntry
		alerts []int // depth per alert, in order
		deep   []bool
	}{
		{"linear chain no alert", []RegistryEntry{
			ent("LTC", 100, "b99", "s100"), ent("LTC", 101, "b100", "s101"), ent("LTC", 102, "b101", "s102")}, nil, nil},
		{"two shares on the same parent block", []RegistryEntry{
			ent("LTC", 100, "b99", "s100a"), ent("LTC", 100, "b99", "s100b")}, nil, nil},
		{"different prev at the tip orphans 2 parent blocks", []RegistryEntry{
			ent("LTC", 100, "b99", "s100a"), ent("LTC", 100, "b99x", "s100b")}, []int{2}, []bool{false}},
		{"parent reorg depth 5 is deep", []RegistryEntry{
			ent("BTC", 100, "b99", "a"), ent("BTC", 101, "b100", "b"), ent("BTC", 102, "b101", "c"),
			ent("BTC", 103, "b102", "d"), ent("BTC", 104, "b103", "e"),
			ent("BTC", 101, "b100x", "f")}, []int{5}, []bool{true}},
		{"depth 4 is deep", []RegistryEntry{
			ent("BTC", 10, "p9", "a"), ent("BTC", 11, "p10", "b"), ent("BTC", 12, "p11", "c"),
			ent("BTC", 10, "p9x", "d")}, []int{4}, []bool{true}},
		{"new branch continues without re-alerting", []RegistryEntry{
			ent("RVN", 100, "b99", "a"), ent("RVN", 101, "b100", "b"), ent("RVN", 102, "b101", "c"),
			ent("RVN", 101, "b100x", "d"), ent("RVN", 102, "b101x", "e"), ent("RVN", 103, "b102x", "f")}, []int{3}, []bool{true}},
		{"unknown height ignored", []RegistryEntry{
			ent("XYZ", -1, "a", "a1"), ent("XYZ", -1, "b", "b1")}, nil, nil},
		{"depth 3 is deep (threshold)", []RegistryEntry{
			ent("BTC", 10, "p9", "a"), ent("BTC", 11, "p10", "b"), ent("BTC", 12, "p11", "c"),
			ent("BTC", 11, "p10x", "d")}, []int{3}, []bool{true}},
		{"depth 2 is not deep", []RegistryEntry{
			ent("BTC", 10, "p9", "a"), ent("BTC", 11, "p10", "b"),
			ent("BTC", 11, "p10x", "d")}, []int{2}, []bool{false}},
		{"tags are independent", []RegistryEntry{
			ent("AAA", 5, "x", "1"), ent("BBB", 5, "y", "2")}, nil, nil},
		{"duplicate record is a no-op", []RegistryEntry{
			ent("LTC", 100, "b99", "s"), ent("LTC", 100, "b99x", "s")}, nil, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRegistry()
			var got []Alert
			for _, e := range tc.seq {
				got = append(got, r.Record(e)...)
			}
			if len(got) != len(tc.alerts) {
				t.Fatalf("alerts %+v", got)
			}
			for i, a := range got {
				if a.Depth != tc.alerts[i] || a.Deep != tc.deep[i] {
					t.Fatalf("alert %d depth %d deep %v", i, a.Depth, a.Deep)
				}
			}
			if len(r.Alerts()) != len(got) {
				t.Fatal("Alerts()")
			}
		})
	}
}

func TestRegistryEntriesAndBounds(t *testing.T) {
	r := NewRegistry()
	r.MaxKeep = 10
	for i := int64(0); i < 100; i++ {
		r.Record(ent("LTC", i, "p"+string(rune(i)), "s"+string(rune(i))))
	}
	es := r.Entries(tag("LTC"))
	if len(es) > 20 || es[len(es)-1].ParentHeight != 99 {
		t.Fatalf("bounded entries %d", len(es))
	}
	if r.Entries(tag("NONE")) != nil || len(r.Tags()) != 1 {
		t.Fatal("tags")
	}
	// Returned slices are copies.
	es[0].ParentHeight = -42
	if r.Entries(tag("LTC"))[0].ParentHeight == -42 {
		t.Fatal("not a copy")
	}
}

func TestNewRegistryEntryFromAux(t *testing.T) {
	p := RegTestParams()
	h := auxHeader(types.AlgoKawPow, p.PowLimitBits[2])
	s := defaultAux()
	s.tag, s.parentHeight, s.parentPrev = "RVN", 3_000_000, h32("rvnprev")
	a := buildAux(t, &h, p.PowLimit[2], s)
	e := NewRegistryEntry(&h, a, 77)
	if e.Tag != tag("RVN") || e.ParentHeight != 3_000_000 || e.ParentPrev != h32("rvnprev") || e.VeinHeight != 77 || e.VeinHash != h.Hash() {
		t.Fatalf("%+v", e)
	}
	// Two kawpow shares at the same parent height but a different parent prev -> alert via real entries.
	r := NewRegistry()
	r.Record(e)
	s.parentPrev = h32("rvnprev-other")
	h2 := h
	h2.Time++
	e2 := NewRegistryEntry(&h2, buildAux(t, &h2, p.PowLimit[2], s), 78)
	if al := r.Record(e2); len(al) != 1 || al[0].Depth != 2 || al[0].Old.VeinHeight != 77 || al[0].New.VeinHeight != 78 {
		t.Fatalf("alerts %+v", al)
	}
}
