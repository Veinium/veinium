package explorer

import (
	"strings"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

func TestAlgoMaps(t *testing.T) {
	fam := map[string]string{"sha256d": "ASIC", "scrypt": "ASIC", "kawpow": "GPU", "x11": "ASIC", "groestl": "GPU",
		"equihash200": "ASIC", "equihash144": "GPU", "randomx": "CPU",
		"sha512256d": "ASIC", "skein": "ASIC", "qubit": "ASIC", "odocrypt": "GPU", "firopow": "GPU"}
	if len(Algos) != len(fam) {
		t.Fatal(Algos)
	}
	// The explorer's lists follow the consensus registry (ids, names, families).
	for id, a := range Algos {
		if types.AlgoName(id) != a || strings.ToUpper(types.FamilyName(types.AlgoFamily(id))) != fam[a] {
			t.Fatalf("explorer algo %d %s does not match the registry", id, a)
		}
	}
	if len(Algos) != types.NumAlgos {
		t.Fatalf("explorer lists %d algos, registry %d", len(Algos), types.NumAlgos)
	}
	for _, a := range Algos {
		if familyOf(a) != fam[a] || algoClass(a) != "algo-"+a {
			t.Fatalf("%s: %s %s", a, familyOf(a), algoClass(a))
		}
	}
	if algoClass("<script>") != "algo-unknown" {
		t.Fatal("untrusted class")
	}
	l := &Live{Algos: map[string]AlgoInfo{"randomx": {}, "sha256d": {}, "x11": {}}}
	if got := l.EnabledAlgos(); len(got) != 3 || got[0] != "sha256d" || got[1] != "x11" || got[2] != "randomx" {
		t.Fatal(got)
	}
	if got := (&Live{}).EnabledAlgos(); len(got) != 5 || got[4] != "groestl" {
		t.Fatal(got)
	}
	if HashrateEstimate(1, 8) != 4294967296.0/480 || HashrateEstimate(1, 3) != 4294967296.0/180 {
		t.Fatal("spacing")
	}
}
