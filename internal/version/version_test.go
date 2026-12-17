package version

import (
	"strings"
	"testing"
)

func TestStrings(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "9.8.7-test"
	if got := UserAgent("veiniumd"); got != "/veiniumd:9.8.7-test/" {
		t.Fatalf("UserAgent = %q", got)
	}
	if got := String("veinium-cli"); !strings.HasPrefix(got, "veinium-cli 9.8.7-test (go") {
		t.Fatalf("String = %q", got)
	}
}
