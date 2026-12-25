package p2p_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Veinium/veinium/node"
	"github.com/Veinium/veinium/node/internal/testutil"
)

// Bans written by another release are dropped at start: a node that was behind a rule change bans honest peers
// for blocks it could not validate, and the ban must not survive the upgrade (GitHub issue 16).
func TestBansOfAnotherReleaseAreDropped(t *testing.T) {
	clk := testutil.NewClock()
	dir := t.TempDir()
	until := time.Now().Add(24 * time.Hour).Unix()
	for _, file := range []string{
		`{"version":1,"bans":{"10.1.2.3":` + itoa(until) + `}}`,                         // written before releases were recorded
		`{"version":1,"release":"0.0.1-older","bans":{"10.1.2.3":` + itoa(until) + `}}`, // written by another release
	} {
		if err := os.WriteFile(filepath.Join(dir, "banlist.json"), []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		n := newNode(t, clk, func(c *node.Config) { c.DataDir = dir })
		if bs := n.P2P.Bans(); len(bs) != 0 || n.P2P.IsBanned("10.1.2.3") {
			t.Fatalf("bans kept from %s: %+v", file, bs)
		}
		n.Stop()
	}
}

func itoa(v int64) string {
	b := []byte{}
	for ; v > 0; v /= 10 {
		b = append([]byte{byte('0' + v%10)}, b...)
	}
	return string(b)
}
