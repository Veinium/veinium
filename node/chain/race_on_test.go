//go:build race

package chain_test

import "testing"

// The light-cache starvation scenarios build KawPow light caches for dozens of blocks. Under the race detector one
// of them runs for more than 20 minutes and the package passes the CI time limit; they run in the ordinary test
// jobs on Linux, Windows and macOS.
func skipUnderRace(t *testing.T) {
	t.Skip("too slow under the race detector; covered by the ordinary test jobs")
}
