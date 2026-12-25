// Package version holds the release version of every Veinium binary.
//
// Release builds set it at link time (see scripts/release.ps1 and scripts/release.sh):
//
//	go build -ldflags "-X github.com/Veinium/veinium/internal/version.Version=1.0.0" ./cmd/veiniumd
//
// Keep Version a plain string variable initialised to a constant: the linker's -X only works on such variables.
package version

import "runtime"

// Version is the release version (semantic version without a leading "v"). Development builds report "1.0.0-dev".
var Version = "1.0.0-dev"

// UserAgent returns the BIP14-style user agent of a program, for example "/veiniumd:1.0.0/".
func UserAgent(program string) string { return "/" + program + ":" + Version + "/" }

// String returns the line printed by -version, for example "veiniumd 1.0.0 (go1.27.5 linux/amd64)".
func String(program string) string {
	return program + " " + Version + " (" + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH + ")"
}
