//go:build !race

package chain_test

import "testing"

func skipUnderRace(t *testing.T) {}
