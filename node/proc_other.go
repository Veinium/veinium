//go:build !windows

package node

import (
	"os"
	"syscall"
)

// processAlive sends signal 0 to test for existence.
func processAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}
