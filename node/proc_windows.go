//go:build windows

package node

import "os"

// processAlive: on Windows FindProcess opens a process handle and fails if the PID does not exist.
func processAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	p.Release()
	return true
}
