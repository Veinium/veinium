//go:build !windows

package walletui

import (
	"errors"
	"os/exec"
	"runtime"
)

func hideWindow(*exec.Cmd) {}

// OpenBrowser opens url in the default browser.
func OpenBrowser(url string) error {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	cmd := exec.Command(name, url)
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

var errDialogCancelled = errors.New("cancelled")

const saveDialogSupported = false

func saveDialog(string, string) (string, error) {
	return "", errors.New("no native file dialog on this platform: type the destination path")
}
