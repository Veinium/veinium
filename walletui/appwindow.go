package walletui

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// appBrowsers lists Chromium-based browsers that support --app (a window without tabs or address bar), most
// common first per platform. The wallet UI then looks and behaves like a desktop application.
func appBrowsers() []string {
	switch runtime.GOOS {
	case "windows":
		var c []string
		for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LocalAppData"} {
			if d := os.Getenv(env); d != "" {
				c = append(c,
					filepath.Join(d, `Microsoft\Edge\Application\msedge.exe`),
					filepath.Join(d, `Google\Chrome\Application\chrome.exe`),
					filepath.Join(d, `BraveSoftware\Brave-Browser\Application\brave.exe`))
			}
		}
		return c
	case "darwin":
		return []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		}
	default:
		var c []string
		for _, n := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"} {
			if p, err := exec.LookPath(n); err == nil {
				c = append(c, p)
			}
		}
		return c
	}
}

// OpenAppWindow opens url in its own application window (Chromium --app mode, separate profile under profileDir
// so it never mixes with the user's browsing). It falls back to the default browser when no such browser exists.
func OpenAppWindow(url, profileDir string) error {
	for _, b := range appBrowsers() {
		if st, err := os.Stat(b); err != nil || st.IsDir() {
			continue
		}
		args := []string{"--app=" + url, "--window-size=1280,860", "--no-first-run", "--no-default-browser-check",
			"--disable-extensions", "--disable-sync"}
		if profileDir != "" {
			if err := os.MkdirAll(profileDir, 0o700); err == nil {
				args = append(args, "--user-data-dir="+profileDir)
			}
		}
		cmd := exec.Command(b, args...)
		if err := cmd.Start(); err != nil {
			continue
		}
		go cmd.Wait()
		return nil
	}
	return OpenBrowser(url)
}
