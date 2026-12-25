//go:build windows

// Command veinium-setup installs Veinium Wallet for the current user (no administrator rights): it copies the
// embedded release files to %LOCALAPPDATA%\Programs\Veinium, creates Start menu and desktop shortcuts, registers
// an uninstaller in "Installed apps" and starts the wallet. It never touches wallet data (%APPDATA%\Veinium).
//
// The same executable is the uninstaller (copied as uninstall.exe). Release builds fill payload/ first
// (scripts/release.ps1); a plain `go build` embeds only payload/README.txt and refuses to install.
package main

import (
	"embed"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Veinium/veinium/internal/version"
)

//go:embed payload
var payload embed.FS

const (
	appName    = "Veinium Wallet"
	publisher  = "The Veinium developers"
	uninstKey  = `Software\Microsoft\Windows\CurrentVersion\Uninstall\VeiniumWallet`
	walletExe  = "veinium-wallet.exe"
	mbOK       = 0x0
	mbOKCancel = 0x1
	mbIconInfo = 0x40
	mbIconWarn = 0x30
	mbIconErr  = 0x10
	idOK       = 1
)

var (
	user32      = syscall.NewLazyDLL("user32.dll")
	procMsgBox  = user32.NewProc("MessageBoxW")
	advapi32    = syscall.NewLazyDLL("advapi32.dll")
	procRegCrt  = advapi32.NewProc("RegCreateKeyExW")
	procRegSet  = advapi32.NewProc("RegSetValueExW")
	procRegDel  = advapi32.NewProc("RegDeleteTreeW")
	procRegCls  = advapi32.NewProc("RegCloseKey")
	ole32       = syscall.NewLazyDLL("ole32.dll")
	procCoInit  = ole32.NewProc("CoInitializeEx")
	procCoCreat = ole32.NewProc("CoCreateInstance")
	procCoUnini = ole32.NewProc("CoUninitialize")
)

// quiet (-quiet / /S) skips every dialog and does not start the wallet: for scripted installs and tests.
var quiet bool

func msg(text string, flags uintptr) int {
	if quiet {
		if flags&mbIconErr != 0 || flags&mbIconWarn != 0 && flags&mbOKCancel == 0 {
			fmt.Fprintln(os.Stderr, text)
		}
		return idOK
	}
	t, _ := syscall.UTF16PtrFromString(text)
	c, _ := syscall.UTF16PtrFromString(appName + " " + version.Version + " setup")
	r, _, _ := procMsgBox.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), flags)
	return int(r)
}

func installDir() string {
	return filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs", "Veinium")
}

func startMenuDir() string {
	return filepath.Join(os.Getenv("APPDATA"), `Microsoft\Windows\Start Menu\Programs`)
}

func desktopDir() string {
	return filepath.Join(os.Getenv("USERPROFILE"), "Desktop")
}

func main() {
	var rest []string
	for _, a := range os.Args[1:] {
		if a == "-quiet" || strings.EqualFold(a, "/S") {
			quiet = true
		} else {
			rest = append(rest, a)
		}
	}
	if len(rest) > 0 && rest[0] == "-uninstall" {
		uninstall(rest[1:])
		return
	}
	if strings.EqualFold(filepath.Base(os.Args[0]), "uninstall.exe") {
		// run from a temporary copy so the installed folder (and uninstall.exe itself) can be removed
		self, _ := os.Executable()
		tmp := filepath.Join(os.TempDir(), "veinium-uninstall.exe")
		if err := copyFile(self, tmp); err == nil {
			a := []string{"-uninstall", filepath.Dir(self)}
			if quiet {
				a = append(a, "-quiet")
			}
			cmd := exec.Command(tmp, a...)
			if cmd.Start() == nil {
				return
			}
		}
		uninstall([]string{filepath.Dir(self)})
		return
	}
	install()
}

func install() {
	if _, err := fs.Stat(payload, "payload/"+walletExe); err != nil {
		msg("This setup program was built without the wallet files. Download the official Veinium-Setup from https://veinium.org/download/.", mbOK|mbIconErr)
		os.Exit(1)
	}
	dir := installDir()
	if msg(fmt.Sprintf("Install %s %s for this Windows user?\n\nFolder: %s\nShortcuts: Start menu and desktop.\nNo administrator rights are needed. Your wallet data (%%APPDATA%%\\Veinium) is never touched.\n\nPublisher: %s - https://veinium.org",
		appName, version.Version, dir, publisher), mbOKCancel|mbIconInfo) != idOK {
		return
	}
	if err := copyPayload(dir); err != nil {
		msg("Installation failed: "+err.Error()+"\n\nIf Veinium Wallet is running, close it and run setup again.", mbOK|mbIconErr)
		os.Exit(1)
	}
	self, _ := os.Executable()
	if err := copyFile(self, filepath.Join(dir, "uninstall.exe")); err != nil {
		msg("Could not write the uninstaller: "+err.Error(), mbOK|mbIconErr)
		os.Exit(1)
	}
	target := filepath.Join(dir, walletExe)
	var warn []string
	for _, lnk := range []string{filepath.Join(startMenuDir(), appName+".lnk"), filepath.Join(desktopDir(), appName+".lnk")} {
		if err := shortcut(lnk, target, dir, "Veinium (VNM) wallet"); err != nil {
			warn = append(warn, "shortcut "+lnk+": "+err.Error())
		}
	}
	if err := register(dir, target); err != nil {
		warn = append(warn, "uninstall entry: "+err.Error())
	}
	text := appName + " is installed.\n\nIt opens in its own window. Start it any time from the Start menu or the desktop shortcut."
	if len(warn) > 0 {
		text += "\n\nWarnings:\n" + strings.Join(warn, "\n")
	}
	msg(text, mbOK|mbIconInfo)
	if quiet {
		return
	}
	cmd := exec.Command(target)
	cmd.Dir = dir
	_ = cmd.Start()
}

func copyPayload(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return fs.WalkDir(payload, "payload", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "payload" {
			return err
		}
		rel := strings.TrimPrefix(p, "payload/")
		if rel == "README.txt" {
			return nil // placeholder of plain builds
		}
		dst := filepath.Join(dir, filepath.FromSlash(rel))
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		in, err := payload.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		tmp := dst + ".new"
		out, err := os.Create(tmp)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			os.Remove(tmp)
			return err
		}
		if err := out.Close(); err != nil {
			os.Remove(tmp)
			return err
		}
		os.Remove(dst)
		return os.Rename(tmp, dst)
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func uninstall(args []string) {
	dir := installDir()
	if len(args) > 0 && args[0] != "" {
		dir = args[0]
	}
	// only ever delete our own install folder
	if !strings.EqualFold(filepath.Clean(dir), filepath.Clean(installDir())) {
		msg("Refusing to uninstall from an unexpected folder: "+dir, mbOK|mbIconErr)
		os.Exit(1)
	}
	if msg("Remove "+appName+" from this computer?\n\nYour wallet and its data in %APPDATA%\\Veinium are KEPT. Keep your recovery phrase or wallet backup safe.", mbOKCancel|mbIconWarn) != idOK {
		return
	}
	for _, lnk := range []string{filepath.Join(startMenuDir(), appName+".lnk"), filepath.Join(desktopDir(), appName+".lnk")} {
		os.Remove(lnk)
	}
	k, _ := syscall.UTF16PtrFromString(uninstKey)
	procRegDel.Call(uintptr(syscall.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(k)))
	if err := os.RemoveAll(dir); err != nil {
		msg("Some files could not be removed (is the wallet still running?): "+err.Error(), mbOK|mbIconWarn)
		return
	}
	msg(appName+" was removed. Your wallet data was kept.", mbOK|mbIconInfo)
}

// register adds the per-user "Installed apps" entry.
func register(dir, target string) error {
	k, _ := syscall.UTF16PtrFromString(uninstKey)
	var h syscall.Handle
	r, _, _ := procRegCrt.Call(uintptr(syscall.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(k)), 0, 0, 0,
		0x20006 /* KEY_WRITE */, 0, uintptr(unsafe.Pointer(&h)), 0)
	if r != 0 {
		return syscall.Errno(r)
	}
	defer procRegCls.Call(uintptr(h))
	setS := func(name, val string) error {
		n, _ := syscall.UTF16PtrFromString(name)
		v := syscall.StringToUTF16(val)
		r, _, _ := procRegSet.Call(uintptr(h), uintptr(unsafe.Pointer(n)), 0, 1 /* REG_SZ */, uintptr(unsafe.Pointer(&v[0])), uintptr(len(v)*2))
		if r != 0 {
			return syscall.Errno(r)
		}
		return nil
	}
	setD := func(name string, val uint32) error {
		n, _ := syscall.UTF16PtrFromString(name)
		r, _, _ := procRegSet.Call(uintptr(h), uintptr(unsafe.Pointer(n)), 0, 4 /* REG_DWORD */, uintptr(unsafe.Pointer(&val)), 4)
		if r != 0 {
			return syscall.Errno(r)
		}
		return nil
	}
	un := `"` + filepath.Join(dir, "uninstall.exe") + `"`
	for _, kv := range [][2]string{{"DisplayName", appName}, {"DisplayVersion", version.Version}, {"Publisher", publisher},
		{"DisplayIcon", target}, {"InstallLocation", dir}, {"UninstallString", un}, {"QuietUninstallString", un + " /S"},
		{"URLInfoAbout", "https://veinium.org"}, {"HelpLink", "https://veinium.org/faq/"}} {
		if err := setS(kv[0], kv[1]); err != nil {
			return err
		}
	}
	if err := setD("NoModify", 1); err != nil {
		return err
	}
	return setD("NoRepair", 1)
}

// shortcut writes a .lnk with IShellLinkW + IPersistFile (COM, no script host or PowerShell involved).
func shortcut(lnk, target, workdir, desc string) error {
	clsidShellLink := syscall.GUID{Data1: 0x00021401, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	iidShellLinkW := syscall.GUID{Data1: 0x000214F9, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	iidPersistFile := syscall.GUID{Data1: 0x0000010b, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	procCoInit.Call(0, 0x2) // COINIT_APARTMENTTHREADED
	defer procCoUnini.Call()
	var sl unsafe.Pointer
	if r, _, _ := procCoCreat.Call(uintptr(unsafe.Pointer(&clsidShellLink)), 0, 1, /* CLSCTX_INPROC_SERVER */
		uintptr(unsafe.Pointer(&iidShellLinkW)), uintptr(unsafe.Pointer(&sl))); r != 0 {
		return fmt.Errorf("CoCreateInstance: 0x%x", r)
	}
	// COM objects live outside the Go heap: obj points at its vtable pointer.
	call := func(obj unsafe.Pointer, i int, args ...uintptr) uintptr {
		fn := *(*uintptr)(unsafe.Add(*(*unsafe.Pointer)(obj), uintptr(i)*unsafe.Sizeof(uintptr(0))))
		r, _, _ := syscall.SyscallN(fn, append([]uintptr{uintptr(obj)}, args...)...)
		return r
	}
	defer call(sl, 2)  // Release
	var keep []*uint16 // keeps the UTF-16 strings alive until the calls are done
	defer func() { runtime.KeepAlive(keep) }()
	str := func(s string) uintptr {
		p, _ := syscall.UTF16PtrFromString(s)
		keep = append(keep, p)
		return uintptr(unsafe.Pointer(p))
	}
	// IShellLinkW vtable (shobjidl.h): 7 SetDescription, 9 SetWorkingDirectory, 17 SetIconLocation, 20 SetPath
	if r := call(sl, 20, str(target)); r != 0 { // SetPath
		return fmt.Errorf("SetPath: 0x%x", r)
	}
	call(sl, 7, str(desc))       // SetDescription
	call(sl, 9, str(workdir))    // SetWorkingDirectory
	call(sl, 17, str(target), 0) // SetIconLocation
	var pf unsafe.Pointer
	if r := call(sl, 0, uintptr(unsafe.Pointer(&iidPersistFile)), uintptr(unsafe.Pointer(&pf))); r != 0 {
		return fmt.Errorf("QueryInterface(IPersistFile): 0x%x", r)
	}
	defer call(pf, 2)
	if r := call(pf, 6, str(lnk), 1); r != 0 { // IPersistFile::Save
		return fmt.Errorf("Save: 0x%x", r)
	}
	return nil
}
