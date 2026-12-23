//go:build windows

package walletui

import (
	"errors"
	"os/exec"
	"runtime"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const createNoWindow = 0x08000000

// hideWindow keeps the child node from opening a console window (the wallet is a GUI-subsystem program).
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

var (
	shell32            = syscall.NewLazyDLL("shell32.dll")
	procShellExecuteW  = shell32.NewProc("ShellExecuteW")
	comdlg32           = syscall.NewLazyDLL("comdlg32.dll")
	procGetSaveFileW   = comdlg32.NewProc("GetSaveFileNameW")
	ole32              = syscall.NewLazyDLL("ole32.dll")
	procCoInitializeEx = ole32.NewProc("CoInitializeEx")
	procCoUninitialize = ole32.NewProc("CoUninitialize")
)

// OpenBrowser opens url in the default browser (ShellExecute "open", no intermediate process command line).
func OpenBrowser(url string) error {
	verb, _ := syscall.UTF16PtrFromString("open")
	u, err := syscall.UTF16PtrFromString(url)
	if err != nil {
		return err
	}
	r, _, _ := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(u)), 0, 0, 1)
	if r <= 32 {
		return errors.New("ShellExecute failed")
	}
	return nil
}

type openFileName struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

// errDialogCancelled is returned when the user closes the save dialog.
var errDialogCancelled = errors.New("cancelled")

const saveDialogSupported = true

// saveDialog shows the native "Save as" dialog and returns the chosen path.
func saveDialog(title, defaultName string) (string, error) {
	type res struct {
		p   string
		err error
	}
	ch := make(chan res, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		procCoInitializeEx.Call(0, 0x2) // COINIT_APARTMENTTHREADED
		defer procCoUninitialize.Call()
		buf := make([]uint16, 4096)
		copy(buf[:len(buf)-1], utf16z(defaultName)) // the last unit stays NUL whatever the name's length
		filter := dialogFilter("Wallet backup (*.dat)", "*.dat", "All files", "*.*")
		t, _ := syscall.UTF16PtrFromString(title)
		ext, _ := syscall.UTF16PtrFromString("dat")
		ofn := openFileName{lpstrFilter: &filter[0], nFilterIndex: 1, lpstrFile: &buf[0], nMaxFile: uint32(len(buf)),
			lpstrTitle: t, lpstrDefExt: ext,
			flags: 0x2 | 0x4 | 0x8 | 0x800 | 0x80000} // OVERWRITEPROMPT|HIDEREADONLY|NOCHANGEDIR|PATHMUSTEXIST|EXPLORER
		ofn.lStructSize = uint32(unsafe.Sizeof(ofn))
		r, _, _ := procGetSaveFileW.Call(uintptr(unsafe.Pointer(&ofn)))
		if r == 0 {
			ch <- res{err: errDialogCancelled}
			return
		}
		ch <- res{p: syscall.UTF16ToString(buf)}
	}()
	r := <-ch
	return r.p, r.err
}

// utf16z is s as a NUL-terminated UTF-16 string, or an empty one if s holds a NUL (syscall.StringToUTF16 panics
// on that).
func utf16z(s string) []uint16 {
	b, err := syscall.UTF16FromString(s)
	if err != nil {
		return []uint16{0}
	}
	return b
}

// dialogFilter builds an OPENFILENAME filter: each string NUL-terminated, the list ending in one more NUL. The
// separators are written here, not inside a Go string, because syscall.StringToUTF16 panics on a NUL.
func dialogFilter(parts ...string) []uint16 {
	var f []uint16
	for _, p := range parts {
		f = append(f, utf16.Encode([]rune(p))...)
		f = append(f, 0)
	}
	return append(f, 0)
}
