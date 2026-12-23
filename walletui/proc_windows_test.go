package walletui

import "testing"

// The "Save as" dialog's filter is a list of NUL-separated strings ending in two NULs. Building it must not panic:
// syscall.StringToUTF16 panics on any NUL, and that panic ran in the dialog goroutine, so clicking "Browse…" on
// the backup page closed the whole wallet.
func TestSaveDialogFilter(t *testing.T) {
	f := dialogFilter("Wallet backup (*.dat)", "*.dat", "All files", "*.*")
	if n := len(f); n < 2 || f[n-1] != 0 || f[n-2] != 0 {
		t.Fatalf("filter not terminated by two NULs: %v", f[max(n-4, 0):])
	}
	nul := 0
	for _, c := range f {
		if c == 0 {
			nul++
		}
	}
	if nul != 5 { // 4 strings + the final terminator
		t.Fatalf("%d NULs, want 5", nul)
	}
	if b := utf16z("veinium-wallet-testnet-2026-12-23.dat"); b[len(b)-1] != 0 || len(b) != 38 {
		t.Fatalf("default name: %d units", len(b))
	}
	if b := utf16z("bad\x00name"); len(b) != 1 || b[0] != 0 {
		t.Fatalf("a name with a NUL must give an empty string, got %v", b)
	}
}
