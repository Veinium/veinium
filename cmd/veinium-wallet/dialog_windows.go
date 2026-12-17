//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var procMessageBoxW = syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW")

func messageBox(text string, flags uintptr) {
	t, _ := syscall.UTF16PtrFromString(text)
	c, _ := syscall.UTF16PtrFromString("Veinium Wallet")
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), flags)
}

// showURL tells the user where the wallet is when no browser could be opened (GUI build: no console).
func showURL(url string) {
	go messageBox("Veinium Wallet could not open your browser.\n\nOpen this one-time link in it:\n\n"+url, 0x40) // MB_ICONINFORMATION
}

func showError(msg string) { messageBox("Veinium Wallet cannot start:\n\n"+msg, 0x10) } // MB_ICONERROR
