//go:build !windows

package main

import (
	"fmt"
	"os"
)

func showURL(url string) {
	fmt.Fprintln(os.Stderr, "Veinium Wallet could not open your browser. Open this one-time link:")
	fmt.Println(url)
}

func showError(msg string) { fmt.Fprintln(os.Stderr, "veinium-wallet:", msg) }
