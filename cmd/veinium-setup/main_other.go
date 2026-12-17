//go:build !windows

// Command veinium-setup is the Windows installer of Veinium Wallet; on other systems use the release archive.
package main

import "fmt"

func main() {
	fmt.Println("veinium-setup is Windows only: download the archive for your system from https://veinium.org/download/")
}
