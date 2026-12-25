// Command fundkey creates the key of the Veinium mainnet development fund, offline, on the owner's computer.
//
// It draws a 24-word BIP39 recovery phrase from the operating system's random generator, shows it ONCE in this
// console for the owner to write on paper, checks three words, and prints the mainnet P2PKH address at
// m/44'/coin'/0'/0/0. Only the address (public) is written to disk. The phrase and keys are never written,
// logged or sent anywhere: whoever holds the 24 words controls the fund.
//
// Restore later in any BIP39/BIP44 wallet that supports Veinium (e.g. the Veinium Web Wallet, account 0).
package main

import (
	"bufio"
	"crypto/rand"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/hd"
)

func main() {
	out := flag.String("out", "", "file to write the address (public) to; empty = do not write")
	flag.Parse()
	in := bufio.NewReader(os.Stdin)
	read := func() string { s, _ := in.ReadString('\n'); return strings.TrimSpace(s) }

	fmt.Println("VEINIUM DEVELOPMENT FUND: create the mainnet key")
	fmt.Println()
	fmt.Println("You will see 24 words ONCE. Write them on paper, in order. Never type them into a website,")
	fmt.Println("a chat or an e-mail, never photograph them. Whoever has these words has the fund.")
	fmt.Print("Press Enter when you have paper and pen ready... ")
	read()

	m, err := hd.NewMnemonic(24, rand.Reader)
	if err != nil {
		fail(err)
	}
	words := strings.Fields(m)
	fmt.Println()
	for i, w := range words {
		fmt.Printf("  %2d. %-10s", i+1, w)
		if i%4 == 3 {
			fmt.Println()
		}
	}
	fmt.Println()
	fmt.Print("When all 24 words are written down, press Enter (the screen is then cleared)... ")
	read()
	fmt.Print("\033[2J\033[H")
	for i := 0; i < 60; i++ {
		fmt.Println()
	}

	// Check three words from the paper copy.
	idx := []int{2, 11, 20}
	for _, i := range idx {
		for {
			fmt.Printf("Word number %d from your paper: ", i+1)
			if strings.EqualFold(read(), words[i]) {
				break
			}
			fmt.Println("  That is not the right word. Check your paper (spelling and order) and try again.")
		}
	}

	p := consensus.MainNetParams()
	acc, err := hd.NewAccountFromMnemonic(m, "", p, 0)
	if err != nil {
		fail(err)
	}
	addr, err := acc.Address(0, 0)
	if err != nil {
		fail(err)
	}
	m, words = "", nil

	fmt.Println()
	fmt.Println("Paper copy checked.")
	fmt.Println()
	fmt.Println("Development fund address (mainnet, public, safe to share):")
	fmt.Println()
	fmt.Println("    " + addr)
	fmt.Println()
	fmt.Println("Path: " + acc.Path(0, 0))
	if *out != "" {
		if err := os.WriteFile(*out, []byte(addr+"\n"), 0o644); err != nil {
			fail(err)
		}
		fmt.Println("Address written to " + *out + " (address only, no secret).")
	}
	fmt.Println()
	fmt.Print("Store the paper somewhere safe (ideally two copies in two places). Press Enter to close... ")
	read()
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	fmt.Print("Press Enter to close... ")
	bufio.NewReader(os.Stdin).ReadString('\n')
	os.Exit(1)
}
