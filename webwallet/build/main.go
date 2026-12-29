// Command build compiles the web wallet's signing engine to WebAssembly and stages the Go runtime glue:
//
//	go run ./webwallet/build
//
// It writes webwallet/static/wallet.wasm (GOOS=js GOARCH=wasm, -trimpath, stripped) and copies
// $GOROOT/lib/wasm/wasm_exec.js to webwallet/static/js/wasm_exec.js (it must come from the same Go version),
// then prints their SHA-256. Both files are build outputs (not committed); cmd/veinium-webwallet embeds them.
// The build runs with GOFLAGS=-p=1 and GOMAXPROCS=4 so it never starves the machine.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func main() {
	root, err := repoRoot()
	if err != nil {
		fail(err)
	}
	static := filepath.Join(root, "webwallet", "static")
	out := filepath.Join(static, "wallet.wasm")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", out, "./webwallet/wasm")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "GOFLAGS=-p=1", "GOMAXPROCS=4", "GOMEMLIMIT=1500MiB")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fail(fmt.Errorf("go build wasm: %w", err))
	}
	goroot := runtime.GOROOT()
	if b, err := exec.Command("go", "env", "GOROOT").Output(); err == nil {
		goroot = strings.TrimSpace(string(b))
	}
	glue, err := os.ReadFile(filepath.Join(goroot, "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		glue, err = os.ReadFile(filepath.Join(goroot, "misc", "wasm", "wasm_exec.js")) // Go < 1.24 layout
		if err != nil {
			fail(fmt.Errorf("wasm_exec.js: %w", err))
		}
	}
	if err := os.WriteFile(filepath.Join(static, "js", "wasm_exec.js"), glue, 0o644); err != nil {
		fail(err)
	}
	for _, f := range []string{out, filepath.Join(static, "js", "wasm_exec.js")} {
		b, err := os.ReadFile(f)
		if err != nil {
			fail(err)
		}
		s := sha256.Sum256(b)
		rel, _ := filepath.Rel(root, f)
		fmt.Printf("%s  %s  (%d bytes)\n", hex.EncodeToString(s[:]), filepath.ToSlash(rel), len(b))
	}
}

func repoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if b, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil && strings.Contains(strings.SplitN(string(b), "\n", 2)[0], "/veinium") {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("run from inside the vein-core repository")
		}
		dir = parent
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "build:", err)
	os.Exit(1)
}
