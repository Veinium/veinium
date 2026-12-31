// Command veinium-cli is a minimal JSON-RPC client for veiniumd (Veinium full node).
//
//	veinium-cli [-network testnet] [-rpcport N] [-rpcuser U -rpcpassword P | -datadir D] method [params...]
//
// Params that parse as JSON (numbers, true/false, null, objects, arrays) are sent as such, everything else as
// strings (use -stdin to read params one per line).
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Veinium/veinium/internal/version"
	"github.com/Veinium/veinium/node"
)

func main() {
	network := flag.String("network", "mainnet", "network: mainnet, testnet or regtest")
	testnet := flag.Bool("testnet", false, "shortcut for -network testnet")
	regtest := flag.Bool("regtest", false, "shortcut for -network regtest")
	datadir := flag.String("datadir", "", "node data directory (for the .cookie file)")
	host := flag.String("rpcconnect", "127.0.0.1", "RPC host")
	port := flag.Int("rpcport", 0, "RPC port (default per network)")
	user := flag.String("rpcuser", "", "RPC user")
	pass := flag.String("rpcpassword", "", "RPC password")
	stdin := flag.Bool("stdin", false, "read extra params from stdin, one per line")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("veinium-cli"))
		return
	}

	net := *network
	if *testnet {
		net = "testnet"
	}
	if *regtest {
		net = "regtest"
	}
	p, err := node.ParamsFor(net)
	if err != nil {
		fail(err)
	}
	args := flag.Args()
	if *stdin {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			args = append(args, sc.Text())
		}
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: veinium-cli [options] method [params...]   (try: veinium-cli help)")
		os.Exit(2)
	}
	if *port == 0 {
		*port = p.RPCPort
	}
	u, pw := *user, *pass
	if u == "" {
		dir := *datadir
		if dir == "" {
			dir = node.DefaultDataDir(p.Name)
		}
		raw, err := os.ReadFile(filepath.Join(dir, ".cookie"))
		if err != nil {
			fail(fmt.Errorf("no -rpcuser and cannot read cookie: %w", err))
		}
		u, pw, _ = strings.Cut(strings.TrimSpace(string(raw)), ":")
	}
	params := []json.RawMessage{}
	for i, a := range args[1:] {
		if json.Valid([]byte(a)) && !isBareWord(a) && !isTextParam(args[0], i) {
			params = append(params, json.RawMessage(a))
		} else {
			q, _ := json.Marshal(a)
			params = append(params, q)
		}
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "1.0", "id": "veinium-cli", "method": args[0], "params": params})
	req, _ := http.NewRequest(http.MethodPost, "http://"+*host+":"+strconv.Itoa(*port)+"/", bytes.NewReader(body))
	req.SetBasicAuth(u, pw)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 10 * time.Minute}).Do(req)
	if err != nil {
		fail(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusUnauthorized {
		fail(fmt.Errorf("incorrect rpcuser or rpcpassword (authorization failed)"))
	}
	var r struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		fail(fmt.Errorf("http %d: %s", resp.StatusCode, strings.TrimSpace(string(data))))
	}
	if r.Error != nil {
		fmt.Fprintf(os.Stderr, "error code: %d\nerror message:\n%s\n", r.Error.Code, r.Error.Message)
		os.Exit(1)
	}
	var s string
	if json.Unmarshal(r.Result, &s) == nil {
		fmt.Println(s)
		return
	}
	if string(r.Result) == "null" {
		return
	}
	var out bytes.Buffer
	if json.Indent(&out, r.Result, "", "  ") == nil {
		fmt.Println(out.String())
	} else {
		fmt.Println(string(r.Result))
	}
}

// isBareWord: hex strings like "1e5" or block hashes made only of digits are still valid JSON numbers; treat
// 64-char hex as strings.
// isTextParam: parameter i of method is a passphrase, always sent as a string. Without this a passphrase made of
// digits only (or "true", "null") went out as a JSON number and the node refused it.
func isTextParam(method string, i int) bool {
	switch method {
	case "encryptwallet", "walletpassphrase":
		return i == 0
	case "walletpassphrasechange":
		return i == 0 || i == 1
	}
	return false
}

func isBareWord(a string) bool {
	return len(a) == 64
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
