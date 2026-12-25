// Command veinium-wallet is the Veinium (VNM) desktop wallet: it serves its user interface on 127.0.0.1 (random
// port, per-launch secret token) and opens it in the system browser. It drives veiniumd over JSON-RPC, using the
// node's cookie file by default, and can start veiniumd itself ("run a node for me").
//
//	veinium-wallet [-testnet | -regtest] [-datadir D] [-rpcport N] [-rpcuser U -rpcpassword P] [-runnode]
//
// Windows release build (no console window):
//
//	go build -ldflags "-s -w -H windowsgui" -o bin\veinium-wallet.exe .\cmd\veinium-wallet
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/Veinium/veinium/internal/version"
	"github.com/Veinium/veinium/node"
	"github.com/Veinium/veinium/walletui"
)

type prefs struct {
	RunNode bool `json:"runnode"`
}

// defaultNetwork is the network a plain double-click opens. Testnet release packages set it with
// -ldflags "-X main.defaultNetwork=testnet", so non-technical testers need no command line.
var defaultNetwork = "mainnet"

func main() {
	network := flag.String("network", defaultNetwork, "network: mainnet, testnet or regtest")
	testnet := flag.Bool("testnet", false, "shortcut for -network testnet")
	regtest := flag.Bool("regtest", false, "shortcut for -network regtest")
	datadir := flag.String("datadir", "", "node data directory (cookie file; default: the node's default for the network)")
	host := flag.String("rpcconnect", "127.0.0.1", "RPC host of veiniumd")
	port := flag.Int("rpcport", 0, "RPC port (default per network)")
	user := flag.String("rpcuser", "", "RPC user (default: cookie file)")
	pass := flag.String("rpcpassword", "", "RPC password")
	listen := flag.String("listen", "127.0.0.1:0", "UI listen address (loopback only)")
	nobrowser := flag.Bool("nobrowser", false, "do not open the browser; print the one-time URL on stdout instead")
	runnode := flag.Bool("runnode", true, "start veiniumd (found next to this program) if no node answers; -runnode=false to never start one")
	nodeBin := flag.String("node", "", "path of veiniumd for -runnode (default: next to this program)")
	walletDir := flag.String("walletdir", "", "wallet UI files: log, preferences, address list (default "+walletConfigDir()+")")
	idle := flag.Duration("idle", 30*time.Minute, "quit after this long with no wallet window open (0 = never)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("veinium-wallet"))
		return
	}
	net0 := *network
	if *testnet {
		net0 = "testnet"
	}
	if *regtest {
		net0 = "regtest"
	}
	params, err := node.ParamsFor(net0)
	if err != nil {
		fatal(err)
	}
	netName := params.Name
	dir := *datadir
	if dir == "" {
		dir = node.DefaultDataDir(netName)
	}
	if *port == 0 {
		*port = params.RPCPort
	}

	cfgDir := *walletDir
	if cfgDir == "" {
		cfgDir = walletConfigDir()
	}
	_ = os.MkdirAll(cfgDir, 0o700)
	logger := log.New(io.Discard, "", log.LstdFlags)
	if f, err := os.OpenFile(filepath.Join(cfgDir, "wallet-"+netName+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		defer f.Close()
		logger = log.New(f, "", log.LstdFlags)
	}
	logger.Printf("Veinium Wallet %s starting (%s, node datadir %s)", version.Version, netName, dir)

	rpcURL := "http://" + net.JoinHostPort(*host, strconv.Itoa(*port)) + "/"
	rpc := walletui.NewRPCClient(rpcURL, *user, *pass, walletui.CookieFile(dir))
	mgr := &walletui.NodeManager{Binary: *nodeBin, Network: netName, DataDir: *datadir,
		LogPath: filepath.Join(cfgDir, "veiniumd-"+netName+".log")}
	if *port != params.RPCPort {
		mgr.Args = append(mgr.Args, "-rpcport", strconv.Itoa(*port))
	}
	prefPath := filepath.Join(cfgDir, "prefs-"+netName+".json")
	p := loadPrefs(prefPath)

	ui, err := walletui.New(walletui.Config{Network: netName, RPC: rpc, Node: mgr, Listen: *listen, Version: version.Version,
		IdleTimeout: *idle, Log: logger, DataDir: dir, AddrBook: filepath.Join(cfgDir, "addresses-"+netName+".json"),
		OnRunNodePref: func(v bool) { p.RunNode = v; savePrefs(prefPath, p) }, RunNodePref: p.RunNode})
	if err != nil {
		fatal(err)
	}
	if (*runnode || p.RunNode) && *host == "127.0.0.1" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		var h int64
		err := rpc.Call(ctx, "getblockcount", nil, &h)
		cancel()
		if errors.Is(err, walletui.ErrNodeDown) {
			if err := mgr.Start(); err != nil {
				logger.Printf("cannot start veiniumd: %v", err)
			} else {
				logger.Printf("started veiniumd (%s)", mgr.Status().Binary)
			}
		}
	}

	go func() {
		if err := ui.Serve(); err != nil {
			logger.Printf("ui server: %v", err)
		}
	}()
	url := ui.LaunchURL("")
	if *nobrowser {
		fmt.Println(url) // one-time link, for the user's own terminal (never logged)
	} else if err := walletui.OpenAppWindow(url, filepath.Join(cfgDir, "ui-window")); err != nil {
		logger.Printf("cannot open the browser: %v", err)
		showURL(url)
	}
	logger.Printf("ui listening on 127.0.0.1:%d", ui.Port())

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case s := <-sig:
		logger.Printf("received %v", s)
	case <-ui.Done():
	}
	if mgr.Status().Managed {
		logger.Printf("stopping the veiniumd started by the wallet")
		if err := mgr.Stop(rpc, 60*time.Second); err != nil {
			logger.Printf("%v", err)
		}
	}
	_ = ui.Close()
	logger.Printf("bye")
}

// walletConfigDir is %APPDATA%\Veinium\wallet (Windows), ~/Library/Application Support/Veinium/wallet (macOS),
// ~/.veinium/wallet elsewhere: logs, preferences and the list of addresses created from the UI (no secret).
func walletConfigDir() string {
	return filepath.Join(filepath.Dir(node.DefaultDataDir("x")), "wallet")
}

func loadPrefs(path string) *prefs {
	p := &prefs{}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, p)
	}
	return p
}

func savePrefs(path string, p *prefs) {
	raw, _ := json.Marshal(p)
	_ = os.WriteFile(path, raw, 0o600)
}

func fatal(err error) {
	showError(err.Error())
	os.Exit(1)
}
