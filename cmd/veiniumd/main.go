// Command veiniumd is the Veinium (VNM) full node.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Veinium/veinium/internal/version"
	"github.com/Veinium/veinium/node"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			*m = append(*m, s)
		}
	}
	return nil
}

type options struct {
	connect, addnode, seednode multiFlag

	network, datadir, conf, bind, rpcbind, rpcuser, rpcpass, gbtalgo *string
	testnet, regtest, listen, norpc, nowallet, txindex, dnsseed      *bool
	banloopback, version                                             *bool
	port, rpcport                                                    *int
	prune, launchtime                                                *int64
}

func newFlags(name string) (*flag.FlagSet, *options) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	o := &options{}
	o.network = fs.String("network", "mainnet", "network: mainnet, testnet or regtest")
	o.testnet = fs.Bool("testnet", false, "shortcut for -network testnet")
	o.regtest = fs.Bool("regtest", false, "shortcut for -network regtest")
	o.launchtime = fs.Int64("launchtime", 0, "regtest only, for launch rehearsals: unix time before which no block is valid; block 1 then needs a Bitcoin header stamped at or after it (launchblock), as on mainnet. Every node of the rehearsal must use the same value")
	o.datadir = fs.String("datadir", "", "data directory (default "+node.DefaultDataDir("<network>")+")")
	o.conf = fs.String("conf", "", "configuration file (default "+node.DefaultConfPath()+"); command-line flags override it")
	o.port = fs.Int("port", 0, "P2P port (default 7740 mainnet, 17740 testnet, 27740 regtest)")
	o.listen = fs.Bool("listen", true, "accept inbound P2P connections")
	o.bind = fs.String("bind", "0.0.0.0", "P2P listen address")
	o.rpcport = fs.Int("rpcport", 0, "RPC port (default 7741 mainnet, 17741 testnet, 27741 regtest)")
	o.rpcbind = fs.String("rpcbind", "127.0.0.1", "RPC listen address (keep 127.0.0.1 unless you know what you do)")
	o.rpcuser = fs.String("rpcuser", "", "RPC user (empty: cookie file <datadir>/.cookie)")
	o.rpcpass = fs.String("rpcpassword", "", "RPC password")
	o.norpc = fs.Bool("norpc", false, "disable the RPC server")
	o.nowallet = fs.Bool("nowallet", false, "disable the wallet")
	o.gbtalgo = fs.String("gbtalgo", "sha256d", "default algo of getblocktemplate when the request names none")
	o.prune = fs.Int64("prune", 0, "prune old block files to keep disk use near this many MiB (0 = off, minimum 550)")
	o.txindex = fs.Bool("txindex", true, "maintain the persistent transaction index")
	o.dnsseed = fs.Bool("dnsseed", true, "query DNS seeds for peers when the address book is empty")
	o.banloopback = fs.Bool("banloopback", false, "allow banning 127.0.0.1/::1 peers")
	o.version = fs.Bool("version", false, "print the version and exit")
	fs.Var(&o.connect, "connect", "connect ONLY to this peer host:port (repeatable / comma separated)")
	fs.Var(&o.addnode, "addnode", "also connect to this peer host:port (repeatable / comma separated)")
	fs.Var(&o.seednode, "seednode", "ask this peer host:port for addresses once (repeatable / comma separated)")
	return fs, o
}

func (o *options) net() string {
	switch {
	case *o.regtest:
		return "regtest"
	case *o.testnet:
		return "testnet"
	}
	return *o.network
}

// parseArgs parses the command line, then re-parses veinium.conf (for the selected network) followed by the
// command line, so explicit flags win over the file.
func parseArgs(args []string) (*options, error) {
	fs, o := newFlags("veiniumd")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	confPath, explicit := *o.conf, *o.conf != ""
	if !explicit {
		confPath = node.DefaultConfPath()
		if *o.datadir != "" {
			if p := filepath.Join(*o.datadir, node.ConfFileName); fileExists(p) {
				confPath = p
			}
		}
	}
	if explicit && !fileExists(confPath) {
		return nil, fmt.Errorf("config file %s not found", confPath)
	}
	confArgs, err := node.ConfArgs(confPath, o.net())
	if err != nil && !explicit && errors.Is(err, os.ErrPermission) {
		// The default file (in the home directory) is not ours to read, e.g. under a systemd unit with its own
		// -datadir: run without it instead of refusing to start.
		fmt.Fprintf(os.Stderr, "veiniumd: %s cannot be read (%v), continuing without it\n", confPath, err)
		confArgs, err = nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(confArgs) == 0 {
		return o, nil
	}
	fs, o = newFlags("veiniumd")
	if err := fs.Parse(append(confArgs, args...)); err != nil {
		return nil, fmt.Errorf("%s: %w", confPath, err)
	}
	return o, nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func main() {
	o, err := parseArgs(os.Args[1:])
	if err == flag.ErrHelp {
		os.Exit(0)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *o.version {
		fmt.Println(version.String("veiniumd"))
		return
	}
	params, err := node.ParamsFor(o.net())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *o.launchtime != 0 {
		if params.Name != "regtest" {
			fmt.Fprintln(os.Stderr, "-launchtime is a regtest option")
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "regtest launch rehearsal: no block before %s, block 1 needs launchblock\n",
			time.Unix(*o.launchtime, 0).UTC().Format(time.RFC3339))
	}
	if !params.DevFundConfigured() {
		// The mainnet development fund address (consensus.MainNetDevFundAddress) is still the placeholder: such a
		// build cannot validate or mine any mainnet block, so refuse to start instead of stalling at genesis.
		fmt.Fprintf(os.Stderr, "this build has no %s development fund address (consensus.MainNetDevFundAddress); "+
			"it cannot run %s\n", params.Name, params.Name)
		os.Exit(2)
	}
	if *o.prune != 0 && *o.prune < 550 {
		fmt.Fprintln(os.Stderr, "-prune must be 0 (off) or at least 550 MiB")
		os.Exit(2)
	}
	dir := *o.datadir
	if dir == "" {
		dir = node.DefaultDataDir(params.Name)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	logf, err := openCapFile(filepath.Join(dir, "debug.log"), MaxDebugLog)
	var w io.Writer = os.Stderr
	if err == nil {
		defer logf.Close()
		w = io.MultiWriter(os.Stderr, logf)
	}
	logger := log.New(w, "", log.LstdFlags|log.Lmicroseconds)

	n, err := node.New(node.Config{RehearsalLaunch: *o.launchtime, Network: params.Name, DataDir: dir, Listen: *o.listen, ListenAddr: *o.bind, Port: *o.port,
		RPCBind: *o.rpcbind, RPCPort: *o.rpcport, RPCUser: *o.rpcuser, RPCPassword: *o.rpcpass, NoRPC: *o.norpc,
		NoWallet: *o.nowallet, Connect: o.connect, AddNode: o.addnode, GBTAlgo: *o.gbtalgo, Log: logger,
		SeedNodes: o.seednode, NoDNSSeed: !*o.dnsseed, BanLoopback: *o.banloopback, PruneMB: *o.prune,
		NoTxIndex: !*o.txindex})
	if err != nil {
		logger.Printf("fatal: %v", err)
		os.Exit(1)
	}
	if err := n.Start(); err != nil {
		logger.Printf("fatal: %v", err)
		n.Stop()
		os.Exit(1)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case s := <-sig:
		logger.Printf("received %v", s)
		n.Stop()
	case <-n.Done():
	}
	// Stop() runs once; wait for it to finish if triggered by RPC "stop".
	n.Stop()
}
