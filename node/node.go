// Package node assembles a full Veinium (VNM) node: chain manager + storage, mempool, wallet, P2P server and JSON-RPC.
package node

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/mempool"
	"github.com/Veinium/veinium/node/mining"
	"github.com/Veinium/veinium/node/p2p"
	"github.com/Veinium/veinium/node/rpc"
	"github.com/Veinium/veinium/node/wallet"
)

// Config of a node.
type Config struct {
	Network string // mainnet | testnet | regtest
	// RehearsalLaunch, on regtest only, gives the network the mainnet launch rules with this launch time
	// (consensus.SetRehearsalLaunch). 0: plain regtest.
	RehearsalLaunch int64
	DataDir         string // network data directory (already including the network name)
	Listen          bool   // accept inbound P2P connections
	ListenAddr      string // P2P listen host (default 0.0.0.0)
	Port            int    // P2P port (0 = network default; -1 = random, tests)
	RPCBind         string // RPC listen host (default 127.0.0.1)
	RPCPort         int    // RPC port (0 = network default; -1 = random, tests)
	RPCUser         string
	RPCPassword     string
	NoRPC           bool
	NoWallet        bool
	Connect         []string
	AddNode         []string
	GBTAlgo         string // default algo for getblocktemplate (sha256d)
	Log             *log.Logger
	// DialInterval overrides the P2P connection manager period (tests).
	DialInterval time.Duration
	// SeedNodes are asked for addresses once while the address book is empty (-seednode).
	SeedNodes []string
	// NoDNSSeed disables DNS seeding (-dnsseed=0).
	NoDNSSeed bool
	// BanLoopback allows banning 127.0.0.1/::1 peers (off: loopback peers are never banned).
	BanLoopback bool
	// PruneMB > 0 enables block pruning with that target in MiB (-prune=<MB>, minimum 550).
	PruneMB int64
	// NoTxIndex disables the persistent transaction index (-txindex=0).
	NoTxIndex bool
	// Chain overrides low-level chain options (tests); PruneMB/NoTxIndex are applied on top.
	Chain chain.Options
}

// ParamsFor returns the consensus parameters of a network name.
func ParamsFor(network string) (*consensus.Params, error) {
	switch network {
	case "mainnet", "main", "":
		return consensus.MainNetParams(), nil
	case "testnet", "test":
		return consensus.TestNetParams(), nil
	case "regtest":
		return consensus.RegTestParams(), nil
	}
	return nil, fmt.Errorf("unknown network %q", network)
}

// DefaultDataDir follows Bitcoin Core's layout: %APPDATA%\Veinium\<network> on Windows,
// ~/Library/Application Support/Veinium/<network> on macOS, ~/.veinium/<network> elsewhere. The testnet lives in
// "testnet3" (eight-algo testnet, new genesis and magic) so an old testnet directory is never reopened.
func DefaultDataDir(network string) string {
	if network == "testnet" || network == "test" {
		network = "testnet3"
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
			return filepath.Join(cfg, "Veinium", network)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".veinium", network)
}

// Node is a running full node.
type Node struct {
	Cfg     Config
	Params  *consensus.Params
	Chain   *chain.Chain
	Mempool *mempool.Mempool
	Wallet  *wallet.Wallet
	P2P     *p2p.Server
	RPC     *rpc.Server
	Aux     *mining.AuxCache
	Log     *log.Logger

	lock     *os.File
	stopOnce sync.Once
	done     chan struct{}
}

type poolAdapter struct{ mp *mempool.Mempool }

func (a poolAdapter) IsSpent(op types.OutPoint) bool { return a.mp.IsSpent(op) }
func (a poolAdapter) Get(id types.Hash) *types.Tx    { return a.mp.Get(id) }
func (a poolAdapter) Accept(tx *types.Tx) error {
	_, err := a.mp.Accept(tx)
	return err
}

// New opens the data directory and builds all components (nothing listens until Start).
func New(cfg Config) (*Node, error) {
	p, err := ParamsFor(cfg.Network)
	if err != nil {
		return nil, err
	}
	if cfg.RehearsalLaunch != 0 {
		if p.Name != "regtest" {
			return nil, errors.New("a rehearsal launch time is a regtest option")
		}
		consensus.SetRehearsalLaunch(p, cfg.RehearsalLaunch)
	}
	if cfg.Log == nil {
		cfg.Log = log.New(os.Stderr, "", log.LstdFlags)
	}
	if cfg.DataDir == "" {
		cfg.DataDir = DefaultDataDir(p.Name)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	n := &Node{Cfg: cfg, Params: p, Log: cfg.Log, done: make(chan struct{})}
	if n.lock, err = lockDataDir(cfg.DataDir); err != nil {
		return nil, err
	}
	copt := cfg.Chain
	if cfg.PruneMB > 0 {
		copt.PruneTarget = cfg.PruneMB << 20
	}
	copt.NoTxIndex = copt.NoTxIndex || cfg.NoTxIndex
	if n.Chain, err = chain.OpenWithOptions(filepath.Join(cfg.DataDir, "chain"), p, cfg.Log, copt); err != nil {
		n.lock.Close()
		return nil, err
	}
	n.Mempool = mempool.New(n.Chain)
	n.Chain.Subscribe(n.Mempool)
	n.Chain.Subscribe(launchLogger{p: p, log: cfg.Log})
	if !cfg.NoWallet {
		if n.Wallet, err = wallet.Open(cfg.DataDir, n.Chain, poolAdapter{n.Mempool}); err != nil {
			n.Chain.Close()
			n.lock.Close()
			return nil, err
		}
	}
	n.Aux = mining.NewAuxCache()

	port := cfg.Port
	if port == 0 {
		port = p.P2PPort
	}
	listen := ""
	if cfg.Listen {
		host := cfg.ListenAddr
		if host == "" {
			host = "0.0.0.0"
		}
		if port < 0 {
			port = 0
		}
		listen = net.JoinHostPort(host, strconv.Itoa(port))
	}
	n.P2P = p2p.New(p2p.Config{Params: p, Listen: listen, Connect: cfg.Connect, AddNode: cfg.AddNode, Log: cfg.Log,
		DialInterval: cfg.DialInterval, DataDir: cfg.DataDir, SeedNodes: cfg.SeedNodes, NoDNSSeed: cfg.NoDNSSeed,
		BanLoopback: cfg.BanLoopback, AllowLocalAddrs: p.Name == "regtest"}, n.Chain, n.Mempool)
	n.Mempool.OnAccept = func(tx *types.Tx) {
		n.P2P.RelayTx(tx)
		if n.Wallet != nil {
			n.Wallet.AddMempoolTx(tx)
		}
	}
	// Block time rules use the local clock, not the peers' median offset: with a 2-minute future limit, a median
	// of (inbound, attacker-chosen) peer clocks allowed to move by up to 70 minutes would let a few connections
	// make this node accept blocks the network refuses, or refuse the network's blocks (Bitcoin Core dropped
	// network-adjusted time for the same reason). TimeOffset is only reported and warned about.
	n.Chain.Now = func() int64 { return time.Now().Unix() }

	if !cfg.NoRPC {
		rport := cfg.RPCPort
		if rport == 0 {
			rport = p.RPCPort
		}
		if rport < 0 {
			rport = 0
		}
		bind := cfg.RPCBind
		if bind == "" {
			bind = "127.0.0.1"
		}
		gbt := types.AlgoSHA256D
		if cfg.GBTAlgo != "" {
			a, ok := types.AlgoFromName(cfg.GBTAlgo)
			if !ok || !types.AlgoDirect(a) || !p.AlgoEverEnabled(a) {
				return nil, fmt.Errorf("invalid -gbtalgo %q (direct algos enabled on %s: %s)", cfg.GBTAlgo, p.Name,
					strings.Join(directAlgoNames(p), ", "))
			}
			gbt = a
		}
		be := &rpc.Backend{Params: p, Chain: n.Chain, Mempool: n.Mempool, Wallet: n.Wallet, P2P: n.P2P, Aux: n.Aux,
			Shutdown: func() { n.Stop() }, Started: time.Now(), GBTAlgo: gbt}
		n.RPC, err = rpc.New(rpc.Config{Listen: net.JoinHostPort(bind, strconv.Itoa(rport)), User: cfg.RPCUser,
			Password: cfg.RPCPassword, CookieFile: filepath.Join(cfg.DataDir, ".cookie"), Log: cfg.Log}, be)
		if err != nil {
			n.Chain.Close()
			n.lock.Close()
			return nil, err
		}
	}
	return n, nil
}

// Start starts networking and RPC.
func (n *Node) Start() error {
	if err := n.P2P.Start(); err != nil {
		return fmt.Errorf("p2p: %w", err)
	}
	if n.RPC != nil {
		if err := n.RPC.Start(); err != nil {
			n.P2P.Stop()
			return fmt.Errorf("rpc: %w", err)
		}
	}
	go n.housekeeping()
	n.Log.Printf("node: %s started, height %d, datadir %s", n.Params.Name, n.Chain.Height(), n.Cfg.DataDir)
	return nil
}

func (n *Node) housekeeping() {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-n.done:
			return
		case <-t.C:
			if k := n.Mempool.Expire(); k > 0 {
				n.Log.Printf("mempool: expired %d transactions", k)
			}
			if off := n.P2P.TimeOffset(); off > 10*60 || off < -10*60 {
				n.Log.Printf("node: WARNING: the median clock of peers differs from this computer's by %d s; "+
					"check the system clock (blocks are validated against the local clock)", off)
			}
			if n.Wallet != nil {
				// Rebroadcast our unconfirmed transactions (peers connected since may not have them).
				n.Wallet.ResubmitPending()
				for _, tx := range n.Wallet.PendingTxs() {
					n.P2P.RelayTx(tx)
				}
			}
		}
	}
}

// Stop shuts everything down gracefully (idempotent).
func (n *Node) Stop() {
	n.stopOnce.Do(func() {
		n.Log.Printf("node: shutting down")
		close(n.done)
		if n.RPC != nil {
			n.RPC.Stop()
		}
		n.P2P.Stop()
		if n.Wallet != nil {
			if err := n.Wallet.Close(); err != nil {
				n.Log.Printf("node: wallet close: %v", err)
			}
		}
		if err := n.Chain.Close(); err != nil {
			n.Log.Printf("node: chain close: %v", err)
		}
		n.lock.Close()
		os.Remove(filepath.Join(n.Cfg.DataDir, ".lock"))
		n.Log.Printf("node: stopped")
	})
}

// Done is closed when the node has been stopped.
func (n *Node) Done() <-chan struct{} { return n.done }

// lockDataDir prevents two nodes from using the same data directory (exclusive create of .lock; a stale lock
// whose PID is no longer running is taken over).
func lockDataDir(dir string) (*os.File, error) {
	p := filepath.Join(dir, ".lock")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		raw, _ := os.ReadFile(p)
		pid, _ := strconv.Atoi(string(raw))
		if pid > 0 && processAlive(pid) {
			return nil, fmt.Errorf("data directory %s is in use by process %d", dir, pid)
		}
		os.Remove(p)
		if f, err = os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err != nil {
			return nil, err
		}
	}
	f.WriteString(strconv.Itoa(os.Getpid()))
	f.Sync()
	return f, nil
}

// directAlgoNames lists the getblocktemplate-capable algos (bitcoin80 headers) that the network ever enables.
func directAlgoNames(p *consensus.Params) []string {
	var out []string
	for a := 0; a < types.NumAlgos; a++ {
		if types.AlgoDirect(a) && p.AlgoEverEnabled(a) {
			out = append(out, types.AlgoName(a))
		}
	}
	return out
}
