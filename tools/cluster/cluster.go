// Package cluster starts and stops local veiniumd (Veinium full node) processes for integration tests and load tests.
// Every process is tracked by PID and only those processes are ever stopped (RPC `stop`, then kill by PID).
// Everything binds to 127.0.0.1.
package cluster

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Veinium/veinium/tools/rpc"
)

// Node is one started veiniumd process.
type Node struct {
	Index   int
	DataDir string
	P2PPort int
	RPCPort int
	User    string
	Pass    string
	Cmd     *exec.Cmd
	RPC     *rpc.Client
	LogPath string
	logF    *os.File
	exited  chan struct{}
	Peers   []string
	Extra   []string // per-node extra flags (e.g. isolation: -listen=false -connect 127.0.0.1:1)
}

// URL is the node's RPC URL.
func (n *Node) URL() string { return fmt.Sprintf("http://127.0.0.1:%d", n.RPCPort) }

// P2PAddr is the node's P2P address.
func (n *Node) P2PAddr() string { return fmt.Sprintf("127.0.0.1:%d", n.P2PPort) }

// Config of a cluster.
type Config struct {
	Binary   string // path to veiniumd(.exe)
	Network  string // regtest | testnet
	BaseDir  string // datadirs are BaseDir\local-<i>
	N        int
	BaseP2P  int // node i uses BaseP2P+10*i
	BaseRPC  int // node i uses BaseRPC+10*i
	User     string
	Pass     string
	Fresh    bool // wipe datadirs first
	ExtraArg []string
	// Args builds the veiniumd command line (override to follow veiniumd's flag names).
	Args func(n *Node, network string) []string
	// GoMemLimit / GoMaxProcs applied to each node process (keeps the machine safe).
	GoMemLimit string
	GoMaxProcs int
}

// DefaultArgs follows cmd/veiniumd's flags.
func DefaultArgs(n *Node, network string) []string {
	a := []string{
		"-network", network,
		"-datadir", n.DataDir,
		"-bind", "127.0.0.1",
		"-port", fmt.Sprint(n.P2PPort),
		"-rpcbind", "127.0.0.1",
		"-rpcport", fmt.Sprint(n.RPCPort),
		"-rpcuser", n.User,
		"-rpcpassword", n.Pass,
	}
	if len(n.Peers) > 0 {
		a = append(a, "-addnode", strings.Join(n.Peers, ","))
	}
	return append(a, n.Extra...)
}

// Cluster is a set of nodes.
type Cluster struct {
	Cfg   Config
	Nodes []*Node
}

// BuildVeiniumd compiles ./cmd/veiniumd of the module rooted at repo into outDir and returns the binary path.
func BuildVeiniumd(repo, outDir string) (string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}
	bin := filepath.Join(outDir, "veiniumd")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/veiniumd")
	cmd.Dir = repo
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("go build veiniumd: %v\n%s", err, out)
	}
	return bin, nil
}

// BuildVeind is the pre-rename name of BuildVeiniumd.
//
// Deprecated: use BuildVeiniumd.
func BuildVeind(repo, outDir string) (string, error) { return BuildVeiniumd(repo, outDir) }

// New prepares (but does not start) a cluster; node i peers with all lower-indexed nodes.
func New(cfg Config) *Cluster {
	if cfg.Args == nil {
		cfg.Args = DefaultArgs
	}
	c := &Cluster{Cfg: cfg}
	for i := 0; i < cfg.N; i++ {
		n := &Node{Index: i, DataDir: filepath.Join(cfg.BaseDir, fmt.Sprintf("local-%d", i)),
			P2PPort: cfg.BaseP2P + 10*i, RPCPort: cfg.BaseRPC + 10*i, User: cfg.User, Pass: cfg.Pass}
		for j := 0; j < i; j++ {
			n.Peers = append(n.Peers, fmt.Sprintf("127.0.0.1:%d", cfg.BaseP2P+10*j))
		}
		c.Nodes = append(c.Nodes, n)
	}
	return c
}

// Start launches node n (with its current Peers) and waits until its RPC answers.
func (c *Cluster) Start(ctx context.Context, n *Node) error {
	if c.Cfg.Fresh {
		if !strings.Contains(strings.ToLower(n.DataDir), strings.ToLower(filepath.Clean(c.Cfg.BaseDir))) {
			return fmt.Errorf("refusing to wipe %s", n.DataDir)
		}
		_ = os.RemoveAll(n.DataDir)
	}
	if err := os.MkdirAll(n.DataDir, 0o755); err != nil {
		return err
	}
	args := append(c.Cfg.Args(n, c.Cfg.Network), c.Cfg.ExtraArg...)
	n.Cmd = exec.Command(c.Cfg.Binary, args...)
	env := os.Environ()
	if c.Cfg.GoMemLimit != "" {
		env = append(env, "GOMEMLIMIT="+c.Cfg.GoMemLimit)
	}
	if c.Cfg.GoMaxProcs > 0 {
		env = append(env, fmt.Sprintf("GOMAXPROCS=%d", c.Cfg.GoMaxProcs))
	}
	n.Cmd.Env = env
	n.LogPath = filepath.Join(n.DataDir, "veiniumd-stdout.log")
	f, err := os.OpenFile(n.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	n.logF = f
	n.Cmd.Stdout, n.Cmd.Stderr = f, f
	if err := n.Cmd.Start(); err != nil {
		f.Close()
		return err
	}
	n.exited = make(chan struct{})
	go func(cmd *exec.Cmd, ch chan struct{}, f *os.File) { _ = cmd.Wait(); f.Close(); close(ch) }(n.Cmd, n.exited, f)
	n.RPC = rpc.New(n.URL(), n.User, n.Pass, 64)
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-n.exited:
			return fmt.Errorf("veiniumd %d exited early (see %s): %s", n.Index, n.LogPath, tail(n.LogPath, 2000))
		default:
		}
		cctx, cancel := context.WithTimeout(ctx, time.Second)
		_, err := n.RPC.GetBlockCount(cctx)
		cancel()
		if err == nil {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("veiniumd %d RPC not ready after 60s (see %s)", n.Index, n.LogPath)
}

// StartAll starts every node in order.
func (c *Cluster) StartAll(ctx context.Context) error {
	for _, n := range c.Nodes {
		if err := c.Start(ctx, n); err != nil {
			return err
		}
	}
	return nil
}

// Stop stops node n: RPC stop, wait up to 30 s, then kill that PID only.
func (c *Cluster) Stop(n *Node) error {
	if n.Cmd == nil || n.Cmd.Process == nil {
		return nil
	}
	select {
	case <-n.exited:
		return nil
	default:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = n.RPC.Call(ctx, "stop", nil)
	cancel()
	select {
	case <-n.exited:
		return nil
	case <-time.After(30 * time.Second):
	}
	_ = n.Cmd.Process.Kill()
	<-n.exited
	return fmt.Errorf("veiniumd %d (pid %d) did not stop via RPC; killed", n.Index, n.Cmd.Process.Pid)
}

// StopAll stops every started node (reverse order).
func (c *Cluster) StopAll() error {
	var first error
	for i := len(c.Nodes) - 1; i >= 0; i-- {
		if err := c.Stop(c.Nodes[i]); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Clients returns the RPC clients of all nodes.
func (c *Cluster) Clients() []*rpc.Client {
	var r []*rpc.Client
	for _, n := range c.Nodes {
		r = append(r, n.RPC)
	}
	return r
}

// WaitSync waits until all given nodes report the same best block hash.
func WaitSync(ctx context.Context, nodes []*rpc.Client, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	var last []string
	for time.Now().Before(deadline) {
		last = last[:0]
		same := true
		for _, n := range nodes {
			h, err := n.GetBestBlockHash(ctx)
			if err != nil {
				same = false
				break
			}
			last = append(last, h)
			if h != last[0] {
				same = false
			}
		}
		if same && len(last) == len(nodes) {
			return last[0], nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return "", fmt.Errorf("nodes not in sync after %s: %v", timeout, last)
}

func tail(path string, n int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return string(b)
}

// Tail returns the end of a node's log.
func (n *Node) Tail(max int) string { return tail(n.LogPath, max) }
