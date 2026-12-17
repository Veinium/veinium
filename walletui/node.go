package walletui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// NodeManager starts veiniumd as a child process when the user asks for it ("run a node for me") and stops only
// that process on exit (RPC stop, then kill of its own PID after a grace period).
type NodeManager struct {
	Binary  string   // veiniumd path ("" = look next to the wallet executable)
	Network string   // mainnet | testnet | regtest
	DataDir string   // "" = node default
	Args    []string // extra flags (tests: ports, -listen=false)
	Env     []string // extra environment (tests: GOMEMLIMIT)
	LogPath string   // child stdout/stderr ("" = discard)

	mu      sync.Mutex
	cmd     *exec.Cmd
	exited  chan struct{}
	exitErr error
	started time.Time
}

// FindNodeBinary looks for veiniumd next to the running executable, then in PATH.
func FindNodeBinary() string {
	name := "veiniumd"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if exe, err := os.Executable(); err == nil {
		if p := filepath.Join(filepath.Dir(exe), name); fileExists(p) {
			return p
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// NodeStatus is reported to the UI.
type NodeStatus struct {
	Managed   bool   `json:"managed"` // a node was started by this wallet
	Running   bool   `json:"running"` // ... and is still running
	PID       int    `json:"pid,omitempty"`
	Binary    string `json:"binary"`    // binary that would be / was started
	Available bool   `json:"available"` // a binary is available
	Error     string `json:"error,omitempty"`
	Uptime    int64  `json:"uptime,omitempty"`
}

// Status returns the manager state.
func (m *NodeManager) Status() NodeStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	bin := m.binary()
	st := NodeStatus{Binary: bin, Available: bin != ""}
	if m.cmd != nil {
		st.Managed = true
		st.PID = m.cmd.Process.Pid
		select {
		case <-m.exited:
			if m.exitErr != nil {
				st.Error = "veiniumd exited: " + m.exitErr.Error()
			} else {
				st.Error = "veiniumd exited"
			}
		default:
			st.Running = true
			st.Uptime = int64(time.Since(m.started).Seconds())
		}
	}
	return st
}

func (m *NodeManager) binary() string {
	if m.Binary != "" {
		return m.Binary
	}
	return FindNodeBinary()
}

// Start launches veiniumd once. It returns an error if a managed node is already running.
func (m *NodeManager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cmd != nil {
		select {
		case <-m.exited:
		default:
			return errors.New("the node started by the wallet is already running")
		}
	}
	bin := m.binary()
	if bin == "" {
		return errors.New("veiniumd was not found next to the wallet")
	}
	args := []string{"-network", m.Network}
	if m.DataDir != "" {
		args = append(args, "-datadir", m.DataDir)
	}
	args = append(args, m.Args...)
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), m.Env...)
	hideWindow(cmd)
	var logF io.WriteCloser
	if m.LogPath != "" {
		if err := os.MkdirAll(filepath.Dir(m.LogPath), 0o700); err == nil {
			if f, err := os.OpenFile(m.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
				logF = f
				cmd.Stdout, cmd.Stderr = f, f
			}
		}
	}
	if err := cmd.Start(); err != nil {
		if logF != nil {
			logF.Close()
		}
		return fmt.Errorf("cannot start veiniumd: %w", err)
	}
	m.cmd, m.exited, m.exitErr, m.started = cmd, make(chan struct{}), nil, time.Now()
	go func(cmd *exec.Cmd, done chan struct{}) {
		err := cmd.Wait()
		if logF != nil {
			logF.Close()
		}
		m.mu.Lock()
		m.exitErr = err
		m.mu.Unlock()
		close(done)
	}(cmd, m.exited)
	return nil
}

// Stop asks the node to stop over RPC and waits up to grace, then kills our own child PID. Nodes this wallet did
// not start are never touched.
func (m *NodeManager) Stop(rpc *RPCClient, grace time.Duration) error {
	m.mu.Lock()
	cmd, done := m.cmd, m.exited
	m.mu.Unlock()
	if cmd == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	default:
	}
	if rpc != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = rpc.Call(ctx, "stop", nil, nil)
		cancel()
	}
	select {
	case <-done:
		return nil
	case <-time.After(grace):
	}
	_ = cmd.Process.Kill() // our own child only
	<-done
	return fmt.Errorf("veiniumd (pid %d) did not stop in %s and was killed", cmd.Process.Pid, grace)
}

// Exited returns a channel closed when the managed node exits (nil if none was started).
func (m *NodeManager) Exited() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.exited
}
