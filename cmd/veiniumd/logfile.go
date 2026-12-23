package main

import (
	"os"
	"sync"
)

// MaxDebugLog bounds debug.log: past it the file becomes debug.log.1 (replacing the previous one) and a new
// debug.log starts, so the node's logs never take more than about twice this on disk, whatever a peer sends.
const MaxDebugLog = 64 << 20

// capFile is an append-only log file rotated at max bytes. Write errors are returned to the logger, which ignores
// them; the node keeps running without its file log rather than stopping.
type capFile struct {
	mu   sync.Mutex
	path string
	max  int64
	f    *os.File
	size int64
}

func openCapFile(path string, max int64) (*capFile, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	c := &capFile{path: path, max: max, f: f}
	if st, err := f.Stat(); err == nil {
		c.size = st.Size()
	}
	return c, nil
}

func (c *capFile) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return 0, os.ErrClosed
	}
	if c.size > 0 && c.size+int64(len(b)) > c.max {
		c.f.Close()
		os.Remove(c.path + ".1") // Windows: Rename does not replace an existing file
		os.Rename(c.path, c.path+".1")
		f, err := os.OpenFile(c.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			c.f = nil
			return 0, err
		}
		c.f, c.size = f, 0
	}
	n, err := c.f.Write(b)
	c.size += int64(n)
	return n, err
}

func (c *capFile) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return nil
	}
	err := c.f.Close()
	c.f = nil
	return err
}
