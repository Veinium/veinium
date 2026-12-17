package walletui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// addrBook remembers the receiving addresses created from this UI (with their creation time), so addresses
// without a label are still listed: veiniumd only lists labelled addresses. It holds public addresses only
// (no key, no secret); every listed address is re-checked with validateaddress (ismine).
type addrBook struct {
	path string
	mu   sync.Mutex
	m    map[string]int64
}

func loadAddrBook(path string) *addrBook {
	b := &addrBook{path: path, m: map[string]int64{}}
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(raw, &b.m)
		}
	}
	return b
}

func (b *addrBook) add(a string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.m[a]; ok {
		return
	}
	b.m[a] = time.Now().Unix()
	if b.path == "" {
		return
	}
	raw, _ := json.MarshalIndent(b.m, "", " ")
	_ = os.MkdirAll(filepath.Dir(b.path), 0o700)
	tmp := b.path + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, b.path)
	}
}

func (b *addrBook) all() map[string]int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]int64, len(b.m))
	for k, v := range b.m {
		out[k] = v
	}
	return out
}

func (s *Server) book() *addrBook {
	s.bookOnce.Do(func() { s.addrs = loadAddrBook(s.cfg.AddrBook) })
	return s.addrs
}
