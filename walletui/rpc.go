package walletui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// RPCError is a JSON-RPC error returned by veiniumd (Bitcoin Core codes).
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string { return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message) }

// ErrNodeDown means veiniumd did not answer (not started, wrong port, still starting).
var ErrNodeDown = errors.New("node unreachable")

// ErrAuth means the node refused the credentials (wrong user/password, stale cookie).
var ErrAuth = errors.New("node refused the RPC credentials")

// RPCClient talks to veiniumd. With CookiePath set and no explicit user, the cookie is (re)read on demand, so a
// node restart (new cookie) is picked up transparently.
type RPCClient struct {
	URL        string
	User, Pass string
	CookiePath string
	HTTP       *http.Client

	mu           sync.Mutex
	cookieUser   string
	cookiePass   string
	cookieLoaded time.Time
}

// NewRPCClient returns a client for url. Empty user: use the cookie file.
func NewRPCClient(url, user, pass, cookiePath string) *RPCClient {
	return &RPCClient{URL: url, User: user, Pass: pass, CookiePath: cookiePath,
		HTTP: &http.Client{Timeout: 30 * time.Second}}
}

// CookieFile is the node's cookie path for a datadir.
func CookieFile(datadir string) string { return filepath.Join(datadir, ".cookie") }

func (c *RPCClient) creds(reload bool) (string, string, error) {
	if c.User != "" {
		return c.User, c.Pass, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !reload && c.cookieUser != "" {
		return c.cookieUser, c.cookiePass, nil
	}
	raw, err := os.ReadFile(c.CookiePath)
	if err != nil {
		return "", "", fmt.Errorf("%w (no cookie file: %v)", ErrNodeDown, errors.Unwrap(err))
	}
	u, p, ok := strings.Cut(strings.TrimSpace(string(raw)), ":")
	if !ok {
		return "", "", fmt.Errorf("%w: malformed cookie file", ErrAuth)
	}
	c.cookieUser, c.cookiePass, c.cookieLoaded = u, p, time.Now()
	return u, p, nil
}

// Call invokes method with params and decodes the result into out (may be nil). Numbers are decoded as
// json.Number when out is *any or a map, so amounts keep their 8 decimals.
func (c *RPCClient) Call(ctx context.Context, method string, params []any, out any) error {
	return c.call(ctx, c.HTTP, method, params, out)
}

// CallLong is Call with a custom timeout (CPU mining on request).
func (c *RPCClient) CallLong(ctx context.Context, timeout time.Duration, method string, params []any, out any) error {
	hc := &http.Client{Timeout: timeout, Transport: c.HTTP.Transport}
	return c.call(ctx, hc, method, params, out)
}

func (c *RPCClient) call(ctx context.Context, hc *http.Client, method string, params []any, out any) error {
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "1.0", "id": "veinium-wallet", "method": method, "params": params})
	if err != nil {
		return err
	}
	for attempt := 0; attempt < 2; attempt++ {
		u, p, err := c.creds(attempt > 0)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.SetBasicAuth(u, p)
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%w: %v", ErrNodeDown, err)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrNodeDown, err)
		}
		if resp.StatusCode == http.StatusUnauthorized {
			if c.User == "" && attempt == 0 {
				continue // the node restarted and wrote a new cookie
			}
			return ErrAuth
		}
		var r struct {
			Result json.RawMessage `json:"result"`
			Error  *RPCError       `json:"error"`
		}
		if err := json.Unmarshal(data, &r); err != nil {
			return fmt.Errorf("node answered HTTP %d with a non JSON-RPC body", resp.StatusCode)
		}
		if r.Error != nil {
			return r.Error
		}
		if out == nil {
			return nil
		}
		dec := json.NewDecoder(bytes.NewReader(r.Result))
		dec.UseNumber()
		return dec.Decode(out)
	}
	return ErrAuth
}

// rpcCode returns the JSON-RPC error code of err (0 if it is not an RPC error).
func rpcCode(err error) int {
	var re *RPCError
	if errors.As(err, &re) {
		return re.Code
	}
	return 0
}
