// Package rpc is a small JSON-RPC 1.0 client (Bitcoin-style, HTTP basic auth) for the Veinium tools.
package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// Error is a JSON-RPC error returned by the node.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message) }

// Client talks to one node.
type Client struct {
	URL, User, Pass string
	HTTP            *http.Client
	id              atomic.Uint64
}

// New creates a client with a keep-alive transport sized for maxConns concurrent callers.
func New(url, user, pass string, maxConns int) *Client {
	if maxConns <= 0 {
		maxConns = 8
	}
	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:        maxConns,
		MaxIdleConnsPerHost: maxConns,
		MaxConnsPerHost:     maxConns,
		IdleConnTimeout:     60 * time.Second,
	}
	return &Client{URL: url, User: user, Pass: pass, HTTP: &http.Client{Transport: tr, Timeout: 60 * time.Second}}
}

type request struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      uint64        `json:"id"`
	Method  string        `json:"method"`
	Params  []interface{} `json:"params"`
}

type response struct {
	Result json.RawMessage `json:"result"`
	Error  *Error          `json:"error"`
}

// Call invokes method with params and decodes the result into out (may be nil).
func (c *Client) Call(ctx context.Context, method string, out interface{}, params ...interface{}) error {
	if params == nil {
		params = []interface{}{}
	}
	body, _ := json.Marshal(request{JSONRPC: "1.0", ID: c.id.Add(1), Method: method, Params: params})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.User != "" || c.Pass != "" {
		req.SetBasicAuth(c.User, c.Pass)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	var r response
	if err := json.Unmarshal(data, &r); err != nil {
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("http %d: %s", resp.StatusCode, truncate(string(data), 200))
		}
		return fmt.Errorf("bad json-rpc response: %w", err)
	}
	if r.Error != nil {
		return r.Error
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	if out != nil {
		if len(r.Result) == 0 || string(r.Result) == "null" {
			return nil
		}
		return json.Unmarshal(r.Result, out)
	}
	return nil
}

// Raw invokes method and returns the raw JSON result.
func (c *Client) Raw(ctx context.Context, method string, params ...interface{}) (json.RawMessage, error) {
	var m json.RawMessage
	err := c.Call(ctx, method, &m, params...)
	return m, err
}

// IsRPCError reports whether err is a node-side JSON-RPC error (as opposed to transport).
func IsRPCError(err error) bool {
	var e *Error
	return errors.As(err, &e)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
