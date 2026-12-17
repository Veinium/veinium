// Package explorer is the Veinium (VNM) block explorer: a small embedded index (address balances/history) that
// follows a veiniumd/veind node over JSON-RPC, server-rendered HTML pages and a JSON API under /api/.
//
// It depends only on the Go standard library and talks to the node exclusively through JSON-RPC, so it keeps
// working while the node internals evolve.
package explorer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// RPCError is a JSON-RPC error returned by the node.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string { return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message) }

// IsNotFound reports whether err is a node "not found" error (-5 invalid address / not found, -8 out of range).
func IsNotFound(err error) bool {
	var re *RPCError
	return errors.As(err, &re) && (re.Code == -5 || re.Code == -8)
}

// Caller is the minimal RPC surface the explorer needs (a *Client, or a fake in tests).
type Caller interface {
	Call(ctx context.Context, method string, params []any, out any) error
}

// Client is a JSON-RPC 1.0 client for veiniumd with basic auth (user/password or cookie file) and timeouts.
type Client struct {
	URL        string
	User, Pass string
	CookieFile string // re-read on 401 (the node recreates the cookie at each start)
	Timeout    time.Duration
	HTTP       *http.Client
	id         atomic.Int64
}

// NewClient builds a client. When user is empty and cookie is set, credentials are read from the cookie file.
func NewClient(url, user, pass, cookie string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	c := &Client{URL: url, User: user, Pass: pass, CookieFile: cookie, Timeout: timeout,
		HTTP: &http.Client{Timeout: timeout, Transport: &http.Transport{MaxIdleConnsPerHost: 4, IdleConnTimeout: 60 * time.Second}}}
	if user == "" && cookie != "" {
		_ = c.loadCookie()
	}
	return c
}

func (c *Client) loadCookie() error {
	b, err := os.ReadFile(c.CookieFile)
	if err != nil {
		return err
	}
	s := strings.TrimSpace(string(b))
	u, p, ok := strings.Cut(s, ":")
	if !ok {
		return errors.New("cookie file: expected user:password")
	}
	c.User, c.Pass = u, p
	return nil
}

// Call performs one JSON-RPC call and decodes the result into out (if non-nil).
func (c *Client) Call(ctx context.Context, method string, params []any, out any) error {
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "1.0", "id": c.id.Add(1), "method": method, "params": params})
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		err := c.do(ctx, body, out)
		if attempt == 0 && errors.Is(err, errUnauthorized) && c.CookieFile != "" {
			if c.loadCookie() == nil {
				continue
			}
		}
		return err
	}
}

var errUnauthorized = errors.New("rpc: unauthorized (check -rpcuser/-rpcpassword or -rpccookie)")

func (c *Client) do(ctx context.Context, body []byte, out any) error {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.User != "" || c.Pass != "" {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(c.User+":"+c.Pass)))
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("rpc: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return errUnauthorized
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return fmt.Errorf("rpc: read: %w", err)
	}
	var r struct {
		Result json.RawMessage `json:"result"`
		Error  *RPCError       `json:"error"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("rpc: HTTP %d: bad response: %w", resp.StatusCode, err)
	}
	if r.Error != nil {
		return r.Error
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(r.Result, out); err != nil {
		return fmt.Errorf("rpc: decode result: %w", err)
	}
	return nil
}

// ---- typed node responses (only the fields the explorer uses)

// RPCBlock is getblock verbosity 1/2.
type RPCBlock struct {
	Hash          string          `json:"hash"`
	Confirmations int64           `json:"confirmations"`
	Height        int64           `json:"height"`
	Version       int32           `json:"version"`
	Algo          string          `json:"algo"`
	AuxPow        bool            `json:"auxpow"`
	MerkleRoot    string          `json:"merkleroot"`
	Time          int64           `json:"time"`
	MedianTime    int64           `json:"mediantime"`
	Nonce         uint32          `json:"nonce"`
	Bits          string          `json:"bits"`
	Difficulty    float64         `json:"difficulty"`
	ChainWork     string          `json:"chainwork"`
	Prev          string          `json:"previousblockhash"`
	Next          string          `json:"nextblockhash"`
	Final         bool            `json:"final"`
	Size          int64           `json:"size"`
	NTx           int             `json:"nTx"`
	Tx            json.RawMessage `json:"tx"`
	AuxPowData    *RPCAuxPowData  `json:"auxpowdata"`
}

// RPCAuxPowData is the auxpowdata object of getblock.
type RPCAuxPowData struct {
	ParentChainTag string `json:"parentchaintag"`
	ParentHash     string `json:"parenthash"`
	ParentPrevHash string `json:"parentprevhash"`
	ParentHeight   int64  `json:"parentheight"`
	ChainIndex     uint32 `json:"chainindex"`
	ChainBranchLen int    `json:"chainbranchlen"`
	CBBranchLen    int    `json:"coinbasebranchlen"`
}

// RPCTx is a verbose transaction (getrawtransaction 1 / getblock 2).
type RPCTx struct {
	TxID          string   `json:"txid"`
	Size          int64    `json:"size"`
	Version       int32    `json:"version"`
	LockTime      uint32   `json:"locktime"`
	Vin           []RPCVin `json:"vin"`
	Vout          []RPCOut `json:"vout"`
	BlockHash     string   `json:"blockhash"`
	Confirmations int64    `json:"confirmations"`
	Time          int64    `json:"time"`
}

// RPCVin is one input.
type RPCVin struct {
	Coinbase string `json:"coinbase"`
	TxID     string `json:"txid"`
	Vout     uint32 `json:"vout"`
	Sequence uint32 `json:"sequence"`
}

// RPCOut is one output.
type RPCOut struct {
	Value        float64 `json:"value"`
	N            uint32  `json:"n"`
	ScriptPubKey struct {
		Hex     string `json:"hex"`
		Type    string `json:"type"`
		Address string `json:"address"`
	} `json:"scriptPubKey"`
	DevFund bool `json:"devfund"` // coinbase output paying the development fund (SPEC §6.1), flagged by the node
}

// Sat converts a JSON VNM amount (8 decimals) to satoshis without float drift.
func Sat(v float64) int64 {
	if v < 0 {
		return -Sat(-v)
	}
	return int64(v*1e8 + 0.5)
}
