// Package rpc is veiniumd's JSON-RPC server: JSON-RPC 1.0 and 2.0 (single and batch) over HTTP POST with basic
// auth (user/password or a cookie file), Bitcoin-compatible error objects and HTTP status codes.
// See README.md for the method list and the createauxblock/submitauxblock layouts.
package rpc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/mempool"
	"github.com/Veinium/veinium/node/mining"
	"github.com/Veinium/veinium/node/p2p"
	"github.com/Veinium/veinium/node/wallet"
)

// Bitcoin Core error codes.
const (
	ErrMisc               = -1
	ErrForbiddenBySafe    = -2
	ErrType               = -3
	ErrInvalidAddress     = -5
	ErrInsufficientFunds  = -6
	ErrOutOfMemory        = -7
	ErrInvalidParameter   = -8
	ErrClientNotConnected = -9
	ErrInInitialDownload  = -10
	ErrDatabase           = -20
	ErrDeserialization    = -22
	ErrVerify             = -25
	ErrVerifyRejected     = -26
	ErrVerifyAlreadyChain = -27
	ErrInWarmup           = -28
	ErrInvalidRequest     = -32600
	ErrMethodNotFound     = -32601
	ErrInvalidParams      = -32602
	ErrInternal           = -32603
	ErrParse              = -32700
)

// Error is a JSON-RPC error object.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return fmt.Sprintf("%s (code %d)", e.Message, e.Code) }

func newErr(code int, format string, a ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// Backend holds the node components the RPC methods use.
type Backend struct {
	Params   *consensus.Params
	Chain    *chain.Chain
	Mempool  *mempool.Mempool
	Wallet   *wallet.Wallet
	P2P      *p2p.Server
	Aux      *mining.AuxCache
	Shutdown func()
	Started  time.Time
	// GBTAlgo is the algo getblocktemplate uses when the request names none (default sha256d).
	GBTAlgo int
}

// Config of the RPC server.
type Config struct {
	Listen   string // e.g. 127.0.0.1:17741
	User     string
	Password string
	// CookieFile is written with "__cookie__:<random>" when User/Password are empty.
	CookieFile string
	Log        *log.Logger
}

// Server is the HTTP JSON-RPC server.
type Server struct {
	cfg      Config
	b        *Backend
	srv      *http.Server
	ln       net.Listener
	user     string
	pass     string
	log      *log.Logger
	handlers map[string]handler
	// stop ends the context every request derives from, so a long generatetoaddress search ends with the server.
	stop context.CancelFunc
}

type handler func(s *Server, ps []json.RawMessage) (any, error)

// New creates the server (and the cookie file if needed).
func New(cfg Config, b *Backend) (*Server, error) {
	if cfg.Log == nil {
		cfg.Log = log.Default()
	}
	s := &Server{cfg: cfg, b: b, user: cfg.User, pass: cfg.Password, log: cfg.Log}
	if s.user == "" || s.pass == "" {
		if cfg.CookieFile == "" {
			return nil, errors.New("rpc: no credentials and no cookie file")
		}
		rb := make([]byte, 32)
		rand.Read(rb)
		s.user, s.pass = "__cookie__", hex.EncodeToString(rb)
		if err := os.WriteFile(cfg.CookieFile, []byte(s.user+":"+s.pass), 0o600); err != nil {
			return nil, fmt.Errorf("rpc: write cookie: %w", err)
		}
	}
	s.handlers = methods()
	return s, nil
}

// Start listens and serves in the background.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	s.ln = ln
	base, stop := context.WithCancel(context.Background())
	s.stop = stop
	s.srv = &http.Server{Handler: s, BaseContext: func(net.Listener) context.Context { return base },
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second,
		// Long WriteTimeout: generatetoaddress on testnet can run for minutes.
		WriteTimeout: 30 * time.Minute, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 1 << 16}
	go s.srv.Serve(ln)
	s.log.Printf("rpc: listening on %s", ln.Addr())
	return nil
}

// Addr returns the listen address.
func (s *Server) Addr() net.Addr {
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

// Credentials returns the active user/password (cookie or configured).
func (s *Server) Credentials() (string, string) { return s.user, s.pass }

// Stop shuts the server down and removes the cookie file.
func (s *Server) Stop() {
	if s.stop != nil {
		s.stop()
	}
	if s.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		s.srv.Shutdown(ctx)
		cancel()
	}
	if s.cfg.User == "" && s.cfg.CookieFile != "" {
		os.Remove(s.cfg.CookieFile)
	}
}

func (s *Server) authOK(r *http.Request) bool {
	u, p, ok := r.BasicAuth()
	if !ok {
		return false
	}
	uok := subtle.ConstantTimeCompare([]byte(u), []byte(s.user)) == 1
	pok := subtle.ConstantTimeCompare([]byte(p), []byte(s.pass)) == 1
	return uok && pok
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	Result  any             `json:"result"`
	Error   *Error          `json:"error"`
	ID      json.RawMessage `json:"id"`
}

// response2 is the JSON-RPC 2.0 shape (result XOR error).
type response2 struct {
	JSONRPC string          `json:"jsonrpc"`
	Result  any             `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
	ID      json.RawMessage `json:"id"`
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.authOK(r) {
		time.Sleep(250 * time.Millisecond) // slow down brute force
		w.Header().Set("WWW-Authenticate", `Basic realm="jsonrpc"`)
		http.Error(w, "", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "JSONRPC server handles only POST requests", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var reqs []json.RawMessage
		if err := json.Unmarshal(trimmed, &reqs); err != nil {
			writeJSON(w, http.StatusOK, response{Error: newErr(ErrParse, "Parse error"), ID: json.RawMessage("null")})
			return
		}
		out := make([]any, 0, len(reqs))
		for _, raw := range reqs {
			resp, _ := s.handleOne(r.Context(), raw)
			out = append(out, resp)
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	resp, status := s.handleOne(r.Context(), trimmed)
	writeJSON(w, status, resp)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		status = http.StatusInternalServerError
		b = []byte(`{"result":null,"error":{"code":-32603,"message":"internal error: marshal"},"id":null}`)
	}
	w.WriteHeader(status)
	w.Write(append(b, '\n'))
}

// handleOne executes one request and returns (response object, HTTP status for non-batch use).
func (s *Server) handleOne(ctx context.Context, raw []byte) (any, int) {
	var req request
	if err := json.Unmarshal(raw, &req); err != nil {
		return response{Error: newErr(ErrParse, "Parse error"), ID: json.RawMessage("null")}, http.StatusInternalServerError
	}
	if req.ID == nil {
		req.ID = json.RawMessage("null")
	}
	v2 := req.JSONRPC == "2.0"
	result, rerr := s.call(ctx, req.Method, req.Params)
	if v2 {
		if rerr != nil {
			return response2{JSONRPC: "2.0", Error: rerr, ID: req.ID}, http.StatusOK
		}
		if result == nil {
			result = json.RawMessage("null")
		}
		return response2{JSONRPC: "2.0", Result: result, ID: req.ID}, http.StatusOK
	}
	if rerr != nil {
		status := http.StatusInternalServerError
		switch rerr.Code {
		case ErrMethodNotFound:
			status = http.StatusNotFound
		case ErrInvalidRequest:
			status = http.StatusBadRequest
		}
		return response{Error: rerr, ID: req.ID}, status
	}
	return response{Result: result, ID: req.ID}, http.StatusOK
}

// call runs one method. ctx is the HTTP request's context: it ends when the client goes away, which only the
// long-running generatetoaddress looks at.
func (s *Server) call(ctx context.Context, method string, rawParams json.RawMessage) (res any, rerr *Error) {
	if method == "" {
		return nil, newErr(ErrInvalidRequest, "Method must be a string")
	}
	h, ok := s.handlers[method]
	if !ok {
		return nil, newErr(ErrMethodNotFound, "Method not found")
	}
	var ps []json.RawMessage
	rp := bytes.TrimSpace(rawParams)
	if len(rp) > 0 && string(rp) != "null" {
		if rp[0] == '{' {
			// Named params: only supported for methods taking a single object (getblocktemplate) or none.
			if string(rp) != "{}" {
				ps = []json.RawMessage{rp}
			}
		} else if err := json.Unmarshal(rp, &ps); err != nil {
			return nil, newErr(ErrInvalidRequest, "Params must be an array or object")
		}
	}
	defer func() {
		if p := recover(); p != nil {
			s.log.Printf("rpc: panic in %q: %v", method, p)
			res, rerr = nil, newErr(ErrInternal, "internal error")
		}
	}()
	var out any
	var err error
	if method == "generatetoaddress" {
		out, err = generateToAddressCtx(ctx, s, ps)
	} else {
		out, err = h(s, ps)
	}
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			return nil, e
		}
		return nil, newErr(ErrMisc, "%s", err.Error())
	}
	return out, nil
}

// MethodNames lists the registered methods (help).
func MethodNames() []string {
	var ns []string
	for n := range methods() {
		ns = append(ns, n)
	}
	sort.Strings(ns)
	return ns
}

// ---- parameter helpers

func argCount(ps []json.RawMessage, min, max int, usage string) error {
	if len(ps) < min || len(ps) > max {
		return newErr(ErrMisc, "wrong number of parameters; usage: %s", usage)
	}
	return nil
}

func pString(ps []json.RawMessage, i int) (string, error) {
	var s string
	if err := json.Unmarshal(ps[i], &s); err != nil {
		return "", newErr(ErrType, "parameter %d must be a string", i+1)
	}
	return s, nil
}

func pInt(ps []json.RawMessage, i int) (int64, error) {
	var f json.Number
	d := json.NewDecoder(bytes.NewReader(ps[i]))
	d.UseNumber()
	if err := d.Decode(&f); err != nil {
		var s string
		if json.Unmarshal(ps[i], &s) == nil {
			f = json.Number(s)
		} else {
			return 0, newErr(ErrType, "parameter %d must be a number", i+1)
		}
	}
	v, err := f.Int64()
	if err != nil {
		return 0, newErr(ErrType, "parameter %d must be an integer", i+1)
	}
	return v, nil
}

// pBoolOrInt accepts true/false or 0/1/2 (getblock verbosity).
func pVerbosity(ps []json.RawMessage, i int, def int) (int, error) {
	if i >= len(ps) || string(ps[i]) == "null" {
		return def, nil
	}
	var b bool
	if json.Unmarshal(ps[i], &b) == nil {
		if b {
			return 1, nil
		}
		return 0, nil
	}
	v, err := pInt(ps, i)
	return int(v), err
}

// pAmount parses a VNM amount (number or numeric string) into satoshis.
func pAmount(ps []json.RawMessage, i int) (int64, error) {
	s := strings.Trim(strings.TrimSpace(string(ps[i])), `"`)
	v, err := parseAmount(s)
	if err != nil {
		return 0, newErr(ErrType, "invalid amount")
	}
	if v <= 0 {
		return 0, newErr(ErrType, "amount must be positive")
	}
	return v, nil
}

// parseAmount converts a decimal string with up to 8 decimals into satoshis exactly.
func parseAmount(s string) (int64, error) {
	if s == "" || strings.HasPrefix(s, "-") {
		return 0, errors.New("bad amount")
	}
	intPart, frac, _ := strings.Cut(s, ".")
	if strings.ContainsAny(s, "eE") {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || f < 0 || f > float64(consensus.MaxMoney)/1e8 {
			return 0, errors.New("bad amount")
		}
		return int64(math.Round(f * 1e8)), nil
	}
	if len(frac) > 8 {
		return 0, errors.New("too many decimals")
	}
	// Digits only: ParseInt alone would take a sign ("1.+5" was 1.05) or an empty part.
	if (intPart == "" && frac == "") || !allDigits(intPart) || !allDigits(frac) || len(intPart) > 18 {
		return 0, errors.New("bad amount")
	}
	frac += strings.Repeat("0", 8-len(frac))
	var ip int64
	var err error
	if intPart != "" {
		if ip, err = strconv.ParseInt(intPart, 10, 64); err != nil {
			return 0, errors.New("bad amount")
		}
	}
	fp, err := strconv.ParseInt(frac, 10, 64)
	if err != nil {
		return 0, errors.New("bad amount")
	}
	if ip > consensus.MaxMoney/consensus.CoinUnit || ip*consensus.CoinUnit+fp > consensus.MaxMoney {
		return 0, errors.New("amount too large")
	}
	return ip*consensus.CoinUnit + fp, nil
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Amount converts satoshis to a JSON number with 8 decimals (exact decimal text).
type Amount int64

func (a Amount) MarshalJSON() ([]byte, error) {
	v := int64(a)
	sign := ""
	if v < 0 {
		sign, v = "-", -v
	}
	return []byte(fmt.Sprintf("%s%d.%08d", sign, v/consensus.CoinUnit, v%consensus.CoinUnit)), nil
}
