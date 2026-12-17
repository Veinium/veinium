// Package walletui is the Veinium Wallet user interface: a local HTTP server bound to 127.0.0.1 that serves an
// embedded single-page app (no CDN, no external font, strict CSP) and a small JSON API backed by veiniumd's
// JSON-RPC wallet.
//
// Security model (the API can move coins, so it must only answer the page the wallet opened):
//   - the server listens on 127.0.0.1 on a random free port and refuses any Host header other than
//     127.0.0.1:<port> / localhost:<port> (DNS-rebinding protection);
//   - the browser is opened on /?k=<launch token>. The launch token is random, single use and short-lived; the
//     page exchanges it (POST /api/session) for the per-launch session token, keeps it in its origin-scoped
//     localStorage and sends it in the X-Veinium-Session header of every API request; the server checks it in
//     constant time on every request. Cookies are not used (they are shared by every port of 127.0.0.1);
//   - state-changing requests must be JSON POSTs carrying a matching Origin header; cross-origin
//     (Sec-Fetch-Site) requests are refused and no CORS header is ever sent;
//   - static files carry no data and are the only thing served without the session token.
package walletui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed web
var webFS embed.FS

// Config of the wallet UI server.
type Config struct {
	Network     string        // mainnet | testnet | regtest (as configured; the node's own answer wins for safety checks)
	RPC         *RPCClient    // veiniumd JSON-RPC
	Node        *NodeManager  // optional: "run a node for me"
	Listen      string        // default 127.0.0.1:0 (random free port)
	Version     string        // shown in the UI
	IdleTimeout time.Duration // exit after this long without any API request once a page connected (0 = never)
	LaunchTTL   time.Duration // validity of a launch token (default 10 min)
	Log         *log.Logger   // never receives secrets
	DataDir     string        // node datadir shown in the UI (informational)
	AddrBook    string        // file remembering addresses created from the UI ("" = memory only)
	// RunNodePref is the saved "start my node automatically" choice; OnRunNodePref saves a new choice.
	RunNodePref   bool
	OnRunNodePref func(bool)
}

// Server is the running wallet UI.
type Server struct {
	cfg     Config
	ln      net.Listener
	srv     *http.Server
	port    int
	session string
	static  http.Handler

	mu       sync.Mutex
	launch   map[string]time.Time // one-time launch tokens -> expiry
	pending  map[string]*pendingSend
	job      *MineJob
	jobSeq   int
	dialogMu sync.Mutex
	bookOnce sync.Once
	addrs    *addrBook

	lastSeen  atomic.Int64 // unix nano of the last authenticated API request (0 = none yet)
	quit      chan struct{}
	quitOnce  sync.Once
	ctx       context.Context
	cancelCtx context.CancelFunc
}

// New starts listening (the port is known after New) but does not serve yet; call Serve.
func New(cfg Config) (*Server, error) {
	if cfg.RPC == nil {
		return nil, errors.New("walletui: no RPC client")
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("walletui: refusing to listen on %s: only a loopback address is allowed", cfg.Listen)
	}
	if cfg.LaunchTTL <= 0 {
		cfg.LaunchTTL = 10 * time.Minute
	}
	if cfg.Log == nil {
		cfg.Log = log.New(io.Discard, "", 0)
	}
	if cfg.Network == "" {
		cfg.Network = "mainnet"
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	sub, _ := fs.Sub(webFS, "web")
	s := &Server{cfg: cfg, ln: ln, port: ln.Addr().(*net.TCPAddr).Port, session: randToken(),
		static: http.FileServerFS(sub), launch: map[string]time.Time{}, pending: map[string]*pendingSend{},
		quit: make(chan struct{})}
	s.ctx, s.cancelCtx = context.WithCancel(context.Background())
	s.srv = &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	return s, nil
}

func randToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// Port is the listening port.
func (s *Server) Port() int { return s.port }

// Origin is http://127.0.0.1:<port>.
func (s *Server) Origin() string { return "http://127.0.0.1:" + strconv.Itoa(s.port) }

// LaunchURL mints a new one-time launch token and returns the URL to open (page: "", "send", "receive", ...).
// The URL is a secret until it has been used: do not log it.
func (s *Server) LaunchURL(page string) string {
	t := randToken()
	s.mu.Lock()
	now := time.Now()
	for k, exp := range s.launch {
		if now.After(exp) {
			delete(s.launch, k)
		}
	}
	s.launch[t] = now.Add(s.cfg.LaunchTTL)
	s.mu.Unlock()
	u := s.Origin() + "/?k=" + t
	if page != "" {
		u += "#" + page
	}
	return u
}

// Serve serves until Close (or a quit request / the idle timeout, see Done).
func (s *Server) Serve() error {
	if s.cfg.IdleTimeout > 0 {
		go s.idleWatch()
	}
	err := s.srv.Serve(s.ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Done is closed when the user asked to quit or the UI stayed idle for IdleTimeout.
func (s *Server) Done() <-chan struct{} { return s.quit }

func (s *Server) requestQuit(why string) {
	s.quitOnce.Do(func() {
		s.cfg.Log.Printf("quit: %s", why)
		close(s.quit)
	})
}

func (s *Server) idleWatch() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.quit:
			return
		case <-s.ctx.Done():
			return
		case <-t.C:
			last := s.lastSeen.Load()
			if last != 0 && time.Since(time.Unix(0, last)) > s.cfg.IdleTimeout {
				s.requestQuit("no window has been open for " + s.cfg.IdleTimeout.String())
				return
			}
		}
	}
}

// Close stops the HTTP server and cancels running background work.
func (s *Server) Close() error {
	s.cancelCtx()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.srv.Shutdown(ctx)
}

// ---- middleware

const sessionHeader = "X-Veinium-Session"

// csp: everything from our own origin only; inline styles/scripts forbidden; images may be data: URIs (QR code).
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func (s *Server) hostOK(h string) bool {
	p := strconv.Itoa(s.port)
	return h == "127.0.0.1:"+p || h == "localhost:"+p || h == "[::1]:"+p
}

func (s *Server) originOK(o string) bool {
	return strings.HasPrefix(o, "http://") && s.hostOK(strings.TrimPrefix(o, "http://"))
}

// Handler is the full HTTP handler (exported for tests).
func (s *Server) Handler() http.Handler {
	api := s.apiMux()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if !s.hostOK(r.Host) {
			jsonErr(w, http.StatusForbidden, "bad_host", "unexpected Host header")
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
			jsonErr(w, http.StatusForbidden, "cross_site", "cross-site request refused")
			return
		}
		if o := r.Header.Get("Origin"); o != "" && !s.originOK(o) {
			jsonErr(w, http.StatusForbidden, "bad_origin", "cross-origin request refused")
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				jsonErr(w, http.StatusMethodNotAllowed, "method", "method not allowed")
				return
			}
			if r.URL.Path == "/" || r.URL.Path == "/index.html" {
				h.Set("Cache-Control", "no-store")
			} else {
				h.Set("Cache-Control", "no-cache")
			}
			s.static.ServeHTTP(w, r)
			return
		}
		h.Set("Cache-Control", "no-store")
		if r.Method == http.MethodPost {
			if !s.originOK(r.Header.Get("Origin")) {
				jsonErr(w, http.StatusForbidden, "bad_origin", "missing or foreign Origin header")
				return
			}
			if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				jsonErr(w, http.StatusUnsupportedMediaType, "content_type", "JSON body required")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		} else if r.Method != http.MethodGet {
			jsonErr(w, http.StatusMethodNotAllowed, "method", "method not allowed")
			return
		}
		if r.URL.Path == "/api/session" {
			s.handleSession(w, r)
			return
		}
		tok := r.Header.Get(sessionHeader)
		if len(tok) != len(s.session) || subtle.ConstantTimeCompare([]byte(tok), []byte(s.session)) != 1 {
			jsonErr(w, http.StatusUnauthorized, "auth", "missing or invalid session token")
			return
		}
		s.lastSeen.Store(time.Now().UnixNano())
		defer func() {
			if v := recover(); v != nil {
				s.cfg.Log.Printf("api %s: panic: %v", r.URL.Path, v)
				jsonErr(w, http.StatusInternalServerError, "internal", "internal error")
			}
		}()
		api.ServeHTTP(w, r)
	})
}

// handleSession exchanges a one-time launch token for the session token.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonErr(w, http.StatusMethodNotAllowed, "method", "POST required")
		return
	}
	var req struct {
		Launch string `json:"launch"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Launch == "" {
		jsonErr(w, http.StatusBadRequest, "bad_request", "launch token required")
		return
	}
	s.mu.Lock()
	ok := false
	for k, exp := range s.launch {
		if len(k) == len(req.Launch) && subtle.ConstantTimeCompare([]byte(k), []byte(req.Launch)) == 1 {
			ok = time.Now().Before(exp)
			delete(s.launch, k) // single use, even when expired
			break
		}
	}
	s.mu.Unlock()
	if !ok {
		time.Sleep(200 * time.Millisecond)
		jsonErr(w, http.StatusUnauthorized, "launch_used", "this launch link was already used or has expired: start Veinium Wallet again")
		return
	}
	s.lastSeen.Store(time.Now().UnixNano())
	writeJSON(w, http.StatusOK, map[string]any{"session": s.session})
}

// ---- JSON helpers

type apiError struct {
	Code    string `json:"code"`              // machine code (translated by the UI)
	Message string `json:"message"`           // English detail
	RPC     int    `json:"rpccode,omitempty"` // veiniumd error code
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func jsonErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": apiError{Code: code, Message: msg}})
}

// fail maps an error (RPC, node down, validation) to a JSON error response.
func (s *Server) fail(w http.ResponseWriter, err error) {
	var re *RPCError
	var ve *validationError
	switch {
	case errors.As(err, &ve):
		jsonErr(w, http.StatusBadRequest, ve.code, ve.msg)
	case errors.Is(err, ErrNodeDown):
		jsonErr(w, http.StatusServiceUnavailable, "node_down", "veiniumd does not answer")
	case errors.Is(err, ErrAuth):
		jsonErr(w, http.StatusBadGateway, "node_auth", err.Error())
	case errors.As(err, &re):
		status := http.StatusBadRequest
		if re.Code == -32601 {
			status = http.StatusNotImplemented
		}
		writeJSON(w, status, map[string]any{"error": apiError{Code: rpcErrName(re.Code), Message: re.Message, RPC: re.Code}})
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		jsonErr(w, http.StatusGatewayTimeout, "timeout", "the node took too long to answer")
	default:
		jsonErr(w, http.StatusInternalServerError, "internal", err.Error())
	}
}

// rpcErrName names the Bitcoin Core error codes the UI explains.
func rpcErrName(code int) string {
	switch code {
	case -13:
		return "wallet_locked"
	case -14:
		return "wrong_passphrase"
	case -15:
		return "wrong_enc_state"
	case -6:
		return "insufficient_funds"
	case -5:
		return "invalid_address"
	case -4:
		return "wallet_error"
	case -12:
		return "keypool_empty"
	case -8:
		return "invalid_parameter"
	case -32601:
		return "not_available"
	case -26, -25:
		return "rejected"
	}
	return "rpc"
}

type validationError struct{ code, msg string }

func (e *validationError) Error() string { return e.msg }

func invalid(code, msg string) error { return &validationError{code: code, msg: msg} }

func decodeBody(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return invalid("bad_request", "malformed JSON body")
	}
	return nil
}
