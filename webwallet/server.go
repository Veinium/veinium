// Package webwallet serves the Veinium web wallet: a static, installable PWA (static/) whose signing engine is
// Go compiled to WebAssembly (static/wallet.wasm, built by `go run ./webwallet/build`), and a narrow reverse
// proxy from /api/<network>/... to the explorer of that network. The server never sees a key, a recovery phrase
// or a password: it only serves files and relays public chain data and already-signed transactions.
package webwallet

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/Veinium/veinium/consensus"
)

//go:embed static
var embedded embed.FS

// CSP of every response. 'wasm-unsafe-eval' is the only relaxation: it allows WebAssembly compilation (the
// signing engine) and nothing else; there is no inline script or style and no third-party origin.
const CSP = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; " +
	"font-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; " +
	"frame-ancestors 'none'"

// Network is one network the wallet offers.
type Network struct {
	Explorer       *url.URL // explorer backend (API), e.g. http://127.0.0.1:18090
	ExplorerPublic string   // explorer website for transaction links, e.g. https://testnet-explorer.veinium.org
}

// Config configures the handler.
type Config struct {
	Networks map[string]Network // "testnet", "mainnet", "regtest"
	Default  string             // network selected on first use
	// Origins are extra origins allowed to POST through the proxy (the serving host itself is always allowed).
	Origins []string
	HSTS    bool // send Strict-Transport-Security (only when served over HTTPS)
	// TrustProxy: the server sits behind a reverse proxy (nginx) that appends the client address to
	// X-Forwarded-For; that last entry is forwarded to the explorer so its per-IP limits see real clients.
	TrustProxy bool
	Static     fs.FS // overrides the embedded files (development)
	Log        *log.Logger
	// Now is the clock used for the mainnet launch gate (tests).
	Now func() time.Time
	// AllowMissingWasm lets the handler start without wallet.wasm (tests of the server alone).
	AllowMissingWasm bool
}

type asset struct {
	body, gz []byte
	ctype    string
	etag     string
}

type handler struct {
	cfg    Config
	assets map[string]*asset
	proxy  map[string]*httputil.ReverseProxy
}

// StaticFS returns the embedded static files.
func StaticFS() fs.FS {
	sub, _ := fs.Sub(embedded, "static")
	return sub
}

// NewHandler builds the HTTP handler.
func NewHandler(cfg Config) (http.Handler, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if len(cfg.Networks) == 0 {
		return nil, errors.New("webwallet: configure at least one network explorer")
	}
	for n := range cfg.Networks {
		if n != "mainnet" && n != "testnet" && n != "regtest" {
			return nil, fmt.Errorf("webwallet: unknown network %q", n)
		}
	}
	if _, ok := cfg.Networks[cfg.Default]; !ok {
		return nil, fmt.Errorf("webwallet: default network %q has no explorer", cfg.Default)
	}
	st := cfg.Static
	if st == nil {
		st = StaticFS()
	}
	h := &handler{cfg: cfg, assets: map[string]*asset{}, proxy: map[string]*httputil.ReverseProxy{}}
	err := fs.WalkDir(st, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(st, p)
		if err != nil {
			return err
		}
		h.assets["/"+p] = newAsset(p, b)
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, need := range []string{"/index.html", "/js/app.js", "/sw.js"} {
		if h.assets[need] == nil {
			return nil, fmt.Errorf("webwallet: static file %s missing", need)
		}
	}
	if !cfg.AllowMissingWasm && (h.assets["/wallet.wasm"] == nil || h.assets["/js/wasm_exec.js"] == nil) {
		return nil, errors.New("webwallet: wallet.wasm is not built: run `go run ./webwallet/build` then rebuild this program")
	}
	for name, n := range cfg.Networks {
		h.proxy[name] = newProxy(n.Explorer, cfg.TrustProxy, cfg.Log)
	}
	return h, nil
}

func newAsset(p string, b []byte) *asset {
	ct := mime.TypeByExtension(path.Ext(p))
	switch path.Ext(p) {
	case ".wasm":
		ct = "application/wasm"
	case ".webmanifest":
		ct = "application/manifest+json"
	case ".js":
		ct = "text/javascript; charset=utf-8"
	case ".woff2":
		ct = "font/woff2"
	case ".svg":
		ct = "image/svg+xml"
	case ".txt":
		ct = "text/plain; charset=utf-8"
	case ".xml":
		ct = "application/xml; charset=utf-8"
	}
	if ct == "" {
		ct = "application/octet-stream"
	}
	sum := sha256.Sum256(b)
	a := &asset{body: b, ctype: ct, etag: `"` + hex.EncodeToString(sum[:12]) + `"`}
	if strings.HasPrefix(ct, "text/") || strings.Contains(ct, "javascript") || strings.Contains(ct, "json") ||
		ct == "application/wasm" || ct == "image/svg+xml" {
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		zw.Write(b)
		zw.Close()
		if buf.Len() < len(b) {
			a.gz = buf.Bytes()
		}
	}
	return a
}

// apiRoutes is the allowlist of explorer endpoints the wallet uses (everything else is refused).
var apiRoutes = []struct {
	method string
	re     *regexp.Regexp
}{
	{http.MethodGet, regexp.MustCompile(`^/api/address/[1-9A-HJ-NP-Za-km-z]{26,36}/utxo$`)},
	{http.MethodGet, regexp.MustCompile(`^/api/fee$`)},
	{http.MethodGet, regexp.MustCompile(`^/api/status$`)},
	{http.MethodGet, regexp.MustCompile(`^/api/tx/[0-9a-f]{64}$`)},
	{http.MethodPost, regexp.MustCompile(`^/api/wallet/sync$`)},
	{http.MethodPost, regexp.MustCompile(`^/api/tx/broadcast$`)},
}

func newProxy(target *url.URL, trustProxy bool, logger *log.Logger) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.SetXForwarded() // direct client
			if trustProxy {
				if ip := lastForwarded(pr.In.Header.Values("X-Forwarded-For")); ip != "" {
					pr.Out.Header.Set("X-Forwarded-For", ip)
				}
			}
			pr.Out.Host = target.Host
			// the origin check happened here; the explorer sees a server-to-server request
			pr.Out.Header.Del("Origin")
			pr.Out.Header.Del("Referer")
			pr.Out.Header.Del("Cookie")
		},
		ModifyResponse: func(r *http.Response) error {
			r.Header.Del("Access-Control-Allow-Origin") // same-origin only through the wallet host
			r.Header.Del("Set-Cookie")
			return nil
		},
		Transport: &http.Transport{ResponseHeaderTimeout: 20 * time.Second, MaxIdleConnsPerHost: 8, IdleConnTimeout: 60 * time.Second},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if logger != nil {
				logger.Printf("proxy %q: %v", r.URL.Path, err)
			}
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "the explorer is unreachable, try again in a moment"})
		},
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (h *handler) securityHeaders(w http.ResponseWriter) {
	hd := w.Header()
	if h.cfg.HSTS {
		hd.Set("Content-Security-Policy", CSP+"; upgrade-insecure-requests")
	} else {
		hd.Set("Content-Security-Policy", CSP)
	}
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("X-Frame-Options", "DENY")
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("Cross-Origin-Opener-Policy", "same-origin")
	hd.Set("Cross-Origin-Resource-Policy", "same-origin")
	hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()")
	if h.cfg.HSTS {
		hd.Set("Strict-Transport-Security", "max-age=31536000")
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	if len(r.URL.Path) > 256 || len(r.URL.RawQuery) > 256 {
		http.Error(w, "request too long", http.StatusRequestURITooLong)
		return
	}
	switch {
	case r.URL.Path == "/healthz":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok\n"))
	case r.URL.Path == "/config.json":
		h.serveConfig(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/"):
		h.serveAPI(w, r)
	default:
		h.serveStatic(w, r)
	}
}

// ClientConfig is /config.json: what the PWA needs to know about this deployment (no secret).
type ClientConfig struct {
	Networks   map[string]ClientNetwork `json:"networks"`
	Default    string                   `json:"default"`
	LaunchTime int64                    `json:"launchTime"` // mainnet launch gate (unix seconds)
	ServerTime int64                    `json:"serverTime"`
}

// ClientNetwork describes one network in /config.json.
type ClientNetwork struct {
	API      string `json:"api"`      // path prefix of the proxied explorer API
	Explorer string `json:"explorer"` // public explorer website
	Open     bool   `json:"open"`     // false for mainnet before its launch
}

func (h *handler) serveConfig(w http.ResponseWriter, r *http.Request) {
	now := h.cfg.Now()
	c := ClientConfig{Networks: map[string]ClientNetwork{}, Default: h.cfg.Default, LaunchTime: consensus.MainNetLaunchTime, ServerTime: now.Unix()}
	for name, n := range h.cfg.Networks {
		c.Networks[name] = ClientNetwork{API: "/api/" + name, Explorer: strings.TrimRight(n.ExplorerPublic, "/"),
			Open: name != "mainnet" || now.Unix() >= consensus.MainNetLaunchTime}
	}
	writeJSON(w, http.StatusOK, c)
}

func (h *handler) originOK(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return r.Header.Get("Sec-Fetch-Site") == "" || r.Header.Get("Sec-Fetch-Site") == "same-origin"
	}
	if u, err := url.Parse(o); err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host) {
		return true
	}
	for _, a := range h.cfg.Origins {
		if strings.EqualFold(strings.TrimRight(a, "/"), o) {
			return true
		}
	}
	return false
}

func (h *handler) serveAPI(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/")
	network, sub, _ := strings.Cut(rest, "/")
	p, ok := h.proxy[network]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown network"})
		return
	}
	apiPath := "/api/" + sub
	allowed := false
	for _, rt := range apiRoutes {
		if rt.method == r.Method && rt.re.MatchString(apiPath) {
			allowed = true
			break
		}
	}
	if !allowed {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not a wallet endpoint"})
		return
	}
	if network == "mainnet" && h.cfg.Now().Unix() < consensus.MainNetLaunchTime {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "mainnet opens at launch"})
		return
	}
	if r.Method == http.MethodPost {
		if !h.originOK(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		// buffer the body so an oversized request is refused here, never half-forwarded
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		if err != nil {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request too large"})
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		r.ContentLength = int64(len(b))
	}
	r2 := r.Clone(r.Context())
	r2.URL.Path = apiPath
	r2.URL.RawPath = ""
	r2.URL.RawQuery = ""
	w.Header().Set("Cache-Control", "no-store")
	p.ServeHTTP(w, r2)
}

func (h *handler) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p := r.URL.Path
	if p == "/" {
		p = "/index.html"
	}
	a := h.assets[p]
	if a == nil {
		if path.Ext(p) == "" { // app routes are client-side: serve the shell
			a = h.assets["/index.html"]
		} else {
			http.NotFound(w, r)
			return
		}
	}
	hd := w.Header()
	hd.Set("Content-Type", a.ctype)
	hd.Set("ETag", a.etag)
	hd.Set("Vary", "Accept-Encoding")
	// Everything revalidates (cheap 304s with the ETag); offline use is the service worker's job.
	hd.Set("Cache-Control", "no-cache")
	if p == "/sw.js" {
		hd.Set("Service-Worker-Allowed", "/")
	}
	if match := r.Header.Get("If-None-Match"); match != "" && strings.Contains(match, a.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	body := a.body
	if a.gz != nil && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		hd.Set("Content-Encoding", "gzip")
		body = a.gz
	}
	hd.Set("Content-Length", fmt.Sprint(len(body)))
	if r.Method == http.MethodHead {
		return
	}
	io.Copy(w, bytes.NewReader(body))
}

// lastForwarded returns the right-most valid IP of X-Forwarded-For: the one appended by the trusted proxy
// (entries further left come from the client and can be forged).
func lastForwarded(vals []string) string {
	all := strings.Split(strings.Join(vals, ","), ",")
	for i := len(all) - 1; i >= 0; i-- {
		if ip := net.ParseIP(strings.TrimSpace(all[i])); ip != nil {
			return ip.String()
		}
	}
	return ""
}
