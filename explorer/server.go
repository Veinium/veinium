package explorer

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Veinium/veinium/internal/qr"
)

//go:embed web/*.html web/static/*
var webFS embed.FS

// Config configures the HTTP server.
type Config struct {
	RPC        Caller
	Index      *Index
	Syncer     *Syncer
	Log        *log.Logger
	RPCTimeout time.Duration // per page/API request budget for node calls (default 8 s)
	APIRate    float64       // API requests per second per IP (default 5)
	APIBurst   int           // default 20
	PageRate   float64       // page requests per second per IP (default 10)
	PageBurst  int           // default 40
	TrustProxy bool          // take the client IP from X-Forwarded-For (only behind a trusted reverse proxy)
	// AllowedOrigins lists the browser origins (e.g. "https://wallet.veinium.org") allowed to call the POST
	// wallet endpoints cross-origin. Same-origin requests and non-browser clients are always allowed.
	AllowedOrigins []string
	BroadcastRate  float64 // POST /api/tx/broadcast per second per IP (default 0.2)
	BroadcastBurst int     // default 5
}

// Server serves pages and the JSON API.
type Server struct {
	cfg     Config
	live    *LiveCache
	pages   map[string]*template.Template
	apiLim  *limiter
	pageLim *limiter
	mux     *http.ServeMux
	static  fs.FS
	mem     *mempoolOverlay
	txLim   *limiter
	feeMu   sync.Mutex
	fee     *FeeView
	feeAt   time.Time
}

// NewServer builds the server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.RPCTimeout <= 0 {
		cfg.RPCTimeout = 8 * time.Second
	}
	if cfg.APIRate <= 0 {
		cfg.APIRate = 5
	}
	if cfg.APIBurst <= 0 {
		cfg.APIBurst = 20
	}
	if cfg.PageRate <= 0 {
		cfg.PageRate = 10
	}
	if cfg.PageBurst <= 0 {
		cfg.PageBurst = 40
	}
	if cfg.BroadcastRate <= 0 {
		cfg.BroadcastRate = 0.2
	}
	if cfg.BroadcastBurst <= 0 {
		cfg.BroadcastBurst = 5
	}
	s := &Server{cfg: cfg, live: &LiveCache{RPC: cfg.RPC, TTL: 4 * time.Second, Timeout: cfg.RPCTimeout},
		apiLim: newLimiter(cfg.APIRate, cfg.APIBurst), pageLim: newLimiter(cfg.PageRate, cfg.PageBurst),
		pages: map[string]*template.Template{}, mem: newMempoolOverlay(cfg.RPC, cfg.Index),
		txLim: newLimiter(cfg.BroadcastRate, cfg.BroadcastBurst)}
	st, err := fs.Sub(webFS, "web/static")
	if err != nil {
		return nil, err
	}
	s.static = st
	for _, p := range []string{"home", "block", "tx", "address", "parents", "network", "error", "api"} {
		t, err := template.New("layout.html").Funcs(funcMap).ParseFS(webFS, "web/layout.html", "web/partials.html", "web/"+p+".html")
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", p, err)
		}
		s.pages[p] = t
	}
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", s.page(s.handleHome))
	m.HandleFunc("GET /block/{id}", s.page(s.handleBlock))
	m.HandleFunc("GET /tx/{id}", s.page(s.handleTx))
	m.HandleFunc("GET /address/{addr}", s.page(s.handleAddress))
	m.HandleFunc("GET /search", s.page(s.handleSearch))
	m.HandleFunc("GET /parents", s.page(s.handleParents))
	m.HandleFunc("GET /network", s.page(s.handleNetwork))
	m.HandleFunc("GET /api-docs", s.page(s.handleAPIDocs))
	m.HandleFunc("GET /qr/{addr}", s.page(s.handleQR))
	m.Handle("GET /static/", http.StripPrefix("/static/", s.staticHandler()))
	m.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		fmt.Fprintf(w, "User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /search\nDisallow: /qr/\nSitemap: %s/sitemap.xml\n", publicBase(r))
	})
	m.HandleFunc("GET /sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		b := publicBase(r)
		io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>`+"\n"+`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
		for _, p := range []string{"/", "/parents", "/network", "/api-docs"} {
			fmt.Fprintf(w, "<url><loc>%s%s</loc></url>", b, p)
		}
		io.WriteString(w, "</urlset>\n")
	})
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok\n"))
	})
	m.HandleFunc("GET /api/{$}", s.api(s.apiIndex))
	m.HandleFunc("GET /api/status", s.api(s.apiStatus))
	m.HandleFunc("GET /api/supply", s.api(s.apiSupply))
	m.HandleFunc("GET /api/supply/circulating", s.api(s.apiSupplyText(false)))
	m.HandleFunc("GET /api/supply/max", s.api(s.apiSupplyText(true)))
	m.HandleFunc("GET /api/blocks", s.api(s.apiBlocks))
	m.HandleFunc("GET /api/block/{id}", s.api(s.apiBlock))
	m.HandleFunc("GET /api/tx/{id}", s.api(s.apiTx))
	m.HandleFunc("GET /api/address/{addr}", s.api(s.apiAddress))
	m.HandleFunc("GET /api/algos", s.api(s.apiAlgos))
	m.HandleFunc("GET /api/parents", s.api(s.apiParents))
	m.HandleFunc("GET /api/network", s.api(s.apiNetwork))
	m.HandleFunc("GET /api/search", s.api(s.apiSearch))
	// light-wallet API (wallet.go)
	m.HandleFunc("GET /api/address/{addr}/utxo", s.api(s.apiAddressUTXO))
	m.HandleFunc("GET /api/fee", s.api(s.apiFee))
	m.HandleFunc("POST /api/wallet/sync", s.post(s.apiWalletSync))
	m.HandleFunc("POST /api/tx/broadcast", s.post(s.apiBroadcast))
	m.HandleFunc("OPTIONS /api/wallet/sync", s.preflight)
	m.HandleFunc("OPTIONS /api/tx/broadcast", s.preflight)
	m.HandleFunc("/", s.page(func(w http.ResponseWriter, r *http.Request) error { return errNotFound("page not found") }))
	s.mux = m
	return s, nil
}

// ServeHTTP implements http.Handler with security headers and panic recovery.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "+
		"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	defer func() {
		if v := recover(); v != nil {
			if s.cfg.Log != nil {
				s.cfg.Log.Printf("panic serving %q: %v\n%s", r.URL.Path, v, debug.Stack())
			}
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
	}()
	if len(r.URL.RawQuery) > 512 || len(r.URL.Path) > 256 {
		http.Error(w, "request too long", http.StatusRequestURITooLong)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// ---- errors

type httpErr struct {
	code int
	msg  string
}

func (e *httpErr) Error() string { return e.msg }

func errNotFound(m string) error   { return &httpErr{http.StatusNotFound, m} }
func errBadRequest(m string) error { return &httpErr{http.StatusBadRequest, m} }
func errNode(err error) error {
	return &httpErr{http.StatusBadGateway, "node unavailable: " + sanitizeErr(err)}
}

func sanitizeErr(err error) string {
	var re *RPCError
	if errors.As(err, &re) {
		return re.Message
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return "connection error"
}

func errCode(err error) (int, string) {
	var he *httpErr
	if errors.As(err, &he) {
		return he.code, he.msg
	}
	return http.StatusInternalServerError, "internal error"
}

// ---- middleware

// clientIP is the key of the per-client limits. Behind a trusted reverse proxy it is the RIGHT-MOST address of
// X-Forwarded-For, the one the proxy itself appended: everything to its left is sent by the client and can be
// forged (taking the first entry let anyone escape every rate limit with a made-up header, 2026-12-20 review).
// IPv6 clients are keyed by their /64, the block one subscriber controls.
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		all := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		for i := len(all) - 1; i >= 0; i-- {
			if ip := net.ParseIP(strings.TrimSpace(all[i])); ip != nil {
				return limitKey(ip)
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil {
		return limitKey(ip)
	}
	return host
}

func limitKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func (s *Server) page(fn func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.pageLim.allow(s.clientIP(r)) {
			w.Header().Set("Retry-After", "2")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), s.cfg.RPCTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		if err := fn(w, r); err != nil {
			code, msg := errCode(err)
			if code >= 500 && s.cfg.Log != nil {
				s.cfg.Log.Printf("%q %q: %v", r.Method, r.URL.Path, err)
			}
			s.renderCode(w, r, code, "error", "Error", map[string]any{"Code": code, "Message": msg})
		}
	}
}

func (s *Server) api(fn func(*http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		if !s.apiLim.allow(s.clientIP(r)) {
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), s.cfg.RPCTimeout)
		defer cancel()
		v, err := fn(r.WithContext(ctx))
		if err != nil {
			code, msg := errCode(err)
			if code >= 500 && s.cfg.Log != nil {
				s.cfg.Log.Printf("%q %q: %v", r.Method, r.URL.Path, err)
			}
			writeJSON(w, code, map[string]string{"error": msg})
			return
		}
		if ns, ok := v.(noStore); ok {
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusOK, ns.v)
			return
		}
		if t, ok := v.(plainText); ok {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "public, max-age=30")
			w.Write([]byte(t))
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=5")
		writeJSON(w, http.StatusOK, v)
	}
}

type plainText string

// noStore marks an API answer that must not be cached (wallet state changes with every block and broadcast).
type noStore struct{ v any }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func (s *Server) staticHandler() http.Handler {
	fsrv := http.FileServer(http.FS(s.static))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		fsrv.ServeHTTP(w, r)
	})
}

// ---- rate limiter (token bucket per IP)

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	mu    sync.Mutex
	rate  float64
	burst float64
	m     map[string]*bucket
	sweep time.Time
}

func newLimiter(rate float64, burst int) *limiter {
	return &limiter{rate: rate, burst: float64(burst), m: map[string]*bucket{}, sweep: time.Now()}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.sweep) > time.Minute || len(l.m) > 100000 {
		for k, b := range l.m {
			if now.Sub(b.last) > 5*time.Minute {
				delete(l.m, k)
			}
		}
		l.sweep = now
	}
	b := l.m[key]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	b.tokens = math.Min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// allowN takes n more tokens (batched requests); false if the bucket does not hold them.
func (l *limiter) allowN(key string, n int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.m[key]
	if b == nil || b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}

// ---- rendering

type pageData struct {
	Title      string
	Chain      string
	Nav        string
	Tip        int64
	DeepAlerts int
	Synced     bool
	Data       any
	// SEO: public base URL (https://<host>, from the proxy's Host header), canonical URL of the page and
	// meta description.
	Base      string
	Canonical string
	Desc      string
	// NoIndex: block, transaction and address pages of a test network are kept out of search engines (thousands
	// of near-identical pages that compete with the project site); links on them are still followed.
	NoIndex bool
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name, title string, data any) {
	s.renderCode(w, r, http.StatusOK, name, title, data)
}

// publicBase is https://<host> of the request (the explorer runs behind a TLS proxy that sets Host); only
// plain host names are accepted, anything else falls back to the relative root.
func publicBase(r *http.Request) string {
	h := strings.ToLower(r.Host)
	if h == "" || len(h) > 100 || strings.ContainsAny(h, "/\\ \"'<>@") {
		return ""
	}
	if strings.HasPrefix(h, "127.") || strings.HasPrefix(h, "localhost") || strings.HasPrefix(h, "100.") || strings.HasPrefix(h, "[") {
		return "http://" + h
	}
	return "https://" + h
}

// pageDesc is the meta description of a page.
func pageDesc(name, chain string) string {
	net := "Veinium (VNM)"
	if chain != "" && chain != "mainnet" && chain != "main" {
		net = "the Veinium (VNM) public testnet"
	}
	switch name {
	case "home":
		return "Block explorer for " + net + ": latest blocks, transactions, addresses, the five proof-of-work algorithms and their merged-mining parent chains."
	case "parents":
		return "Parent chains that merge-mine " + net + ": every AuxPoW parent block recorded by the chain."
	case "network":
		return "Network status of " + net + ": node version, peers, hashrate and difficulty per algorithm."
	case "api":
		return "Public JSON API of the " + net + " explorer: blocks, transactions, addresses, supply."
	}
	return "Veinium (VNM) block explorer: blocks, transactions, addresses and merged-mining parents."
}

func (s *Server) renderCode(w http.ResponseWriter, r *http.Request, code int, name, title string, data any) {
	t := s.pages[name]
	l := s.live.Get(r.Context())
	pd := pageData{Title: title, Chain: l.Chain, Nav: name, Tip: s.cfg.Index.Height(), DeepAlerts: l.DeepAlerts(), Data: data}
	pd.Base = publicBase(r)
	pd.Canonical = pd.Base + r.URL.EscapedPath()
	pd.Desc = pageDesc(name, l.Chain)
	if p := r.URL.Path; l.Chain != "mainnet" && l.Chain != "main" &&
		(strings.HasPrefix(p, "/block/") || strings.HasPrefix(p, "/tx/") || strings.HasPrefix(p, "/address/")) {
		pd.NoIndex = true
	}
	if name == "home" { // the layout adds " · Veinium Explorer" to every other title
		pd.Title = "Veinium (VNM) explorer: blocks, transactions, merged mining"
		if l.Chain != "" && l.Chain != "mainnet" && l.Chain != "main" {
			pd.Title = "Veinium public testnet explorer: blocks, transactions, merged mining"
		}
	}
	if s.cfg.Syncer != nil {
		pd.Synced = s.cfg.Syncer.Status().Synced
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, pd); err != nil {
		if s.cfg.Log != nil {
			s.cfg.Log.Printf("template %s: %v", name, err)
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(code)
	w.Write(buf.Bytes())
}

// ---- id parsing

var (
	reHex64  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	reHeight = regexp.MustCompile(`^[0-9]{1,12}$`)
)

// resolveBlock turns a height or hash into a block hash.
func (s *Server) resolveBlock(ctx context.Context, id string) (string, error) {
	id = strings.TrimSpace(id)
	switch {
	case reHeight.MatchString(id):
		h, _ := strconv.ParseInt(id, 10, 64)
		if m, ok := s.cfg.Index.Meta(h); ok {
			return m.Hash, nil
		}
		var hash string
		if err := s.cfg.RPC.Call(ctx, "getblockhash", []any{h}, &hash); err != nil {
			if IsNotFound(err) {
				return "", errNotFound("no block at this height")
			}
			return "", errNode(err)
		}
		return hash, nil
	case reHex64.MatchString(id):
		return strings.ToLower(id), nil
	}
	return "", errBadRequest("a block is identified by its height or its 64-hex hash")
}

// ---- view models

// TxView is a transaction prepared for display / JSON.
type TxView struct {
	TxID          string   `json:"txid"`
	Coinbase      bool     `json:"coinbase"`
	Size          int64    `json:"size"`
	BlockHash     string   `json:"blockhash,omitempty"`
	BlockHeight   int64    `json:"blockheight"`
	Confirmations int64    `json:"confirmations"`
	Time          int64    `json:"time,omitempty"`
	Fee           int64    `json:"feesat"`
	FeeVNM        string   `json:"fee"`
	Total         int64    `json:"totalsat"`
	TotalVNM      string   `json:"total"`
	Ins           []IOView `json:"vin"`
	Outs          []IOView `json:"vout"`
	Mempool       bool     `json:"mempool"`
}

// IOView is an input or output for display / JSON.
type IOView struct {
	Address  string `json:"address,omitempty"`
	Value    int64  `json:"valuesat"`
	ValueVNM string `json:"value"`
	TxID     string `json:"txid,omitempty"`
	N        uint32 `json:"n"`
	Type     string `json:"type,omitempty"`
	DevFund  bool   `json:"devfund,omitempty"` // coinbase output paying the development fund (3 %)
	Known    bool   `json:"-"`
}

func txViewFromRec(t *TxRec) TxView {
	v := TxView{TxID: t.ID, Coinbase: t.Coinbase, Size: t.Size, Fee: t.Fee(), Total: t.OutTotal(), BlockHeight: -1}
	for _, i := range t.Ins {
		v.Ins = append(v.Ins, IOView{Address: i.Addr, Value: i.Value, ValueVNM: FormatVNM(i.Value), TxID: i.TxID, N: i.N,
			Known: i.Addr != "" || i.Value != 0})
	}
	for _, o := range t.Outs {
		v.Outs = append(v.Outs, IOView{Address: o.Addr, Value: o.Value, ValueVNM: FormatVNM(o.Value), N: o.N, Type: o.Type,
			DevFund: o.Fund, Known: true})
	}
	v.FeeVNM, v.TotalVNM = FormatVNM(v.Fee), FormatVNM(v.Total)
	return v
}

// BlockView is a block prepared for display / JSON.
type BlockView struct {
	Height        int64          `json:"height"`
	Hash          string         `json:"hash"`
	Prev          string         `json:"previousblockhash,omitempty"`
	Next          string         `json:"nextblockhash,omitempty"`
	Time          int64          `json:"time"`
	MedianTime    int64          `json:"mediantime"`
	Algo          string         `json:"algo"`
	Family        string         `json:"family"`
	AuxPow        bool           `json:"auxpow"`
	Parent        *RPCAuxPowData `json:"parent,omitempty"`
	ParentAlert   bool           `json:"parentalert"`
	Difficulty    float64        `json:"difficulty"`
	Bits          string         `json:"bits"`
	Nonce         uint32         `json:"nonce"`
	Version       int32          `json:"version"`
	MerkleRoot    string         `json:"merkleroot"`
	ChainWork     string         `json:"chainwork"`
	Size          int64          `json:"size"`
	NTx           int            `json:"ntx"`
	Confirmations int64          `json:"confirmations"`
	Final         bool           `json:"final"`
	Reward        int64          `json:"rewardsat"`
	RewardVNM     string         `json:"reward"`
	Subsidy       int64          `json:"subsidysat"`
	Fees          int64          `json:"feessat"`
	DevFund       int64          `json:"devfundsat"`
	DevFundVNM    string         `json:"devfund"`
	BaseSubsidy   int64          `json:"basesubsidysat"`
	Multiplier    float64        `json:"rewardmultiplier"`
	Miner         string         `json:"miner,omitempty"`
	Txs           []TxView       `json:"tx"`
}

func familyOf(algo string) string {
	switch algo {
	case "sha256d", "scrypt", "x11", "equihash200", "sha512256d", "skein", "qubit":
		return "ASIC"
	case "kawpow", "groestl", "equihash144", "odocrypt", "firopow":
		return "GPU"
	case "randomx":
		return "CPU"
	}
	return "?"
}

func (s *Server) blockView(ctx context.Context, id string) (*BlockView, error) {
	hash, err := s.resolveBlock(ctx, id)
	if err != nil {
		return nil, err
	}
	b, txs, err := FetchBlock(ctx, s.cfg.RPC, hash)
	if err != nil {
		if IsNotFound(err) {
			return nil, errNotFound("block not found")
		}
		return nil, errNode(err)
	}
	var rec *BlockRec
	if h, ok := s.cfg.Index.HeightOf(hash); ok {
		rec, _ = s.cfg.Index.Record(h)
	}
	if rec == nil {
		if rec, err = s.cfg.Index.Build(b, txs); err != nil {
			return nil, errNode(err)
		}
	}
	v := &BlockView{Height: b.Height, Hash: b.Hash, Prev: b.Prev, Next: b.Next, Time: b.Time, MedianTime: b.MedianTime,
		Algo: b.Algo, Family: familyOf(b.Algo), AuxPow: b.AuxPow, Parent: b.AuxPowData, Difficulty: b.Difficulty, Bits: b.Bits,
		Nonce: b.Nonce, Version: b.Version, MerkleRoot: b.MerkleRoot, ChainWork: b.ChainWork, Size: b.Size, NTx: len(txs),
		Confirmations: b.Confirmations, Final: b.Final, BaseSubsidy: BaseSubsidy(b.Height)}
	for i := range rec.Txs {
		t := &rec.Txs[i]
		tv := txViewFromRec(t)
		tv.BlockHash, tv.BlockHeight, tv.Confirmations, tv.Time = b.Hash, b.Height, b.Confirmations, b.Time
		if t.Coinbase {
			v.Reward = t.OutTotal()
			v.DevFund = t.FundTotal()
			v.Miner = t.MinerAddr()
		} else {
			v.Fees += t.Fee()
		}
		v.Txs = append(v.Txs, tv)
	}
	v.Subsidy = max(0, v.Reward-v.Fees)
	if v.BaseSubsidy > 0 {
		v.Multiplier = float64(v.Subsidy) / float64(v.BaseSubsidy)
	}
	v.RewardVNM, v.DevFundVNM = FormatVNM(v.Reward), FormatVNM(v.DevFund)
	if v.Parent != nil {
		l := s.live.Get(ctx)
		for _, a := range l.Alerts {
			if a.Tag == v.Parent.ParentChainTag && (a.Old.VeinHash == v.Hash || a.New.VeinHash == v.Hash) {
				v.ParentAlert = true
			}
		}
	}
	return v, nil
}

func (s *Server) txView(ctx context.Context, id string) (*TxView, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if !reHex64.MatchString(id) {
		return nil, errBadRequest("a transaction id is 64 hex characters")
	}
	var rt RPCTx
	err := s.cfg.RPC.Call(ctx, "getrawtransaction", []any{id, 1}, &rt)
	if err != nil && !IsNotFound(err) {
		return nil, errNode(err)
	}
	if rec, h, ok := s.cfg.Index.FindTx(id); ok {
		v := txViewFromRec(rec)
		v.BlockHeight = h
		if m, ok := s.cfg.Index.Meta(h); ok {
			v.BlockHash, v.Time = m.Hash, m.Time
		}
		v.Confirmations = s.cfg.Index.Height() - h + 1
		if err == nil && rt.Confirmations > 0 {
			v.Confirmations = rt.Confirmations
		}
		return &v, nil
	}
	if err != nil {
		return nil, errNotFound("transaction not found")
	}
	// mempool, or a block the index has not reached yet
	t := TxRec{ID: rt.TxID, Size: rt.Size}
	for _, in := range rt.Vin {
		if in.Coinbase != "" || in.TxID == "" {
			t.Coinbase = true
			continue
		}
		io := IO{TxID: in.TxID, N: in.Vout}
		if a, val, ok := s.cfg.Index.LookupUTXO(in.TxID, in.Vout); ok {
			io.Addr, io.Value = a, val
		} else if prev, _, ok := s.cfg.Index.FindTx(in.TxID); ok && int(in.Vout) < len(prev.Outs) {
			io.Addr, io.Value = prev.Outs[in.Vout].Addr, prev.Outs[in.Vout].Value
		}
		t.Ins = append(t.Ins, io)
	}
	for _, o := range rt.Vout {
		t.Outs = append(t.Outs, IO{Addr: o.ScriptPubKey.Address, Value: Sat(o.Value), N: o.N, Type: o.ScriptPubKey.Type,
			Fund: t.Coinbase && o.DevFund})
	}
	v := txViewFromRec(&t)
	v.BlockHash, v.Confirmations, v.Time = rt.BlockHash, rt.Confirmations, rt.Time
	v.Mempool = rt.BlockHash == ""
	if h, ok := s.cfg.Index.HeightOf(rt.BlockHash); ok {
		v.BlockHeight = h
	}
	return &v, nil
}

// AddressView is an address prepared for display / JSON.
type AddressView struct {
	Address     string     `json:"address"`
	Network     string     `json:"network"`
	Balance     int64      `json:"balancesat"`
	BalanceVNM  string     `json:"balance"`
	Received    int64      `json:"receivedsat"`
	ReceivedVNM string     `json:"received"`
	Sent        int64      `json:"sentsat"`
	SentVNM     string     `json:"sent"`
	UTXOs       int        `json:"utxos"`
	TxCount     int        `json:"txcount"`
	Page        int        `json:"page"`
	Pages       int        `json:"pages"`
	History     []HistView `json:"history"`
}

// HistView is one history row.
type HistView struct {
	TxID     string `json:"txid"`
	Height   int64  `json:"height"`
	Time     int64  `json:"time"`
	Delta    int64  `json:"deltasat"`
	DeltaVNM string `json:"delta"`
}

const histPerPage = 50

func (s *Server) addressView(r *http.Request, addr string) (*AddressView, error) {
	addr = strings.TrimSpace(addr)
	ver, ok := DecodeAddress(addr)
	if !ok {
		return nil, errBadRequest("invalid Veinium address")
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 || page > 1_000_000 {
		page = 1
	}
	v := &AddressView{Address: addr, Page: page, Pages: 1, History: []HistView{}}
	switch ver {
	case 0x46:
		v.Network = "mainnet"
	case 0x7f:
		v.Network = "testnet/regtest"
	default:
		v.Network = fmt.Sprintf("unknown (version 0x%02x)", ver)
	}
	st, total, ok := s.cfg.Index.Address(addr, (page-1)*histPerPage, histPerPage)
	if ok {
		v.Balance, v.Received, v.Sent, v.UTXOs, v.TxCount = st.Balance, st.Received, st.Sent, st.UTXOs, total
		v.Pages = max(1, (total+histPerPage-1)/histPerPage)
		for _, e := range st.Hist {
			hv := HistView{TxID: fmt.Sprintf("%x", e.TxID[:]), Height: e.Height, Delta: e.Delta, DeltaVNM: FormatVNM(e.Delta)}
			if m, ok := s.cfg.Index.Meta(e.Height); ok {
				hv.Time = m.Time
			}
			v.History = append(v.History, hv)
		}
	}
	v.BalanceVNM, v.ReceivedVNM, v.SentVNM = FormatVNM(v.Balance), FormatVNM(v.Received), FormatVNM(v.Sent)
	return v, nil
}

// AlgoRow is the per-algo panel of the home page and /api/algos.
type AlgoRow struct {
	Name        string  `json:"algo"`
	Family      string  `json:"family"`
	Direct      bool    `json:"direct"`
	Difficulty  float64 `json:"difficulty"`
	Hashrate    float64 `json:"hashrate_est"`
	RewardSat   int64   `json:"rewardsat"`
	RewardVNM   string  `json:"reward"`
	Multiplier  float64 `json:"multiplier"`
	Blocks      int     `json:"blocks_window"`
	Window      int     `json:"window"`
	SharePct    float64 `json:"share_pct"`
	LastHeight  int64   `json:"last_height"`
	LastTime    int64   `json:"last_time"`
	HasLast     bool    `json:"-"`
	TargetShare float64 `json:"target_share_pct"`
	NumAlgos    int     `json:"-"` // enabled algos (target marker class)
}

func (s *Server) algoRows(l *Live) []AlgoRow {
	counts, n := s.cfg.Index.AlgoShare(BalanceWindow)
	next := s.cfg.Index.Height() + 1
	var rows []AlgoRow
	enabled := l.EnabledAlgos()
	for _, a := range enabled {
		ai := l.Algos[a]
		row := AlgoRow{Name: a, Family: strings.ToUpper(ai.Family), Direct: ai.Direct, Difficulty: ai.Difficulty,
			Hashrate: HashrateEstimate(ai.Difficulty, len(enabled)), RewardSat: ai.RewardSat, RewardVNM: FormatVNM(ai.RewardSat),
			Blocks: counts[a], Window: n, TargetShare: 100.0 / float64(len(enabled)), NumAlgos: len(enabled)}
		if row.Family == "" {
			row.Family = familyOf(a)
		}
		if base := BaseSubsidy(next); base > 0 {
			row.Multiplier = float64(ai.RewardSat) / float64(base)
		}
		if n > 0 {
			row.SharePct = 100 * float64(counts[a]) / float64(n)
		}
		if m, ok := s.cfg.Index.LastOfAlgo(a, 5000); ok {
			row.LastHeight, row.LastTime, row.HasLast = m.Height, m.Time, true
		}
		rows = append(rows, row)
	}
	return rows
}

// ---- pages

type homeView struct {
	Live        *Live
	Sync        SyncStatus
	Algos       []AlgoRow
	Blocks      []BlockMeta
	Ribbon      []BlockMeta
	Supply      int64
	SupplyPct   float64
	MaxSupply   int64
	DevFund     int64 // cumulative development fund (part of Supply)
	FinalHeight int64
	FinalBehind int64
	HasFinal    bool
	AlertTags   map[string]bool
	Window      int
	Errors      bool
}

func (s *Server) syncStatus() SyncStatus {
	if s.cfg.Syncer == nil {
		h := s.cfg.Index.Height()
		return SyncStatus{IndexHeight: h, NodeHeight: h, Synced: true}
	}
	return s.cfg.Syncer.Status()
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) error {
	l := s.live.Get(r.Context())
	sup := s.cfg.Index.Supply()
	v := homeView{Live: l, Sync: s.syncStatus(), Algos: s.algoRows(l), Blocks: s.cfg.Index.Recent(20, -1), Ribbon: s.cfg.Index.Recent(72, -1), Supply: sup,
		MaxSupply: MaxSupplySat, SupplyPct: 100 * float64(sup) / float64(MaxSupplySat), DevFund: s.cfg.Index.DevFund(), AlertTags: l.AlertTags(),
		Window: BalanceWindow, Errors: len(l.Errors) > 0}
	if l.LastFinal != nil {
		v.HasFinal, v.FinalHeight, v.FinalBehind = true, l.LastFinal.Height, l.Blocks-l.LastFinal.Height
	}
	s.render(w, r, "home", "Veinium Explorer", v)
	return nil
}

func (s *Server) handleBlock(w http.ResponseWriter, r *http.Request) error {
	v, err := s.blockView(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	s.render(w, r, "block", fmt.Sprintf("Block %d", v.Height), v)
	return nil
}

func (s *Server) handleTx(w http.ResponseWriter, r *http.Request) error {
	v, err := s.txView(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	s.render(w, r, "tx", "Transaction "+shortHash(v.TxID), v)
	return nil
}

func (s *Server) handleAddress(w http.ResponseWriter, r *http.Request) error {
	v, err := s.addressView(r, r.PathValue("addr"))
	if err != nil {
		return err
	}
	s.render(w, r, "address", "Address "+v.Address, v)
	return nil
}

func (s *Server) handleQR(w http.ResponseWriter, r *http.Request) error {
	addr := strings.TrimSuffix(r.PathValue("addr"), ".svg")
	if _, ok := DecodeAddress(addr); !ok {
		return errBadRequest("invalid address")
	}
	q, err := qr.Encode([]byte("veinium:" + addr))
	if err != nil {
		return errBadRequest("cannot encode")
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Write([]byte(q.SVG()))
	return nil
}

// SearchResult is the result of a search.
type SearchResult struct {
	Type string `json:"type"` // block, tx, address
	ID   string `json:"id"`
	URL  string `json:"url"`
}

func (s *Server) search(ctx context.Context, q string) (*SearchResult, error) {
	q = strings.TrimSpace(q)
	if q == "" || len(q) > 128 {
		return nil, errBadRequest("enter a block height, a block hash, a transaction id or an address")
	}
	if reHeight.MatchString(q) {
		if _, err := s.resolveBlock(ctx, q); err != nil {
			return nil, err
		}
		return &SearchResult{"block", q, "/block/" + q}, nil
	}
	if reHex64.MatchString(q) {
		q = strings.ToLower(q)
		if _, ok := s.cfg.Index.HeightOf(q); ok {
			return &SearchResult{"block", q, "/block/" + q}, nil
		}
		if _, ok := s.cfg.Index.TxHeight(q); ok {
			return &SearchResult{"tx", q, "/tx/" + q}, nil
		}
		var b map[string]any
		if err := s.cfg.RPC.Call(ctx, "getblockheader", []any{q, true}, &b); err == nil {
			return &SearchResult{"block", q, "/block/" + q}, nil
		}
		var t map[string]any
		if err := s.cfg.RPC.Call(ctx, "getrawtransaction", []any{q, 1}, &t); err == nil {
			return &SearchResult{"tx", q, "/tx/" + q}, nil
		}
		return nil, errNotFound("no block or transaction with this hash")
	}
	if _, ok := DecodeAddress(q); ok {
		return &SearchResult{"address", q, "/address/" + q}, nil
	}
	return nil, errNotFound("nothing matches this search")
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) error {
	res, err := s.search(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		return err
	}
	http.Redirect(w, r, (&url.URL{Path: res.URL}).String(), http.StatusSeeOther)
	return nil
}

type parentsView struct {
	Live    *Live
	Tags    []tagView
	Alerts  []ParentAlert
	Deep    int
	Entries int
}

type tagView struct {
	Tag     string
	Count   int
	Alerts  int
	Deep    bool
	Algo    string
	Entries []RegistryEntry
}

func (s *Server) parents(ctx context.Context, perTag int) (*parentsView, error) {
	l := s.live.Get(ctx)
	v := &parentsView{Live: l, Alerts: l.Alerts, Deep: l.DeepAlerts()}
	sort.SliceStable(v.Alerts, func(i, j int) bool { return v.Alerts[i].Depth > v.Alerts[j].Depth })
	tags := l.SortedTags()
	if len(tags) > 50 {
		tags = tags[:50]
	}
	for _, t := range tags {
		tv := tagView{Tag: t, Count: l.Registry[t]}
		v.Entries += tv.Count
		for _, a := range l.Alerts {
			if a.Tag == t {
				tv.Alerts++
				tv.Deep = tv.Deep || a.Deep
			}
		}
		var es []RegistryEntry
		if err := s.cfg.RPC.Call(ctx, "getparentregistry", []any{t, perTag}, &es); err == nil {
			for i, j := 0, len(es)-1; i < j; i, j = i+1, j-1 {
				es[i], es[j] = es[j], es[i]
			}
			tv.Entries = es
			if len(es) > 0 {
				if h, ok := s.cfg.Index.HeightOf(es[0].VeinHash); ok {
					if m, ok := s.cfg.Index.Meta(h); ok {
						tv.Algo = m.Algo
					}
				}
			}
		}
		v.Tags = append(v.Tags, tv)
	}
	return v, nil
}

func (s *Server) handleParents(w http.ResponseWriter, r *http.Request) error {
	v, err := s.parents(r.Context(), 12)
	if err != nil {
		return err
	}
	s.render(w, r, "parents", "Parent chains", v)
	return nil
}

// PeerView is one peer (subset of getpeerinfo).
type PeerView struct {
	ID       uint64  `json:"id"`
	Addr     string  `json:"addr"`
	Inbound  bool    `json:"inbound"`
	SubVer   string  `json:"subver"`
	Synced   int64   `json:"synced_headers"`
	PingTime float64 `json:"pingtime"`
	ConnTime int64   `json:"conntime"`
}

// MempoolTx is one mempool entry.
type MempoolTx struct {
	TxID   string  `json:"txid"`
	Size   int64   `json:"size"`
	Fee    float64 `json:"fee"`
	FeeVNM string  `json:"-"`
	Time   int64   `json:"time"`
}

type networkView struct {
	Live    *Live
	Sync    SyncStatus
	Peers   []PeerView
	Mempool []MempoolTx
	MPTotal int
	Rich    []richRow
}

type richRow struct {
	Rank       int     `json:"rank"`
	Address    string  `json:"address"`
	Balance    int64   `json:"balancesat"`
	BalanceVNM string  `json:"balance"`
	Pct        float64 `json:"supply_pct"`
}

func (s *Server) network(ctx context.Context) *networkView {
	l := s.live.Get(ctx)
	v := &networkView{Live: l, Sync: s.syncStatus(), Peers: []PeerView{}, Mempool: []MempoolTx{}}
	if err := s.cfg.RPC.Call(ctx, "getpeerinfo", nil, &v.Peers); err != nil || v.Peers == nil {
		v.Peers = []PeerView{}
	}
	var mp map[string]struct {
		Size int64   `json:"size"`
		Fee  float64 `json:"fee"`
		Time int64   `json:"time"`
	}
	if err := s.cfg.RPC.Call(ctx, "getrawmempool", []any{true}, &mp); err == nil {
		v.MPTotal = len(mp)
		for id, e := range mp {
			v.Mempool = append(v.Mempool, MempoolTx{TxID: id, Size: e.Size, Fee: e.Fee, FeeVNM: FormatVNM(Sat(e.Fee)), Time: e.Time})
		}
		sort.Slice(v.Mempool, func(i, j int) bool {
			if v.Mempool[i].Time != v.Mempool[j].Time {
				return v.Mempool[i].Time > v.Mempool[j].Time
			}
			return v.Mempool[i].TxID < v.Mempool[j].TxID
		})
		if len(v.Mempool) > 100 {
			v.Mempool = v.Mempool[:100]
		}
	}
	sup := s.cfg.Index.Supply()
	for i, e := range s.cfg.Index.RichList(20) {
		rr := richRow{Rank: i + 1, Address: e.Addr, Balance: e.Balance, BalanceVNM: FormatVNM(e.Balance)}
		if sup > 0 {
			rr.Pct = 100 * float64(e.Balance) / float64(sup)
		}
		v.Rich = append(v.Rich, rr)
	}
	return v
}

func (s *Server) handleNetwork(w http.ResponseWriter, r *http.Request) error {
	s.render(w, r, "network", "Network", s.network(r.Context()))
	return nil
}

func (s *Server) handleAPIDocs(w http.ResponseWriter, r *http.Request) error {
	s.render(w, r, "api", "API", apiEndpoints)
	return nil
}

// ---- API

type apiEndpoint struct {
	Path string `json:"path"`
	Desc string `json:"description"`
}

var apiEndpoints = []apiEndpoint{
	{"/api/status", "chain tip, sync state, per-algo difficulty/hashrate/reward/share, finality, supply, mempool, alerts"},
	{"/api/supply", "circulating and max supply, cumulative 3 % development fund (JSON)"},
	{"/api/supply/circulating", "circulating supply in VNM (plain text, CoinGecko/CMC style)"},
	{"/api/supply/max", "max supply in VNM (plain text)"},
	{"/api/blocks?limit=20&from=<height>", "latest blocks (summary), newest first, limit <= 100"},
	{"/api/block/<height|hash>", "one block with its transactions"},
	{"/api/tx/<txid>", "one transaction (inputs resolved with address and value)"},
	{"/api/address/<address>?page=1", "balance, totals and history (50 per page, newest first)"},
	{"/api/algos", "per-algo difficulty, estimated hashrate, auto-balanced reward and share of the last 360 blocks"},
	{"/api/parents", "merged-mining parent-chain registry and reorg alerts"},
	{"/api/network", "peers, mempool, top addresses"},
	{"/api/search?q=<query>", "resolve a height, hash, txid or address"},
	{"/api/address/<address>/utxo", "unspent outputs (txid, vout, value, height, confirmations, coinbase, mature) with the mempool applied, balances"},
	{"/api/fee", "recommended fee rate (node estimate, else the minimum relay fee), satoshis per 1000 bytes"},
	{"POST /api/wallet/sync", `{"addresses":[...]} (max 200): per address unspent outputs, balances, history (mempool first) and whether it was ever used`},
	{"POST /api/tx/broadcast", `raw transaction hex (text body, or {"hex":"..."}), max 100000 bytes: relayed with sendrawtransaction, returns {"txid"}`},
}

func (s *Server) apiIndex(r *http.Request) (any, error) {
	return map[string]any{"name": "Veinium explorer API", "ticker": "VNM", "endpoints": apiEndpoints}, nil
}

func blockSummary(m BlockMeta) map[string]any {
	return map[string]any{"height": m.Height, "hash": m.Hash, "time": m.Time, "algo": m.Algo, "auxpow": m.Aux,
		"parentchaintag": m.Tag, "ntx": m.NTx, "size": m.Size, "difficulty": m.Difficulty, "rewardsat": m.Reward,
		"reward": FormatVNM(m.Reward), "feessat": m.Fees, "devfundsat": m.DevFund, "devfund": FormatVNM(m.DevFund),
		"miner": m.Miner}
}

func (s *Server) apiStatus(r *http.Request) (any, error) {
	l := s.live.Get(r.Context())
	sup, fund := s.cfg.Index.Supply(), s.cfg.Index.DevFund()
	addrs, utxos, txs := s.cfg.Index.Stats()
	algos := map[string]AlgoRow{}
	for _, a := range s.algoRows(l) {
		algos[a.Name] = a
	}
	fin := map[string]any{"lastfinal": l.LastFinal, "depth": l.FinalDepth, "perfamily": l.FinalPerFam, "families": l.FinalFams}
	return map[string]any{
		"name": "Veinium", "ticker": "VNM", "chain": l.Chain, "height": l.Blocks, "bestblockhash": l.BestHash,
		"initialblockdownload": l.IBD, "sync": s.syncStatus(), "algos": algos, "finality": fin,
		"supply": map[string]any{"circulating": FormatVNMPlain(sup), "circulatingsat": sup, "max": FormatVNMPlain(MaxSupplySat),
			"maxsat": int64(MaxSupplySat), "devfund": FormatVNMPlain(fund), "devfundsat": fund},
		"mempool":     map[string]any{"size": l.MempoolSize, "bytes": l.MempoolBytes},
		"connections": l.Connections,
		"alerts":      map[string]any{"total": len(l.Alerts), "deep": l.DeepAlerts()},
		"index":       map[string]any{"addresses": addrs, "utxos": utxos, "txs": txs},
		"nodeerrors":  l.Errors,
	}, nil
}

func (s *Server) apiSupply(r *http.Request) (any, error) {
	sup, fund := s.cfg.Index.Supply(), s.cfg.Index.DevFund()
	return map[string]any{"ticker": "VNM", "height": s.cfg.Index.Height(), "circulating": FormatVNMPlain(sup), "circulatingsat": sup,
		"total": FormatVNMPlain(sup), "max": FormatVNMPlain(MaxSupplySat), "maxsat": int64(MaxSupplySat),
		// Cumulative development fund (3 % of every subsidy, part of the supply above, not on top of it).
		"devfund": FormatVNMPlain(fund), "devfundsat": fund}, nil
}

func (s *Server) apiSupplyText(maxS bool) func(*http.Request) (any, error) {
	return func(r *http.Request) (any, error) {
		if maxS {
			return plainText(FormatVNMPlain(MaxSupplySat)), nil
		}
		return plainText(FormatVNMPlain(s.cfg.Index.Supply())), nil
	}
}

func (s *Server) apiBlocks(r *http.Request) (any, error) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	from := int64(-1)
	if f := q.Get("from"); f != "" {
		v, err := strconv.ParseInt(f, 10, 64)
		if err != nil || v < 0 {
			return nil, errBadRequest("from must be a height")
		}
		from = v
	}
	out := []any{}
	for _, m := range s.cfg.Index.Recent(limit, from) {
		out = append(out, blockSummary(m))
	}
	return out, nil
}

func (s *Server) apiBlock(r *http.Request) (any, error) {
	return s.blockView(r.Context(), r.PathValue("id"))
}

func (s *Server) apiTx(r *http.Request) (any, error) { return s.txView(r.Context(), r.PathValue("id")) }

func (s *Server) apiAddress(r *http.Request) (any, error) {
	return s.addressView(r, r.PathValue("addr"))
}

func (s *Server) apiAlgos(r *http.Request) (any, error) {
	return s.algoRows(s.live.Get(r.Context())), nil
}

func (s *Server) apiParents(r *http.Request) (any, error) {
	v, err := s.parents(r.Context(), 100)
	if err != nil {
		return nil, err
	}
	tags := []any{}
	for _, t := range v.Tags {
		es := t.Entries
		if es == nil {
			es = []RegistryEntry{}
		}
		tags = append(tags, map[string]any{"tag": t.Tag, "entries": t.Count, "alerts": t.Alerts, "deep": t.Deep, "recent": es})
	}
	return map[string]any{"chains": tags, "alerts": v.Alerts, "deepalerts": v.Deep}, nil
}

func (s *Server) apiNetwork(r *http.Request) (any, error) {
	v := s.network(r.Context())
	rich := v.Rich
	if rich == nil {
		rich = []richRow{}
	}
	return map[string]any{"connections": v.Live.Connections, "in": v.Live.ConnIn, "out": v.Live.ConnOut,
		"subversion": v.Live.SubVersion, "peers": v.Peers, "mempool": map[string]any{"size": v.Live.MempoolSize,
			"bytes": v.Live.MempoolBytes, "txs": v.Mempool}, "richlist": rich, "sync": v.Sync}, nil
}

func (s *Server) apiSearch(r *http.Request) (any, error) {
	return s.search(r.Context(), r.URL.Query().Get("q"))
}
