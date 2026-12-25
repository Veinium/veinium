// Command veinium-webwallet serves the Veinium web wallet (webwallet/): the installable PWA, its WebAssembly
// signing engine, and /api/<network>/... proxied to the explorer of each network (wallet endpoints only).
// Keys never leave the user's browser; this server holds no secret and stores nothing.
//
//	go run ./webwallet/build          # once per change of the wallet code: builds static/wallet.wasm
//	go build -o veinium-webwallet ./cmd/veinium-webwallet
//	veinium-webwallet -listen 127.0.0.1:8095 \
//	    -testnet http://127.0.0.1:18090 -testnet-public https://testnet-explorer.veinium.org \
//	    -mainnet http://127.0.0.1:8090  -mainnet-public https://explorer.veinium.org
//
// Behind nginx (TLS): proxy_pass http://127.0.0.1:8095; and add -hsts. Standalone it serves plain HTTP, which
// browsers only treat as a secure context (required for WebCrypto and the service worker) on localhost.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Veinium/veinium/internal/version"
	"github.com/Veinium/veinium/webwallet"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8095", "HTTP listen address")
	testnet := flag.String("testnet", "", "testnet explorer base URL for the API proxy (e.g. http://127.0.0.1:18090)")
	testnetPub := flag.String("testnet-public", "https://testnet-explorer.veinium.org", "public testnet explorer (transaction links)")
	mainnet := flag.String("mainnet", "", "mainnet explorer base URL (served from the mainnet launch time on)")
	mainnetPub := flag.String("mainnet-public", "https://explorer.veinium.org", "public mainnet explorer (transaction links)")
	regtest := flag.String("regtest", "", "regtest explorer base URL (development and tests)")
	regtestPub := flag.String("regtest-public", "", "public regtest explorer (transaction links)")
	def := flag.String("default", "", "network selected on first use (default: mainnet once launched and configured, else testnet, else regtest)")
	origins := flag.String("origins", "", "extra comma-separated origins allowed to POST through the proxy (the serving host is always allowed)")
	trustProxy := flag.Bool("trustproxy", false, "behind a reverse proxy: forward the client address it appends to X-Forwarded-For to the explorer (rate limits)")
	hsts := flag.Bool("hsts", false, "send Strict-Transport-Security and upgrade-insecure-requests (set when served over HTTPS)")
	staticDir := flag.String("static", "", "serve the PWA from this directory instead of the embedded copy (development)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("veinium-webwallet"))
		return
	}
	logger := log.New(os.Stderr, "webwallet ", log.LstdFlags)
	cfg := webwallet.Config{Networks: map[string]webwallet.Network{}, Origins: split(*origins), HSTS: *hsts, TrustProxy: *trustProxy, Log: logger}
	add := func(name, api, pub string) {
		if api == "" {
			return
		}
		u, err := url.Parse(api)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			logger.Fatalf("-%s: invalid URL %q", name, api)
		}
		cfg.Networks[name] = webwallet.Network{Explorer: u, ExplorerPublic: pub}
	}
	add("testnet", *testnet, *testnetPub)
	add("mainnet", *mainnet, *mainnetPub)
	add("regtest", *regtest, *regtestPub)
	cfg.Default = *def
	if cfg.Default == "" {
		for _, n := range []string{"testnet", "regtest", "mainnet"} {
			if _, ok := cfg.Networks[n]; ok {
				cfg.Default = n
				break
			}
		}
	}
	if *staticDir != "" {
		cfg.Static = os.DirFS(*staticDir)
	}
	h, err := webwallet.NewHandler(cfg)
	if err != nil {
		logger.Fatal(err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		logger.Fatalf("listen: %v", err)
	}
	hs := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	fmt.Fprintf(os.Stderr, "veinium-webwallet listening on http://%s/ (networks: %s, default %s)\n", ln.Addr(), names(cfg), cfg.Default)
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Printf("http: %v", err)
	}
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func names(c webwallet.Config) string {
	var out []string
	for _, n := range []string{"mainnet", "testnet", "regtest"} {
		if _, ok := c.Networks[n]; ok {
			out = append(out, n)
		}
	}
	return strings.Join(out, ", ")
}
