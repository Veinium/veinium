// Command veinium-explorer is the Veinium (VNM) block explorer: it follows a veiniumd node over JSON-RPC,
// keeps a small embedded address index and serves HTML pages plus a JSON API.
//
//	veinium-explorer -rpc http://127.0.0.1:7741/ -rpccookie %APPDATA%\Veinium\mainnet\.cookie -listen 127.0.0.1:8090
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Veinium/veinium/explorer"
	"github.com/Veinium/veinium/internal/version"
)

func defaultDataDir() string {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
			return filepath.Join(cfg, "Veinium", "explorer")
		}
	}
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, ".veinium", "explorer")
	}
	return "explorer-data"
}

func main() {
	rpcURL := flag.String("rpc", "http://127.0.0.1:7741/", "node JSON-RPC URL")
	rpcUser := flag.String("rpcuser", "", "RPC user")
	rpcPass := flag.String("rpcpassword", "", "RPC password")
	rpcCookie := flag.String("rpccookie", "", "RPC cookie file (<datadir>/.cookie) used when -rpcuser is empty")
	rpcTimeout := flag.Duration("rpctimeout", 10*time.Second, "timeout of one RPC call")
	listen := flag.String("listen", "127.0.0.1:8090", "HTTP listen address")
	dataDir := flag.String("datadir", defaultDataDir(), "index directory")
	poll := flag.Duration("poll", 2*time.Second, "tip polling interval")
	apiRate := flag.Float64("apirate", 5, "API requests per second per IP")
	apiBurst := flag.Int("apiburst", 20, "API burst per IP")
	trustProxy := flag.Bool("trustproxy", false, "use X-Forwarded-For for rate limiting (only behind a trusted reverse proxy)")
	corsOrigins := flag.String("corsorigins", "", "comma-separated browser origins allowed to POST to the wallet API cross-origin (e.g. https://wallet.veinium.org); same-origin is always allowed")
	broadcastRate := flag.Float64("broadcastrate", 0.2, "transaction broadcasts per second per IP")
	broadcastBurst := flag.Int("broadcastburst", 5, "transaction broadcast burst per IP")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("veinium-explorer"))
		return
	}

	logger := log.New(os.Stderr, "explorer ", log.LstdFlags)
	if *rpcUser == "" && *rpcPass == "" && *rpcCookie == "" {
		logger.Printf("warning: no -rpcuser/-rpcpassword nor -rpccookie given")
	}
	if *rpcUser == "" && *rpcCookie != "" {
		if _, err := os.Stat(*rpcCookie); err != nil {
			logger.Printf("warning: cookie file: %v (will retry on each call)", err)
		}
	}
	client := explorer.NewClient(*rpcURL, *rpcUser, *rpcPass, *rpcCookie, *rpcTimeout)

	ix, err := explorer.OpenIndex(*dataDir)
	if err != nil {
		logger.Fatalf("index: %v", err)
	}
	logger.Printf("index %s opened at height %d", *dataDir, ix.Height())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	syncer := &explorer.Syncer{RPC: client, Index: ix, Log: logger, Interval: *poll, Batch: 200}
	go syncer.Run(ctx)

	srv, err := explorer.NewServer(explorer.Config{RPC: client, Index: ix, Syncer: syncer, Log: logger,
		RPCTimeout: *rpcTimeout, APIRate: *apiRate, APIBurst: *apiBurst, TrustProxy: *trustProxy,
		AllowedOrigins: splitList(*corsOrigins), BroadcastRate: *broadcastRate, BroadcastBurst: *broadcastBurst})
	if err != nil {
		logger.Fatalf("server: %v", err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		logger.Fatalf("listen: %v", err)
	}
	hs := &http.Server{Handler: srv, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	fmt.Fprintf(os.Stderr, "veinium-explorer listening on http://%s/\n", ln.Addr())
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Printf("http: %v", err)
	}
	if err := ix.Close(); err != nil {
		logger.Printf("index close: %v", err)
	}
	logger.Printf("stopped")
}

// splitList splits a comma-separated flag value, dropping empty items.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
