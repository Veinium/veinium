package explorer

// Light-wallet API (webwallet/): unspent outputs per address with a mempool overlay, a batched address sync, the
// recommended fee rate and transaction broadcast. Everything here is public chain data; signed transactions are
// relayed to the node as they are. GET endpoints keep the explorer's open CORS policy; POST endpoints accept
// only same-origin requests and the origins listed in Config.AllowedOrigins.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// CoinbaseMaturity is the number of confirmations a coinbase output needs before it can be spent (SPEC §6,
	// every network).
	CoinbaseMaturity = 100
	// MaxTxBytes is the largest transaction the node relays (node/mempool MaxStandardTxSize).
	MaxTxBytes = 100_000
	// MaxSyncAddresses bounds one /api/wallet/sync request.
	MaxSyncAddresses = 200
	// maxUTXOs bounds the outputs listed per address.
	maxUTXOs = 2000
	// syncHistory is the number of history entries returned per address by /api/wallet/sync.
	syncHistory = 50
	// mempool overlay bounds
	mempoolScan      = 5000 // transactions considered
	mempoolFetchStep = 500  // new transactions fetched per refresh
	mempoolTTL       = 3 * time.Second
	defaultConfTgt   = 6
)

// ---- mempool overlay

type memOut struct {
	txid  string
	n     uint32
	value int64
	time  int64
}

type memSnapshot struct {
	spent map[outPoint]string   // confirmed or mempool outpoint -> spending mempool txid
	outs  map[string][]memOut   // address -> outputs created by mempool transactions
	txs   map[string]*RPCTx     // txid -> transaction
	ins   map[string][]memSpent // address -> its outputs spent by mempool transactions (value known)
	at    time.Time
}

type memSpent struct {
	txid  string // spending tx
	prev  outPoint
	value int64
}

type mempoolOverlay struct {
	rpc   Caller
	ix    *Index
	mu    sync.Mutex
	cache map[string]*RPCTx
	added map[string]int64
	snap  *memSnapshot
	busy  chan struct{} // single refresh at a time
}

func newMempoolOverlay(rpc Caller, ix *Index) *mempoolOverlay {
	return &mempoolOverlay{rpc: rpc, ix: ix, cache: map[string]*RPCTx{}, added: map[string]int64{}, busy: make(chan struct{}, 1)}
}

// invalidate forces the next get to refresh (after a broadcast).
func (m *mempoolOverlay) invalidate() {
	m.mu.Lock()
	if m.snap != nil {
		m.snap.at = time.Time{}
	}
	m.mu.Unlock()
}

// get returns a snapshot no older than mempoolTTL (or the previous one if the node is unreachable).
func (m *mempoolOverlay) get(ctx context.Context) *memSnapshot {
	m.mu.Lock()
	s := m.snap
	m.mu.Unlock()
	if s != nil && time.Since(s.at) < mempoolTTL {
		return s
	}
	select {
	case m.busy <- struct{}{}:
		defer func() { <-m.busy }()
	case <-ctx.Done():
		if s != nil {
			return s
		}
		return emptySnapshot()
	}
	m.mu.Lock()
	s = m.snap
	m.mu.Unlock()
	if s != nil && time.Since(s.at) < mempoolTTL { // refreshed while we waited
		return s
	}
	ns, err := m.refresh(ctx)
	if err != nil {
		if s != nil {
			return s
		}
		return emptySnapshot()
	}
	m.mu.Lock()
	m.snap = ns
	m.mu.Unlock()
	return ns
}

func emptySnapshot() *memSnapshot {
	return &memSnapshot{spent: map[outPoint]string{}, outs: map[string][]memOut{}, txs: map[string]*RPCTx{}, ins: map[string][]memSpent{}}
}

func (m *mempoolOverlay) refresh(ctx context.Context) (*memSnapshot, error) {
	var ids []string
	if err := m.rpc.Call(ctx, "getrawmempool", []any{false}, &ids); err != nil {
		return nil, err
	}
	sort.Strings(ids)
	if len(ids) > mempoolScan {
		ids = ids[:mempoolScan]
	}
	live := make(map[string]bool, len(ids))
	fetched := 0
	now := time.Now().Unix()
	for _, id := range ids {
		live[id] = true
		m.mu.Lock()
		_, have := m.cache[id]
		m.mu.Unlock()
		if have || fetched >= mempoolFetchStep {
			continue
		}
		fetched++
		var t RPCTx
		if err := m.rpc.Call(ctx, "getrawtransaction", []any{id, 1}, &t); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue // left the mempool meanwhile
		}
		m.mu.Lock()
		m.cache[id] = &t
		m.added[id] = now
		m.mu.Unlock()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for id := range m.cache {
		if !live[id] {
			delete(m.cache, id)
			delete(m.added, id)
		}
	}
	s := emptySnapshot()
	s.at = time.Now()
	for id, t := range m.cache {
		s.txs[id] = t
	}
	for id, t := range s.txs {
		for _, in := range t.Vin {
			if pid, ok := parseHash(in.TxID); ok {
				s.spent[outPoint{pid, in.Vout}] = id
			}
		}
	}
	for id, t := range s.txs {
		for _, o := range t.Vout {
			if a := o.ScriptPubKey.Address; a != "" {
				s.outs[a] = append(s.outs[a], memOut{txid: id, n: o.N, value: Sat(o.Value), time: m.added[id]})
			}
		}

		for _, in := range t.Vin {
			pid, ok := parseHash(in.TxID)
			if !ok {
				continue
			}
			op := outPoint{pid, in.Vout}
			if addr, val, ok := m.ix.LookupUTXO(in.TxID, in.Vout); ok && addr != "" {
				s.ins[addr] = append(s.ins[addr], memSpent{txid: id, prev: op, value: val})
			} else if p := s.txs[in.TxID]; p != nil && int(in.Vout) < len(p.Vout) {
				if a := p.Vout[in.Vout].ScriptPubKey.Address; a != "" {
					s.ins[a] = append(s.ins[a], memSpent{txid: id, prev: op, value: Sat(p.Vout[in.Vout].Value)})
				}
			}
		}
	}
	return s, nil
}

// ---- views

// UTXOView is one unspent output of /api/address/{addr}/utxo.
type UTXOView struct {
	TxID          string `json:"txid"`
	Vout          uint32 `json:"vout"`
	Value         int64  `json:"value"` // satoshis
	ValueVNM      string `json:"value_vnm"`
	Height        int64  `json:"height"` // -1 while in the mempool
	Confirmations int64  `json:"confirmations"`
	Coinbase      bool   `json:"coinbase"`
	Mature        bool   `json:"mature"` // coinbase outputs need CoinbaseMaturity confirmations
}

// PendingSpend is a confirmed output of the address spent by a mempool transaction.
type PendingSpend struct {
	TxID     string `json:"txid"` // spending transaction
	PrevTxID string `json:"prev_txid"`
	PrevVout uint32 `json:"prev_vout"`
	Value    int64  `json:"value"`
}

// AddrUTXOView is the response of /api/address/{addr}/utxo.
type AddrUTXOView struct {
	Address       string         `json:"address"`
	Tip           int64          `json:"tip"`
	UTXOs         []UTXOView     `json:"utxos"`
	Truncated     bool           `json:"truncated"`
	Confirmed     int64          `json:"confirmed"`  // spendable now: confirmed, mature, not spent in the mempool
	Immature      int64          `json:"immature"`   // young coinbase outputs
	PendingIn     int64          `json:"pending_in"` // created by mempool transactions
	PendingOut    int64          `json:"pending_out"`
	PendingSpends []PendingSpend `json:"pending_spends"`
}

func (s *Server) addrUTXOs(ctx context.Context, addr string, snap *memSnapshot) *AddrUTXOView {
	tip := s.cfg.Index.Height()
	v := &AddrUTXOView{Address: addr, Tip: tip, UTXOs: []UTXOView{}, PendingSpends: []PendingSpend{}}
	es, total := s.cfg.Index.UTXOs(addr, maxUTXOs)
	v.Truncated = total > len(es)
	for _, e := range es {
		pid, _ := parseHash(e.TxID)
		if _, spent := snap.spent[outPoint{pid, e.N}]; spent {
			continue
		}
		conf := tip - e.Height + 1
		u := UTXOView{TxID: e.TxID, Vout: e.N, Value: e.Value, ValueVNM: FormatVNM(e.Value), Height: e.Height, Confirmations: conf,
			Coinbase: e.Coinbase, Mature: !e.Coinbase || conf >= CoinbaseMaturity}
		if u.Mature {
			v.Confirmed += e.Value
		} else {
			v.Immature += e.Value
		}
		v.UTXOs = append(v.UTXOs, u)
	}
	for _, o := range snap.outs[addr] {
		id, _ := parseHash(o.txid)
		if _, spent := snap.spent[outPoint{id, o.n}]; spent {
			continue
		}
		v.PendingIn += o.value
		if len(v.UTXOs) < maxUTXOs {
			v.UTXOs = append(v.UTXOs, UTXOView{TxID: o.txid, Vout: o.n, Value: o.value, ValueVNM: FormatVNM(o.value), Height: -1, Mature: true})
		}
	}
	for _, sp := range snap.ins[addr] {
		v.PendingOut += sp.value
		v.PendingSpends = append(v.PendingSpends, PendingSpend{TxID: sp.txid, PrevTxID: hex.EncodeToString(sp.prev.id[:]), PrevVout: sp.prev.n, Value: sp.value})
	}
	sort.Slice(v.PendingSpends, func(i, j int) bool { return v.PendingSpends[i].TxID < v.PendingSpends[j].TxID })
	return v
}

// SyncHist is one history row of /api/wallet/sync (height -1 = mempool).
type SyncHist struct {
	TxID   string `json:"txid"`
	Height int64  `json:"height"`
	Time   int64  `json:"time"`
	Delta  int64  `json:"delta"` // satoshis, net effect on this address
}

// SyncAddr is the state of one address in /api/wallet/sync.
type SyncAddr struct {
	*AddrUTXOView
	TxCount  int        `json:"txcount"` // confirmed transactions touching the address (0 + no pending = unused)
	Received int64      `json:"received"`
	History  []SyncHist `json:"history"` // mempool first, then newest confirmed
	Used     bool       `json:"used"`
}

func (s *Server) syncAddr(ctx context.Context, addr string, snap *memSnapshot) SyncAddr {
	sa := SyncAddr{AddrUTXOView: s.addrUTXOs(ctx, addr, snap), History: []SyncHist{}}
	pend := map[string]int64{}
	var order []string
	add := func(id string, d int64) {
		if _, ok := pend[id]; !ok {
			order = append(order, id)
		}
		pend[id] += d
	}
	for _, o := range snap.outs[addr] {
		add(o.txid, o.value)
	}
	for _, sp := range snap.ins[addr] {
		add(sp.txid, -sp.value)
	}
	sort.Strings(order)
	for _, id := range order {
		sa.History = append(sa.History, SyncHist{TxID: id, Height: -1, Delta: pend[id]})
	}
	st, total, ok := s.cfg.Index.Address(addr, 0, syncHistory)
	if ok {
		sa.TxCount, sa.Received = total, st.Received
		for _, e := range st.Hist {
			h := SyncHist{TxID: hex.EncodeToString(e.TxID[:]), Height: e.Height, Delta: e.Delta}
			if m, ok := s.cfg.Index.Meta(e.Height); ok {
				h.Time = m.Time
			}
			sa.History = append(sa.History, h)
		}
	}
	sa.Used = sa.TxCount > 0 || len(order) > 0
	return sa
}

// ---- handlers

func (s *Server) apiAddressUTXO(r *http.Request) (any, error) {
	addr := strings.TrimSpace(r.PathValue("addr"))
	if _, ok := DecodeAddress(addr); !ok {
		return nil, errBadRequest("invalid Veinium address")
	}
	return noStore{s.addrUTXOs(r.Context(), addr, s.mem.get(r.Context()))}, nil
}

type syncReq struct {
	Addresses []string `json:"addresses"`
}

func (s *Server) apiWalletSync(w http.ResponseWriter, r *http.Request) (any, error) {
	var req syncReq
	if err := decodeJSONBody(w, r, 64<<10, &req); err != nil {
		return nil, err
	}
	if len(req.Addresses) == 0 || len(req.Addresses) > MaxSyncAddresses {
		return nil, errBadRequest("send between 1 and 200 addresses")
	}
	// one token per started block of 50 addresses (the wrapper already took one)
	if extra := (len(req.Addresses) - 1) / 50; extra > 0 && !s.apiLim.allowN(s.clientIP(r), extra) {
		return nil, &httpErr{http.StatusTooManyRequests, "rate limit exceeded"}
	}
	seen := map[string]bool{}
	for _, a := range req.Addresses {
		if _, ok := DecodeAddress(a); !ok {
			return nil, errBadRequest("invalid address: " + truncate(a, 40))
		}
		if seen[a] {
			return nil, errBadRequest("duplicated address: " + a)
		}
		seen[a] = true
	}
	snap := s.mem.get(r.Context())
	out := make([]SyncAddr, 0, len(req.Addresses))
	for _, a := range req.Addresses {
		out = append(out, s.syncAddr(r.Context(), a, snap))
	}
	sync := s.syncStatus()
	return map[string]any{"tip": s.cfg.Index.Height(), "synced": sync.Synced, "maturity": CoinbaseMaturity, "addresses": out}, nil
}

// FeeView is the response of /api/fee.
type FeeView struct {
	FeeRate  int64  `json:"feerate"`  // recommended, satoshis per 1000 bytes
	MinRelay int64  `json:"minrelay"` // node minimum, satoshis per 1000 bytes
	Unit     string `json:"unit"`
	Source   string `json:"source"` // estimatesmartfee | relayfee | default
	Blocks   int    `json:"blocks"`
	FeeVNMkB string `json:"feerate_vnm_per_kb"`
}

func (s *Server) apiFee(r *http.Request) (any, error) {
	s.feeMu.Lock()
	if s.fee != nil && time.Since(s.feeAt) < 15*time.Second {
		v := *s.fee
		s.feeMu.Unlock()
		return v, nil
	}
	s.feeMu.Unlock()
	v := FeeView{FeeRate: 1000, MinRelay: 1000, Unit: "sat/kB", Source: "default", Blocks: defaultConfTgt}
	var ni struct {
		RelayFee float64 `json:"relayfee"`
	}
	if err := s.cfg.RPC.Call(r.Context(), "getnetworkinfo", nil, &ni); err == nil && ni.RelayFee > 0 {
		v.MinRelay, v.FeeRate, v.Source = Sat(ni.RelayFee), Sat(ni.RelayFee), "relayfee"
	}
	var est struct {
		FeeRate float64 `json:"feerate"`
	}
	if err := s.cfg.RPC.Call(r.Context(), "estimatesmartfee", []any{defaultConfTgt}, &est); err == nil && est.FeeRate > 0 {
		v.FeeRate, v.Source = max(Sat(est.FeeRate), v.MinRelay), "estimatesmartfee"
	} else if err != nil && v.Source == "default" {
		var re *RPCError
		if !errors.As(err, &re) {
			return nil, errNode(err)
		}
	}
	v.FeeVNMkB = FormatVNMPlain(v.FeeRate)
	s.feeMu.Lock()
	s.fee, s.feeAt = &v, time.Now()
	s.feeMu.Unlock()
	return v, nil
}

type broadcastReq struct {
	Hex string `json:"hex"`
}

func (s *Server) apiBroadcast(w http.ResponseWriter, r *http.Request) (any, error) {
	if !s.txLim.allow(s.clientIP(r)) {
		w.Header().Set("Retry-After", "5")
		return nil, &httpErr{http.StatusTooManyRequests, "too many broadcasts, retry in a few seconds"}
	}
	limit := int64(2*MaxTxBytes + 256)
	var hx string
	if ct := r.Header.Get("Content-Type"); strings.HasPrefix(ct, "application/json") {
		var req broadcastReq
		if err := decodeJSONBody(w, r, limit, &req); err != nil {
			return nil, err
		}
		hx = req.Hex
	} else {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			return nil, &httpErr{http.StatusRequestEntityTooLarge, "transaction too large"}
		}
		hx = string(b)
	}
	hx = strings.ToLower(strings.TrimSpace(hx))
	switch {
	case hx == "":
		return nil, errBadRequest("send the signed transaction as hex")
	case len(hx) > 2*MaxTxBytes:
		return nil, &httpErr{http.StatusRequestEntityTooLarge, "transaction too large (max 100000 bytes)"}
	case len(hx)%2 != 0 || len(hx) < 120:
		return nil, errBadRequest("not a raw transaction (hex length)")
	}
	if _, err := hex.DecodeString(hx); err != nil {
		return nil, errBadRequest("not a raw transaction (hex characters only)")
	}
	var txid string
	if err := s.cfg.RPC.Call(r.Context(), "sendrawtransaction", []any{hx}, &txid); err != nil {
		var re *RPCError
		if errors.As(err, &re) {
			return nil, &httpErr{http.StatusUnprocessableEntity, "rejected by the node: " + rejectHint(re)}
		}
		return nil, errNode(err)
	}
	s.mem.invalidate()
	if s.cfg.Log != nil {
		s.cfg.Log.Printf("broadcast %s (%d bytes)", txid, len(hx)/2)
	}
	return map[string]string{"txid": txid}, nil
}

// rejectHint turns the node's reject reason into an actionable message.
func rejectHint(re *RPCError) string {
	m := re.Message
	l := strings.ToLower(m)
	switch {
	case strings.Contains(l, "missingorspent") || strings.Contains(l, "missing"):
		return m + " (coins already spent or unknown: refresh the wallet and try again)"
	case strings.Contains(l, "already in block chain"):
		return m + " (this transaction is already confirmed)"
	case strings.Contains(l, "fee"):
		return m + " (raise the fee)"
	case strings.Contains(l, "dust"):
		return m + " (an output is below the dust limit of 0.00000546 VNM)"
	case strings.Contains(l, "immature") || strings.Contains(l, "maturity"):
		return m + " (mined coins need 100 confirmations before they can be spent)"
	}
	return m
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") && !strings.HasPrefix(ct, "text/plain") {
		return &httpErr{http.StatusUnsupportedMediaType, "send JSON (Content-Type: application/json)"}
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return &httpErr{http.StatusRequestEntityTooLarge, "request too large"}
		}
		return errBadRequest("invalid JSON body")
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// ---- POST middleware: origin policy, rate limit, no caching

// originAllowed: no Origin header (non-browser clients), same origin (Origin host == Host), or listed.
func (s *Server) originAllowed(r *http.Request) (origin string, ok bool) {
	origin = r.Header.Get("Origin")
	if origin == "" {
		return "", true
	}
	for _, o := range s.cfg.AllowedOrigins {
		if strings.EqualFold(strings.TrimRight(o, "/"), origin) {
			return origin, true
		}
	}
	if u, err := url.Parse(origin); err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host) {
		return "", true // same origin: no CORS header needed
	}
	return origin, false
}

func (s *Server) post(fn func(http.ResponseWriter, *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Vary", "Origin")
		origin, ok := s.originAllowed(r)
		if !ok {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
		if !s.apiLim.allow(s.clientIP(r)) {
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), s.cfg.RPCTimeout)
		defer cancel()
		v, err := fn(w, r.WithContext(ctx))
		if err != nil {
			code, msg := errCode(err)
			if code >= 500 && s.cfg.Log != nil {
				s.cfg.Log.Printf("%s %s: %v", r.Method, r.URL.Path, err)
			}
			writeJSON(w, code, map[string]string{"error": msg})
			return
		}
		writeJSON(w, http.StatusOK, v)
	}
}

// preflight answers CORS preflight requests of the POST endpoints for allowed origins only.
func (s *Server) preflight(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Origin")
	origin, ok := s.originAllowed(r)
	if !ok || origin == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Access-Control-Allow-Methods", "POST")
	h.Set("Access-Control-Allow-Headers", "Content-Type")
	h.Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
}
