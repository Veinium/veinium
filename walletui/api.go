package walletui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Veinium/veinium/internal/qr"
)

const (
	dustLimit      = 546 // node/wallet DustLimit
	txOverhead     = 10  // node/wallet size estimate of a P2PKH transaction
	inputSize      = 149
	outputSize     = 34
	minFee         = 1000
	miningLabel    = "CPU mining"
	minPassphrase  = 8
	maxPassphrase  = 1024
	maxLabel       = 64
	pendingTTL     = 5 * time.Minute
	mineTimeout    = 30 * time.Minute
	rpcTimeout     = 20 * time.Second
	maxScanEntries = 20000
)

func (s *Server) apiMux() *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("GET /api/state", s.handleState)
	m.HandleFunc("GET /api/overview", s.handleOverview)
	m.HandleFunc("GET /api/addresses", s.handleAddresses)
	m.HandleFunc("POST /api/addresses", s.handleNewAddress)
	m.HandleFunc("POST /api/label", s.handleSetLabel)
	m.HandleFunc("GET /api/qr", s.handleQR)
	m.HandleFunc("POST /api/validate", s.handleValidate)
	m.HandleFunc("GET /api/fee", s.handleFee)
	m.HandleFunc("GET /api/send/max", s.handleSendMax)
	m.HandleFunc("POST /api/send/prepare", s.handleSendPrepare)
	m.HandleFunc("POST /api/send/confirm", s.handleSendConfirm)
	m.HandleFunc("GET /api/transactions", s.handleTransactions)
	m.HandleFunc("GET /api/transactions/{txid}", s.handleTransaction)
	m.HandleFunc("POST /api/security/encrypt", s.handleEncrypt)
	m.HandleFunc("POST /api/security/unlock", s.handleUnlock)
	m.HandleFunc("POST /api/security/lock", s.handleLock)
	m.HandleFunc("POST /api/security/change", s.handleChangePass)
	m.HandleFunc("POST /api/security/backup", s.handleBackup)
	m.HandleFunc("POST /api/security/browse", s.handleBrowse)
	m.HandleFunc("GET /api/mining", s.handleMining)
	m.HandleFunc("POST /api/mining/generate", s.handleGenerate)
	m.HandleFunc("POST /api/node/start", s.handleNodeStart)
	m.HandleFunc("POST /api/prefs", s.handlePrefs)
	m.HandleFunc("POST /api/quit", s.handleQuit)
	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		jsonErr(w, http.StatusNotFound, "not_found", "unknown API endpoint")
	})
	return m
}

func (s *Server) rpc(ctx context.Context, method string, out any, params ...any) error {
	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	return s.cfg.RPC.Call(ctx, method, params, out)
}

// ---- generic JSON accessors (RPC results decoded with UseNumber)

func num(v any) int64 {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		f, _ := x.Float64()
		return int64(f)
	case float64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
	}
	return 0
}

func fnum(v any) float64 {
	switch x := v.(type) {
	case json.Number:
		f, _ := x.Float64()
		return f
	case float64:
		return x
	}
	return 0
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func boolean(v any) bool {
	b, _ := v.(bool)
	return b
}

// ---- state / overview

type walletState struct {
	Enabled       bool   `json:"enabled"`
	Balance       string `json:"balance"`
	Unconfirmed   string `json:"unconfirmed"`
	Immature      string `json:"immature"`
	Total         string `json:"total"`
	TxCount       int64  `json:"txcount"`
	KeypoolSize   int64  `json:"keypoolsize"`
	Encrypted     bool   `json:"encrypted"`
	Locked        bool   `json:"locked"`
	UnlockedUntil int64  `json:"unlocked_until,omitempty"`
	PayTxFee      string `json:"paytxfee"`
	Error         string `json:"error,omitempty"`
}

type chainState struct {
	Blocks    int64   `json:"blocks"`
	Headers   int64   `json:"headers"`
	Target    int64   `json:"target"`
	Progress  float64 `json:"progress"`
	IBD       bool    `json:"ibd"`
	TipTime   int64   `json:"tiptime"`
	BestHash  string  `json:"bestblockhash"`
	LastFinal int64   `json:"lastfinal"`
	Pruned    bool    `json:"pruned"`
}

type stateResp struct {
	Network     string      `json:"network"`
	Configured  string      `json:"configured"`
	Version     string      `json:"version"`
	DataDir     string      `json:"datadir"`
	NodeUp      bool        `json:"node_up"`
	NodeError   string      `json:"node_error,omitempty"`
	Managed     *NodeStatus `json:"managed,omitempty"`
	CanRunNode  bool        `json:"can_run_node"`
	RunNodePref bool        `json:"run_node_pref"`
	Chain       *chainState `json:"chain,omitempty"`
	PeersIn     int64       `json:"peers_in"`
	PeersOut    int64       `json:"peers_out"`
	Subversion  string      `json:"subversion,omitempty"`
	Wallet      walletState `json:"wallet"`
	CanMine     bool        `json:"can_mine"`
	Job         *MineJob    `json:"job,omitempty"`
	SaveDialog  bool        `json:"save_dialog"`
	ServerTime  int64       `json:"server_time"`
	MempoolSize int64       `json:"mempool,omitempty"`
}

func errCode(err error) string {
	switch {
	case errors.Is(err, ErrNodeDown):
		return "node_down"
	case errors.Is(err, ErrAuth):
		return "node_auth"
	}
	var re *RPCError
	if errors.As(err, &re) {
		return rpcErrName(re.Code)
	}
	return "internal"
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st := stateResp{Network: s.cfg.Network, Configured: s.cfg.Network, Version: s.cfg.Version, DataDir: s.cfg.DataDir,
		SaveDialog: saveDialogSupported, ServerTime: time.Now().Unix()}
	if s.cfg.Node != nil {
		ns := s.cfg.Node.Status()
		st.Managed = &ns
		st.CanRunNode = ns.Available
	}
	s.mu.Lock()
	st.RunNodePref = s.cfg.RunNodePref
	if s.job != nil {
		j := *s.job
		st.Job = &j
	}
	s.mu.Unlock()
	var bci map[string]any
	if err := s.rpc(ctx, "getblockchaininfo", &bci); err != nil {
		st.NodeError = errCode(err)
		writeJSON(w, http.StatusOK, st)
		return
	}
	st.NodeUp = true
	if c := str(bci["chain"]); c != "" {
		st.Network = c
	}
	st.CanMine = st.Network != "mainnet"
	cs := &chainState{Blocks: num(bci["blocks"]), Headers: num(bci["headers"]), IBD: boolean(bci["initialblockdownload"]),
		TipTime: num(bci["time"]), BestHash: str(bci["bestblockhash"]), Pruned: boolean(bci["pruned"])}
	if lf, ok := bci["lastfinal"].(map[string]any); ok {
		cs.LastFinal = num(lf["height"])
	}
	cs.Target = max(cs.Blocks, cs.Headers)
	var peers []map[string]any
	if s.rpc(ctx, "getpeerinfo", &peers) == nil {
		for _, p := range peers {
			cs.Target = max(cs.Target, num(p["synced_headers"]), num(p["startingheight"]))
			if boolean(p["inbound"]) {
				st.PeersIn++
			} else {
				st.PeersOut++
			}
		}
	}
	cs.Progress = 1
	if cs.Target > 0 {
		cs.Progress = float64(cs.Blocks) / float64(cs.Target)
	}
	st.Chain = cs
	var ni map[string]any
	if s.rpc(ctx, "getnetworkinfo", &ni) == nil {
		st.Subversion = str(ni["subversion"])
	}
	var mi map[string]any
	if s.rpc(ctx, "getmempoolinfo", &mi) == nil {
		st.MempoolSize = num(mi["size"])
	}
	st.Wallet = s.walletState(ctx)
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) walletState(ctx context.Context) walletState {
	var wi map[string]any
	if err := s.rpc(ctx, "getwalletinfo", &wi); err != nil {
		return walletState{Error: errCode(err)}
	}
	bal, unc, imm := numToSat(wi["balance"]), numToSat(wi["unconfirmed_balance"]), numToSat(wi["immature_balance"])
	ws := walletState{Enabled: true, Balance: FormatSat(bal), Unconfirmed: FormatSat(unc), Immature: FormatSat(imm),
		Total: FormatSat(bal + unc + imm), TxCount: num(wi["txcount"]), KeypoolSize: num(wi["keypoolsize"]),
		Encrypted: boolean(wi["encrypted"]), PayTxFee: FormatSat(numToSat(wi["paytxfee"]))}
	if ws.Encrypted {
		ws.UnlockedUntil = num(wi["unlocked_until"])
		ws.Locked = ws.UnlockedUntil <= time.Now().Unix()
	}
	return ws
}

type algoInfo struct {
	Name          string  `json:"name"`
	Difficulty    float64 `json:"difficulty"`
	Reward        string  `json:"reward"`
	Family        string  `json:"family"`
	Direct        bool    `json:"direct"`
	NetworkHashPS float64 `json:"networkhashps"`
}

func algoList(mi map[string]any) []algoInfo {
	out := []algoInfo{}
	algos, _ := mi["algos"].(map[string]any)
	for _, name := range []string{"sha256d", "scrypt", "kawpow"} {
		a, ok := algos[name].(map[string]any)
		if !ok {
			continue
		}
		out = append(out, algoInfo{Name: name, Difficulty: fnum(a["difficulty"]), Reward: FormatSat(numToSat(a["reward"])),
			Family: str(a["family"]), Direct: boolean(a["direct"]), NetworkHashPS: fnum(a["networkhashps"])})
	}
	for name, v := range algos { // algos added later
		if name == "sha256d" || name == "scrypt" || name == "kawpow" {
			continue
		}
		if a, ok := v.(map[string]any); ok {
			out = append(out, algoInfo{Name: name, Difficulty: fnum(a["difficulty"]), Reward: FormatSat(numToSat(a["reward"])),
				Family: str(a["family"]), Direct: boolean(a["direct"]), NetworkHashPS: fnum(a["networkhashps"])})
		}
	}
	return out
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var mi map[string]any
	if err := s.rpc(ctx, "getmininginfo", &mi); err != nil {
		s.fail(w, err)
		return
	}
	res := map[string]any{"algos": algoList(mi), "chainid": num(mi["chainid"])}
	var raw []map[string]any
	if err := s.rpc(ctx, "listtransactions", &raw, "*", 8, 0); err == nil {
		items := make([]txItem, 0, len(raw))
		for i := len(raw) - 1; i >= 0; i-- {
			items = append(items, normTx(raw[i]))
		}
		res["recent"] = items
	} else {
		res["recent"] = []txItem{}
		res["wallet_error"] = errCode(err)
	}
	writeJSON(w, http.StatusOK, res)
}

// ---- addresses / receive

type addrItem struct {
	Address  string `json:"address"`
	Label    string `json:"label"`
	Balance  string `json:"balance"`
	Received string `json:"received"`
	TxCount  int    `json:"txcount"`
	Created  int64  `json:"created,omitempty"`
}

func (s *Server) handleAddresses(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	labels := map[string]string{}
	var ls []string
	if err := s.rpc(ctx, "listlabels", &ls); err != nil {
		s.fail(w, err)
		return
	}
	for _, l := range ls {
		var m map[string]any
		if s.rpc(ctx, "getaddressesbylabel", &m, l) == nil {
			for a := range m {
				labels[a] = l
			}
		}
	}
	cands := map[string]*addrItem{}
	add := func(a string) *addrItem {
		it := cands[a]
		if it == nil {
			it = &addrItem{Address: a, Label: labels[a]}
			cands[a] = it
		}
		return it
	}
	for a := range labels {
		add(a)
	}
	for a, t := range s.book().all() {
		add(a).Created = t
	}
	received := map[string]int64{}
	var txs []map[string]any
	if s.rpc(ctx, "listtransactions", &txs, "*", 2000, 0) == nil {
		for _, t := range txs {
			c := str(t["category"])
			if c == "send" {
				continue
			}
			a := str(t["address"])
			received[a] += numToSat(t["amount"])
			add(a).TxCount++
		}
	}
	balance := map[string]int64{}
	var utxos []map[string]any
	if s.rpc(ctx, "listunspent", &utxos, 0) == nil {
		for _, u := range utxos {
			balance[str(u["address"])] += numToSat(u["amount"])
		}
	}
	// Keep only our receiving addresses (drops change addresses that only appear in listunspent).
	out := []addrItem{}
	checked := 0
	for a, it := range cands {
		if a == "" {
			continue
		}
		if it.Label == "" && it.Created == 0 && it.TxCount == 0 {
			if checked >= 500 {
				continue
			}
			checked++
		}
		var v map[string]any
		if s.rpc(ctx, "validateaddress", &v, a) != nil || !boolean(v["ismine"]) || boolean(v["ischange"]) {
			continue
		}
		it.Balance = FormatSat(balance[a])
		it.Received = FormatSat(received[a])
		out = append(out, *it)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Created != out[j].Created {
			return out[i].Created > out[j].Created
		}
		if (out[i].Label == "") != (out[j].Label == "") {
			return out[i].Label != ""
		}
		return out[i].Address < out[j].Address
	})
	writeJSON(w, http.StatusOK, map[string]any{"addresses": out})
}

func cleanLabel(l string) (string, error) {
	l = strings.TrimSpace(l)
	if len([]rune(l)) > maxLabel {
		return "", invalid("label_too_long", fmt.Sprintf("labels are limited to %d characters", maxLabel))
	}
	for _, r := range l {
		if r < 0x20 || r == 0x7f {
			return "", invalid("bad_label", "labels cannot contain control characters")
		}
	}
	return l, nil
}

func (s *Server) handleNewAddress(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Label string `json:"label"`
	}
	if err := decodeBody(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	label, err := cleanLabel(req.Label)
	if err != nil {
		s.fail(w, err)
		return
	}
	var addr string
	if err := s.rpc(r.Context(), "getnewaddress", &addr, label); err != nil {
		s.fail(w, err)
		return
	}
	s.book().add(addr)
	writeJSON(w, http.StatusOK, map[string]any{"address": addr, "label": label})
}

func (s *Server) handleSetLabel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address string `json:"address"`
		Label   string `json:"label"`
	}
	if err := decodeBody(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	label, err := cleanLabel(req.Label)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !plausibleAddress(req.Address) {
		s.fail(w, invalid("invalid_address", "invalid address"))
		return
	}
	if err := s.rpc(r.Context(), "setlabel", nil, req.Address, label); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// plausibleAddress: base58 characters and a P2PKH-like length (the node does the real check).
func plausibleAddress(a string) bool {
	if len(a) < 26 || len(a) > 40 {
		return false
	}
	for _, c := range a {
		if !strings.ContainsRune("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", c) {
			return false
		}
	}
	return true
}

// PaymentURI builds a BIP21-style "veinium:" URI.
func PaymentURI(addr string, sat int64, label string) string {
	u := "veinium:" + addr
	q := url.Values{}
	if sat > 0 {
		q.Set("amount", strings.TrimRight(strings.TrimRight(FormatSat(sat), "0"), "."))
	}
	if label != "" {
		q.Set("label", label)
	}
	if len(q) > 0 {
		u += "?" + strings.ReplaceAll(q.Encode(), "+", "%20")
	}
	return u
}

func (s *Server) handleQR(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	addr := q.Get("address")
	if !plausibleAddress(addr) {
		s.fail(w, invalid("invalid_address", "invalid address"))
		return
	}
	var sat int64
	if a := q.Get("amount"); a != "" {
		v, err := ParseAmount(a)
		if err != nil {
			s.fail(w, invalid("invalid_amount", err.Error()))
			return
		}
		sat = v
	}
	label, err := cleanLabel(q.Get("label"))
	if err != nil {
		s.fail(w, err)
		return
	}
	uri := PaymentURI(addr, sat, label)
	code, err := qr.Encode([]byte(uri))
	if err != nil {
		uri = PaymentURI(addr, sat, "") // too long with the label: drop it
		if code, err = qr.Encode([]byte(uri)); err != nil {
			s.fail(w, invalid("qr_too_long", "cannot encode this request as a QR code"))
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"uri": uri, "svg": code.SVGColors("#0b1230", "#f6f1e4")})
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address string `json:"address"`
	}
	if err := decodeBody(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	a := strings.TrimSpace(req.Address)
	if a == "" || len(a) > 128 {
		writeJSON(w, http.StatusOK, map[string]any{"isvalid": false})
		return
	}
	var v map[string]any
	if err := s.rpc(r.Context(), "validateaddress", &v, a); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"isvalid": boolean(v["isvalid"]), "ismine": boolean(v["ismine"]),
		"label": str(v["label"]), "address": a})
}

// ---- fees / send

// walletFee mirrors node/wallet's fee rule: feerate (sat/kB) times the estimated size, at least 1000 sat.
func walletFee(rate int64, nIn, nOut int) int64 {
	f := rate * int64(txOverhead+nIn*inputSize+nOut*outputSize) / 1000
	return max(f, minFee)
}

type coins struct {
	values  []int64 // spendable confirmed outputs, largest first, then pending own change
	total   int64
	feeRate int64 // sat/kB used by sendtoaddress
	locked  bool
}

func (s *Server) spendable(ctx context.Context) (*coins, error) {
	var wi map[string]any
	if err := s.rpc(ctx, "getwalletinfo", &wi); err != nil {
		return nil, err
	}
	var utxos []map[string]any
	if err := s.rpc(ctx, "listunspent", &utxos, 1); err != nil {
		return nil, err
	}
	c := &coins{feeRate: numToSat(wi["paytxfee"])}
	if c.feeRate <= 0 {
		c.feeRate = 2000
	}
	if boolean(wi["encrypted"]) {
		c.locked = num(wi["unlocked_until"]) <= time.Now().Unix()
	}
	for _, u := range utxos {
		if v, ok := u["spendable"].(bool); ok && !v {
			continue
		}
		c.values = append(c.values, numToSat(u["amount"]))
	}
	sort.Slice(c.values, func(i, j int) bool { return c.values[i] > c.values[j] })
	if pend := numToSat(wi["unconfirmed_balance"]); pend > 0 {
		c.values = append(c.values, pend) // trusted change, spent after the confirmed coins
	}
	for _, v := range c.values {
		c.total += v
	}
	return c, nil
}

// estimate reproduces the wallet's coin selection: largest first until amount+fee is covered; change below the
// dust limit goes to the fee. ok=false when the funds are insufficient.
func (c *coins) estimate(amount int64) (fee int64, ok bool) {
	var total int64
	for i, v := range c.values {
		total += v
		fee = walletFee(c.feeRate, i+1, 2)
		if total >= amount+fee {
			if ch := total - amount - fee; ch < dustLimit {
				fee += ch
			}
			return fee, true
		}
	}
	return walletFee(c.feeRate, max(len(c.values), 1), 2), false
}

func (s *Server) handleFee(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	res := map[string]any{}
	for _, t := range []int{2, 6, 24} {
		var e map[string]any
		if err := s.rpc(ctx, "estimatesmartfee", &e, t); err != nil {
			s.fail(w, err)
			return
		}
		res[strconv.Itoa(t)] = FormatSat(numToSat(e["feerate"]))
	}
	if c, err := s.spendable(ctx); err == nil {
		res["paytxfee"] = FormatSat(c.feeRate)
		res["spendable"] = FormatSat(c.total)
		if sat, err := ParseAmount(r.URL.Query().Get("amount")); err == nil && sat > 0 {
			fee, ok := c.estimate(sat)
			res["estimate"] = FormatSat(fee)
			res["insufficient"] = !ok
		}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSendMax(w http.ResponseWriter, r *http.Request) {
	c, err := s.spendable(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	maxAmt := int64(0)
	if len(c.values) > 0 {
		maxAmt = max(c.total-walletFee(c.feeRate, len(c.values), 2), 0)
	}
	fee, _ := c.estimate(maxAmt)
	writeJSON(w, http.StatusOK, map[string]any{"amount": FormatSat(maxAmt), "fee": FormatSat(fee)})
}

type pendingSend struct {
	Address string
	Amount  int64
	Expires time.Time
}

func (s *Server) handleSendPrepare(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		Address string `json:"address"`
		Amount  string `json:"amount"`
	}
	if err := decodeBody(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	addr := strings.TrimSpace(req.Address)
	if addr == "" || len(addr) > 128 {
		s.fail(w, invalid("invalid_address", "enter a Veinium address"))
		return
	}
	var v map[string]any
	if err := s.rpc(ctx, "validateaddress", &v, addr); err != nil {
		s.fail(w, err)
		return
	}
	if !boolean(v["isvalid"]) {
		s.fail(w, invalid("invalid_address", "this is not a valid address for this network"))
		return
	}
	sat, err := ParseAmount(req.Amount)
	if err != nil {
		s.fail(w, invalid("invalid_amount", err.Error()))
		return
	}
	if sat < dustLimit {
		s.fail(w, invalid("amount_too_small", fmt.Sprintf("the minimum amount is %s VNM", FormatSat(dustLimit))))
		return
	}
	c, err := s.spendable(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	fee, ok := c.estimate(sat)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": apiError{Code: "insufficient_funds",
			Message: fmt.Sprintf("spendable %s VNM, needed %s VNM", FormatSat(c.total), FormatSat(sat+fee))}})
		return
	}
	id := randToken()[:32]
	s.mu.Lock()
	now := time.Now()
	for k, p := range s.pending {
		if now.After(p.Expires) {
			delete(s.pending, k)
		}
	}
	s.pending[id] = &pendingSend{Address: addr, Amount: sat, Expires: now.Add(pendingTTL)}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "address": addr, "amount": FormatSat(sat), "fee": FormatSat(fee),
		"total": FormatSat(sat + fee), "ismine": boolean(v["ismine"]), "label": str(v["label"]), "needs_unlock": c.locked,
		"feerate": FormatSat(c.feeRate), "expires": now.Add(pendingTTL).Unix()})
}

func (s *Server) handleSendConfirm(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		ID         string `json:"id"`
		Passphrase string `json:"passphrase"`
	}
	if err := decodeBody(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	expired := func() {
		s.fail(w, invalid("confirmation_expired", "this confirmation expired: review the payment again"))
	}
	s.mu.Lock()
	p := s.pending[req.ID]
	s.mu.Unlock()
	if p == nil || time.Now().After(p.Expires) {
		expired()
		return
	}
	relock := false
	if req.Passphrase != "" {
		ws := s.walletState(ctx)
		if ws.Encrypted && ws.Locked {
			// A wrong passphrase keeps the confirmation usable, so the user can simply type it again.
			if err := s.rpc(ctx, "walletpassphrase", nil, req.Passphrase, 30); err != nil {
				if rpcCode(err) == -14 {
					time.Sleep(500 * time.Millisecond)
				}
				s.fail(w, err)
				return
			}
			relock = true
		}
	}
	s.mu.Lock()
	_, still := s.pending[req.ID]
	delete(s.pending, req.ID) // single use: a double click cannot pay twice
	s.mu.Unlock()
	if !still {
		if relock {
			_ = s.rpc(context.Background(), "walletlock", nil)
		}
		expired()
		return
	}
	var txid string
	err := s.rpc(ctx, "sendtoaddress", &txid, p.Address, amountParam(p.Amount))
	if relock {
		_ = s.rpc(context.Background(), "walletlock", nil)
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.cfg.Log.Printf("payment sent: %s", txid)
	writeJSON(w, http.StatusOK, map[string]any{"txid": txid, "amount": FormatSat(p.Amount), "address": p.Address})
}

// ---- transactions

type txItem struct {
	TxID          string `json:"txid"`
	Category      string `json:"category"`
	Amount        string `json:"amount"`
	Fee           string `json:"fee,omitempty"`
	Confirmations int64  `json:"confirmations"`
	Time          int64  `json:"time"`
	Address       string `json:"address"`
	Label         string `json:"label,omitempty"`
	Vout          int64  `json:"vout"`
	BlockHeight   int64  `json:"blockheight,omitempty"`
	BlockHash     string `json:"blockhash,omitempty"`
	Trusted       bool   `json:"trusted"`
}

func normTx(m map[string]any) txItem {
	t := txItem{TxID: str(m["txid"]), Category: str(m["category"]), Amount: FormatSat(numToSat(m["amount"])),
		Confirmations: num(m["confirmations"]), Time: num(m["time"]), Address: str(m["address"]), Label: str(m["label"]),
		Vout: num(m["vout"]), BlockHeight: num(m["blockheight"]), BlockHash: str(m["blockhash"]), Trusted: boolean(m["trusted"])}
	if f, ok := m["fee"]; ok {
		t.Fee = FormatSat(numToSat(f))
	}
	return t
}

func matchCategory(filter, cat string) bool {
	switch filter {
	case "", "all":
		return true
	case "received":
		return cat == "receive"
	case "sent":
		return cat == "send"
	case "mined":
		return cat == "generate" || cat == "immature" || cat == "orphan"
	case "pending":
		return false // handled with confirmations
	}
	return cat == filter
}

func (s *Server) handleTransactions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	count, _ := strconv.Atoi(q.Get("count"))
	skip, _ := strconv.Atoi(q.Get("skip"))
	if count <= 0 || count > 200 {
		count = 25
	}
	if skip < 0 || skip > 10_000_000 {
		skip = 0
	}
	filter := q.Get("category")
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))
	if len(search) > 128 {
		search = search[:128]
	}
	if (filter == "" || filter == "all") && search == "" {
		var raw []map[string]any
		if err := s.rpc(ctx, "listtransactions", &raw, "*", count+1, skip); err != nil {
			s.fail(w, err)
			return
		}
		more := len(raw) > count
		if more {
			raw = raw[1:] // oldest extra entry
		}
		items := make([]txItem, 0, len(raw))
		for i := len(raw) - 1; i >= 0; i-- {
			items = append(items, normTx(raw[i]))
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items, "more": more, "skip": skip, "count": count})
		return
	}
	// Filtered: scan from the newest entries backwards in chunks.
	const chunk = 500
	var items []txItem
	matched, scanned := 0, 0
	more := false
	for off := 0; off < maxScanEntries; off += chunk {
		var raw []map[string]any
		if err := s.rpc(ctx, "listtransactions", &raw, "*", chunk, off); err != nil {
			s.fail(w, err)
			return
		}
		for i := len(raw) - 1; i >= 0; i-- {
			t := normTx(raw[i])
			scanned++
			ok := matchCategory(filter, t.Category)
			if filter == "pending" {
				ok = t.Confirmations == 0
			}
			if ok && search != "" {
				ok = strings.Contains(strings.ToLower(t.TxID), search) || strings.Contains(strings.ToLower(t.Address), search) ||
					strings.Contains(strings.ToLower(t.Label), search)
			}
			if !ok {
				continue
			}
			matched++
			if matched <= skip {
				continue
			}
			if len(items) == count {
				more = true
				break
			}
			items = append(items, t)
		}
		if more || len(raw) < chunk {
			break
		}
	}
	if items == nil {
		items = []txItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "more": more, "skip": skip, "count": count, "scanned": scanned})
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func (s *Server) handleTransaction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("txid")
	if !isHex64(id) {
		s.fail(w, invalid("invalid_txid", "invalid transaction id"))
		return
	}
	var m map[string]any
	if err := s.rpc(r.Context(), "gettransaction", &m, id); err != nil {
		if rpcCode(err) == -5 {
			err = invalid("tx_not_found", "not a transaction of this wallet")
		}
		s.fail(w, err)
		return
	}
	res := map[string]any{"txid": str(m["txid"]), "amount": FormatSat(numToSat(m["amount"])),
		"confirmations": num(m["confirmations"]), "time": num(m["time"]), "timereceived": num(m["timereceived"]),
		"blockhash": str(m["blockhash"]), "blockheight": num(m["blockheight"]), "blocktime": num(m["blocktime"]),
		"generated": boolean(m["generated"]), "trusted": boolean(m["trusted"]), "size": len(str(m["hex"])) / 2,
		"hex": str(m["hex"])}
	if f, ok := m["fee"]; ok {
		res["fee"] = FormatSat(numToSat(f))
	}
	details := []map[string]any{}
	if ds, ok := m["details"].([]any); ok {
		for _, d := range ds {
			dm, _ := d.(map[string]any)
			details = append(details, map[string]any{"address": str(dm["address"]), "category": str(dm["category"]),
				"amount": FormatSat(numToSat(dm["amount"])), "vout": num(dm["vout"]), "label": str(dm["label"])})
		}
	}
	res["details"] = details
	writeJSON(w, http.StatusOK, res)
}

// ---- security

func checkPass(p, code string) error {
	if len(p) < minPassphrase {
		return invalid(code, fmt.Sprintf("the passphrase must have at least %d characters", minPassphrase))
	}
	if len(p) > maxPassphrase {
		return invalid(code, "the passphrase is too long")
	}
	return nil
}

func (s *Server) handleEncrypt(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if err := decodeBody(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	if err := checkPass(req.Passphrase, "weak_passphrase"); err != nil {
		s.fail(w, err)
		return
	}
	var msg string
	if err := s.rpc(r.Context(), "encryptwallet", &msg, req.Passphrase); err != nil {
		s.fail(w, err)
		return
	}
	s.cfg.Log.Printf("wallet encrypted")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUnlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Passphrase string `json:"passphrase"`
		Timeout    int64  `json:"timeout"`
	}
	if err := decodeBody(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	if req.Passphrase == "" || len(req.Passphrase) > maxPassphrase {
		s.fail(w, invalid("wrong_passphrase", "enter the passphrase"))
		return
	}
	if req.Timeout < 10 || req.Timeout > 86400 {
		s.fail(w, invalid("invalid_timeout", "the unlock duration must be between 10 s and 24 h"))
		return
	}
	if err := s.rpc(r.Context(), "walletpassphrase", nil, req.Passphrase, req.Timeout); err != nil {
		if rpcCode(err) == -14 {
			time.Sleep(500 * time.Millisecond) // slow down guessing
		}
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "unlocked_until": time.Now().Unix() + req.Timeout})
}

func (s *Server) handleLock(w http.ResponseWriter, r *http.Request) {
	if err := decodeBody(r, &struct{}{}); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.rpc(r.Context(), "walletlock", nil); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleChangePass(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if err := decodeBody(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	if req.Old == "" {
		s.fail(w, invalid("wrong_passphrase", "enter the current passphrase"))
		return
	}
	if err := checkPass(req.New, "weak_passphrase"); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.rpc(r.Context(), "walletpassphrasechange", nil, req.Old, req.New); err != nil {
		if rpcCode(err) == -14 {
			time.Sleep(500 * time.Millisecond)
		}
		s.fail(w, err)
		return
	}
	s.cfg.Log.Printf("wallet passphrase changed")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path      string `json:"path"`
		Overwrite bool   `json:"overwrite"`
	}
	if err := decodeBody(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	p := strings.TrimSpace(req.Path)
	if p == "" || !filepath.IsAbs(p) || strings.ContainsRune(p, 0) {
		s.fail(w, invalid("bad_path", "enter a full destination path (for example D:\\Backups\\veinium-wallet.dat)"))
		return
	}
	p = filepath.Clean(p)
	if st, err := os.Stat(p); err == nil {
		if st.IsDir() {
			p = filepath.Join(p, "wallet.dat")
			if _, err := os.Stat(p); err == nil && !req.Overwrite {
				s.fail(w, invalid("file_exists", p))
				return
			}
		} else if !req.Overwrite {
			s.fail(w, invalid("file_exists", p))
			return
		}
	} else if st, err := os.Stat(filepath.Dir(p)); err != nil || !st.IsDir() {
		s.fail(w, invalid("bad_path", "the destination folder does not exist"))
		return
	}
	if err := s.rpc(r.Context(), "backupwallet", nil, p); err != nil {
		s.fail(w, err)
		return
	}
	s.cfg.Log.Printf("wallet backup written")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p})
}

func (s *Server) handleBrowse(w http.ResponseWriter, r *http.Request) {
	if err := decodeBody(r, &struct{}{}); err != nil {
		s.fail(w, err)
		return
	}
	if !saveDialogSupported {
		s.fail(w, invalid("not_available", "no native file dialog on this platform"))
		return
	}
	if !s.dialogMu.TryLock() {
		s.fail(w, invalid("dialog_open", "a file dialog is already open"))
		return
	}
	defer s.dialogMu.Unlock()
	name := fmt.Sprintf("veinium-wallet-%s-%s.dat", s.cfg.Network, time.Now().Format("2006-01-02"))
	p, err := saveDialog("Veinium Wallet backup", name)
	if errors.Is(err, errDialogCancelled) {
		writeJSON(w, http.StatusOK, map[string]any{"path": ""})
		return
	}
	if err != nil {
		s.fail(w, invalid("not_available", err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": p})
}

// ---- mining (testnet / regtest helper)

// MineJob is one "mine 1 block" request running in the background.
type MineJob struct {
	ID       int    `json:"id"`
	Algo     string `json:"algo"`
	State    string `json:"state"` // running | done | error
	Started  int64  `json:"started"`
	Finished int64  `json:"finished,omitempty"`
	Hash     string `json:"hash,omitempty"`
	Height   int64  `json:"height,omitempty"`
	Error    string `json:"error,omitempty"`
	Address  string `json:"address,omitempty"`
}

func (s *Server) handleMining(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var mi map[string]any
	if err := s.rpc(ctx, "getmininginfo", &mi); err != nil {
		s.fail(w, err)
		return
	}
	chain := str(mi["chain"])
	if chain == "" {
		chain = s.cfg.Network
	}
	res := map[string]any{"chain": chain, "blocks": num(mi["blocks"]), "chainid": num(mi["chainid"]),
		"pooledtx": num(mi["pooledtx"]), "algos": algoList(mi), "can_mine": chain != "mainnet"}
	var m map[string]any
	if s.rpc(ctx, "getaddressesbylabel", &m, miningLabel) == nil {
		for a := range m {
			res["address"] = a
			break
		}
	}
	s.mu.Lock()
	if s.job != nil {
		j := *s.job
		res["job"] = j
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGenerate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		Algo string `json:"algo"`
	}
	if err := decodeBody(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	// The name used from here on is one of these constants, never the request's own string (it ends up in the log).
	switch req.Algo {
	case "", "auto":
		req.Algo = "auto"
	case "sha256d":
		req.Algo = "sha256d"
	case "scrypt":
		req.Algo = "scrypt"
	case "kawpow":
		req.Algo = "kawpow"
	default:
		s.fail(w, invalid("invalid_algo", "unknown algorithm"))
		return
	}
	// Ask the node which chain it runs: never rely on the wallet's flags alone.
	var bci map[string]any
	if err := s.rpc(ctx, "getblockchaininfo", &bci); err != nil {
		s.fail(w, err)
		return
	}
	if chain := str(bci["chain"]); chain == "mainnet" || chain == "" || s.cfg.Network == "mainnet" {
		s.fail(w, invalid("mainnet", "CPU mining is only available on testnet and regtest"))
		return
	}
	var addr string
	var m map[string]any
	if err := s.rpc(ctx, "getaddressesbylabel", &m, miningLabel); err == nil {
		for a := range m {
			addr = a
			break
		}
	}
	if addr == "" {
		if err := s.rpc(ctx, "getnewaddress", &addr, miningLabel); err != nil {
			s.fail(w, err)
			return
		}
		s.book().add(addr)
	}
	s.mu.Lock()
	if s.job != nil && s.job.State == "running" {
		j := *s.job
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"error": apiError{Code: "job_running", Message: "a block is already being mined"}, "job": j})
		return
	}
	s.jobSeq++
	job := &MineJob{ID: s.jobSeq, Algo: req.Algo, State: "running", Started: time.Now().Unix(), Address: addr}
	s.job = job
	j := *job
	s.mu.Unlock()
	go s.runMine(job.ID, req.Algo, addr)
	writeJSON(w, http.StatusAccepted, map[string]any{"job": j})
}

func (s *Server) runMine(id int, algo, addr string) {
	params := []any{1, addr}
	if algo != "auto" {
		params = append(params, algo)
	}
	var hashes []string
	err := s.cfg.RPC.CallLong(s.ctx, mineTimeout, "generatetoaddress", params, &hashes)
	var height int64
	if err == nil && len(hashes) == 1 {
		var hdr map[string]any
		if s.rpc(s.ctx, "getblockheader", &hdr, hashes[0]) == nil {
			height = num(hdr["height"])
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.job == nil || s.job.ID != id {
		return
	}
	s.job.Finished = time.Now().Unix()
	switch {
	case err != nil:
		s.job.State, s.job.Error = "error", errCode(err)
		var re *RPCError
		if errors.As(err, &re) {
			s.job.Error = re.Message
		}
	case len(hashes) != 1:
		s.job.State, s.job.Error = "error", "no block produced"
	default:
		s.job.State, s.job.Hash, s.job.Height = "done", hashes[0], height
		s.cfg.Log.Printf("mined block %d", height) // the hash and the algorithm come from outside this process: the page shows them, the log does not
	}
}

// ---- node / app

func (s *Server) handleNodeStart(w http.ResponseWriter, r *http.Request) {
	if err := decodeBody(r, &struct{}{}); err != nil {
		s.fail(w, err)
		return
	}
	if s.cfg.Node == nil {
		s.fail(w, invalid("not_available", "this wallet was started without node management"))
		return
	}
	var n int64
	if err := s.rpc(r.Context(), "getblockcount", &n); err == nil || !errors.Is(err, ErrNodeDown) {
		s.fail(w, invalid("node_running", "a node already answers on the RPC port"))
		return
	}
	if err := s.cfg.Node.Start(); err != nil {
		s.fail(w, invalid("node_start_failed", err.Error()))
		return
	}
	s.cfg.Log.Printf("started veiniumd for the user")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.cfg.Node.Status()})
}

func (s *Server) handlePrefs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RunNode bool `json:"runnode"`
	}
	if err := decodeBody(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	s.mu.Lock()
	s.cfg.RunNodePref = req.RunNode
	save := s.cfg.OnRunNodePref
	s.mu.Unlock()
	if save != nil {
		save(req.RunNode)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "runnode": req.RunNode})
}

func (s *Server) handleQuit(w http.ResponseWriter, r *http.Request) {
	if err := decodeBody(r, &struct{}{}); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	go s.requestQuit("quit from the window")
}
