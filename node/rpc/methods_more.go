package rpc

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/mempool"
	"github.com/Veinium/veinium/node/p2p"
	"github.com/Veinium/veinium/node/store"
	"github.com/Veinium/veinium/node/wallet"
)

// Bitcoin Core wallet error codes.
const (
	ErrWallet               = -4
	ErrWalletKeypoolRanOut  = -12
	ErrWalletUnlockNeeded   = -13
	ErrWalletPassphrase     = -14
	ErrWalletWrongEncState  = -15
	ErrClientNodeNotAdded   = -24
	ErrClientInvalidIP      = -30
	ErrClientNodeAlreadyBan = -23
)

// walletErr maps wallet errors to Bitcoin Core RPC errors.
func walletErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, wallet.ErrLocked):
		return newErr(ErrWalletUnlockNeeded, "Error: Please enter the wallet passphrase with walletpassphrase first.")
	case errors.Is(err, wallet.ErrBadPassphrase):
		return newErr(ErrWalletPassphrase, "Error: The wallet passphrase entered was incorrect.")
	case errors.Is(err, wallet.ErrNotEncrypted):
		return newErr(ErrWalletWrongEncState, "Error: running with an unencrypted wallet, but the command requires an encrypted one.")
	case errors.Is(err, wallet.ErrAlreadyEncrypted):
		return newErr(ErrWalletWrongEncState, "Error: running with an encrypted wallet, but encryptwallet was called.")
	case errors.Is(err, wallet.ErrKeypoolRanOut):
		return newErr(ErrWalletKeypoolRanOut, "Error: Keypool ran out, please call keypoolrefill first")
	case errors.Is(err, wallet.ErrInsufficientFunds):
		return newErr(ErrInsufficientFunds, "Insufficient funds")
	}
	return newErr(ErrWallet, "%v", err)
}

// ---- wallet: encryption / backup / labels / history

func encryptWallet(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	if err := argCount(ps, 1, 1, "encryptwallet passphrase"); err != nil {
		return nil, err
	}
	pass, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	if pass == "" {
		return nil, newErr(ErrInvalidParameter, "passphrase cannot be empty")
	}
	if err := s.b.Wallet.Encrypt(pass); err != nil {
		return nil, walletErr(err)
	}
	return "wallet encrypted. The seed is unchanged: any earlier unencrypted copy or backup of this wallet can still " +
		"spend its coins, including coins received later. Delete those copies, or move the coins to a new wallet. " +
		"Make a new backup now.", nil
}

func walletPassphrase(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	if err := argCount(ps, 2, 2, "walletpassphrase passphrase timeout"); err != nil {
		return nil, err
	}
	pass, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	secs, err := pInt(ps, 1)
	if err != nil {
		return nil, err
	}
	if secs < 0 {
		return nil, newErr(ErrInvalidParameter, "Timeout cannot be negative.")
	}
	secs = min(max(secs, 1), wallet.MaxUnlockSeconds)
	if err := s.b.Wallet.Unlock(pass, time.Duration(secs)*time.Second); err != nil {
		return nil, walletErr(err)
	}
	return nil, nil
}

func walletLock(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	return nil, walletErr(s.b.Wallet.Lock())
}

func walletPassphraseChange(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	if err := argCount(ps, 2, 2, "walletpassphrasechange oldpassphrase newpassphrase"); err != nil {
		return nil, err
	}
	o, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	n, err := pString(ps, 1)
	if err != nil {
		return nil, err
	}
	return nil, walletErr(s.b.Wallet.ChangePassphrase(o, n))
}

func keypoolRefill(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	size := int64(0)
	if len(ps) > 0 {
		v, err := pInt(ps, 0)
		if err != nil {
			return nil, err
		}
		if v < 0 || v > 100_000 {
			return nil, newErr(ErrInvalidParameter, "Invalid size")
		}
		size = v
	}
	return nil, walletErr(s.b.Wallet.KeypoolRefill(int(size)))
}

func backupWallet(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	if err := argCount(ps, 1, 1, "backupwallet destination"); err != nil {
		return nil, err
	}
	dest, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	if err := s.b.Wallet.Backup(dest); err != nil {
		return nil, newErr(ErrWallet, "Error: Wallet backup failed: %v", err)
	}
	return nil, nil
}

func setLabel(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	if err := argCount(ps, 2, 2, "setlabel address label"); err != nil {
		return nil, err
	}
	addr, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	if _, err := s.decodeAddr(addr); err != nil {
		return nil, err
	}
	label, err := pString(ps, 1)
	if err != nil {
		return nil, err
	}
	return nil, walletErr(s.b.Wallet.SetLabel(addr, label))
}

func listLabels(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	return s.b.Wallet.Labels(), nil
}

func getAddressesByLabel(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	if err := argCount(ps, 1, 1, "getaddressesbylabel label"); err != nil {
		return nil, err
	}
	label, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	as := s.b.Wallet.AddressesByLabel(label)
	if len(as) == 0 {
		return nil, newErr(ErrWalletInvalidLabel, "No addresses with label %s", label)
	}
	out := map[string]any{}
	for _, a := range as {
		out[a] = map[string]any{"purpose": "receive"}
	}
	return out, nil
}

// ErrWalletInvalidLabel is Bitcoin's RPC_WALLET_INVALID_LABEL_NAME.
const ErrWalletInvalidLabel = -11

func (s *Server) txInfoJSON(ti *wallet.TxInfo) map[string]any {
	m := map[string]any{
		"amount":        Amount(ti.Amount),
		"confirmations": ti.Confirmations,
		"trusted":       ti.Trusted,
		"txid":          ti.ID.String(),
		"time":          max(ti.BlockTime, ti.Received),
		"timereceived":  ti.Received,
	}
	if ti.Fee != 0 {
		m["fee"] = Amount(ti.Fee)
	}
	if ti.Coinbase {
		m["generated"] = true
	}
	if ti.BlockHash != (types.Hash{}) {
		m["blockhash"] = ti.BlockHash.String()
		m["blockheight"] = ti.BlockHeight
		m["blocktime"] = ti.BlockTime
	}
	return m
}

func detailJSON(d wallet.Detail) map[string]any {
	m := map[string]any{"address": d.Address, "category": d.Category, "amount": Amount(d.Amount), "vout": d.Vout}
	if d.Label != "" {
		m["label"] = d.Label
	}
	if d.Category == "send" {
		m["fee"] = Amount(d.Fee)
	}
	return m
}

func listTransactions(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	if err := argCount(ps, 0, 4, `listtransactions ["label"|"*"] [count=10] [skip=0]`); err != nil {
		return nil, err
	}
	label := "*"
	count, skip := int64(10), int64(0)
	var err error
	if len(ps) > 0 && string(ps[0]) != "null" {
		if label, err = pString(ps, 0); err != nil {
			return nil, err
		}
	}
	if len(ps) > 1 {
		if count, err = pInt(ps, 1); err != nil {
			return nil, err
		}
	}
	if len(ps) > 2 {
		if skip, err = pInt(ps, 2); err != nil {
			return nil, err
		}
	}
	if count < 0 || skip < 0 {
		return nil, newErr(ErrInvalidParameter, "Negative count or skip")
	}
	out := []any{}
	for _, e := range s.b.Wallet.ListTransactions(label, int(count), int(skip)) {
		m := s.txInfoJSON(e.TxInfo)
		for k, v := range detailJSON(e.Detail) {
			m[k] = v
		}
		if e.Category != "send" {
			delete(m, "fee")
		}
		out = append(out, m)
	}
	return out, nil
}

func getTransaction(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	if err := argCount(ps, 1, 3, "gettransaction txid [include_watchonly] [verbose]"); err != nil {
		return nil, err
	}
	id, err := hashParam(ps, 0)
	if err != nil {
		return nil, err
	}
	ti, ok := s.b.Wallet.GetTransaction(id)
	if !ok {
		return nil, newErr(ErrInvalidAddress, "Invalid or non-wallet transaction id")
	}
	m := s.txInfoJSON(ti)
	details := []any{}
	for _, d := range ti.Details {
		details = append(details, detailJSON(d))
	}
	m["details"] = details
	m["hex"] = hex.EncodeToString(ti.Tx.Bytes())
	return m, nil
}

// ---- network: bans

func setBan(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 2, 4, `setban "ip" "add|remove" [bantime=86400] [absolute=false]`); err != nil {
		return nil, err
	}
	if s.b.P2P == nil {
		return nil, newErr(ErrClientNotConnected, "P2P disabled")
	}
	ip, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	ip = strings.TrimSuffix(strings.TrimSuffix(ip, "/32"), "/128")
	if net.ParseIP(ip) == nil {
		return nil, newErr(ErrClientInvalidIP, "Error: Invalid IP/Subnet")
	}
	cmd, err := pString(ps, 1)
	if err != nil {
		return nil, err
	}
	switch cmd {
	case "add":
		d := p2p.BanDuration
		if len(ps) > 2 {
			v, err := pInt(ps, 2)
			if err != nil {
				return nil, err
			}
			if v > 0 {
				d = time.Duration(v) * time.Second
			}
			if len(ps) > 3 {
				var abs bool
				if json.Unmarshal(ps[3], &abs) == nil && abs {
					d = time.Until(time.Unix(v, 0))
					if d <= 0 {
						return nil, newErr(ErrInvalidParameter, "Error: Absolute timestamp is in the past")
					}
				}
			}
		}
		for _, b := range s.b.P2P.Bans() {
			if b.Address == ip {
				return nil, newErr(ErrClientNodeAlreadyBan, "Error: IP/Subnet already banned")
			}
		}
		if err := s.b.P2P.Ban(ip, d); err != nil {
			return nil, newErr(ErrMisc, "%v", err)
		}
	case "remove":
		if !s.b.P2P.Unban(ip) {
			return nil, newErr(ErrClientInvalidIP, "Error: Unban failed. Requested address/subnet was not previously manually banned.")
		}
	default:
		return nil, newErr(ErrMisc, `setban "ip" "add|remove"`)
	}
	return nil, nil
}

func listBanned(s *Server, ps []json.RawMessage) (any, error) {
	out := []any{}
	if s.b.P2P != nil {
		for _, b := range s.b.P2P.Bans() {
			out = append(out, map[string]any{"address": b.Address, "banned_until": b.BannedUntil})
		}
	}
	return out, nil
}

func clearBanned(s *Server, ps []json.RawMessage) (any, error) {
	if s.b.P2P != nil {
		s.b.P2P.ClearBans()
	}
	return nil, nil
}

// ---- mining info

// NetworkHashPS estimates the hash rate of algo from the last n blocks of that algo ending at or before tip:
// the work of those blocks divided by the time they took (0 when unknown).
func NetworkHashPS(tip *consensus.BlockIndex, algo int, n int) float64 {
	if n <= 0 {
		n = 120
	}
	newest := tip.LastOfAlgo(algo)
	if newest == nil {
		return 0
	}
	work := new(big.Int)
	oldest := newest
	x := newest
	for k := 0; k < n && x != nil; k++ {
		oldest = x
		prev := x.Parent.LastOfAlgo(algo)
		if prev == nil {
			break
		}
		work.Add(work, consensus.Work(x.Header.Bits))
		x = prev
		oldest = x
	}
	dt := int64(newest.Header.Time) - int64(oldest.Header.Time)
	if dt <= 0 || work.Sign() == 0 {
		return 0
	}
	f, _ := new(big.Rat).SetFrac(work, big.NewInt(dt)).Float64()
	return f
}

func getNetworkHashPS(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 0, 3, "getnetworkhashps [nblocks=120] [height=-1] [algo]"); err != nil {
		return nil, err
	}
	n, h := int64(120), int64(-1)
	var err error
	if len(ps) > 0 {
		if n, err = pInt(ps, 0); err != nil {
			return nil, err
		}
	}
	algoAt := 2
	if len(ps) > 1 {
		var name string
		if json.Unmarshal(ps[1], &name) == nil {
			if _, ok := types.AlgoFromName(strings.ToLower(name)); ok {
				algoAt = 1 // getnetworkhashps nblocks algo
			}
		}
		if algoAt == 2 {
			if h, err = pInt(ps, 1); err != nil {
				return nil, err
			}
		}
	}
	algo, err := parseAlgo(ps, algoAt, -1)
	if err != nil {
		return nil, err
	}
	tip := s.b.Chain.Tip()
	if h >= 0 {
		if tip = s.b.Chain.AtHeight(h); tip == nil {
			return nil, newErr(ErrInvalidParameter, "Block height out of range")
		}
	}
	if algo >= 0 {
		return NetworkHashPS(tip, algo, int(n)), nil
	}
	// No algo: sum of the per-algo estimates (different hash functions: use the per-algo values for comparisons).
	var t float64
	for a := 0; a < types.NumAlgos; a++ {
		t += NetworkHashPS(tip, a, int(n))
	}
	return t, nil
}

// estimateFeeRate is a simple mempool-based estimator (sat per 1000 bytes): the minimum relay fee while the pool
// fits in the next target blocks, else the feerate needed to be among the first target*MaxBlockSize bytes.
func estimateFeeRate(mp *mempool.Mempool, target int64) int64 {
	if mp == nil {
		return mempool.DefaultMinRelayFee
	}
	ds := mp.Txs()
	sort.Slice(ds, func(i, j int) bool { return ds[i].FeeRate() > ds[j].FeeRate() })
	room := target * int64(consensus.MaxBlockSize-20_000)
	var used int64
	for _, d := range ds {
		used += int64(d.Size)
		if used > room {
			return max(d.FeeRate()+1, mp.MinRelayFee)
		}
	}
	return mp.MinRelayFee
}

func estimateSmartFee(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 1, 2, `estimatesmartfee conf_target ["economical"|"conservative"]`); err != nil {
		return nil, err
	}
	target, err := pInt(ps, 0)
	if err != nil {
		return nil, err
	}
	if target < 1 || target > 1008 {
		return nil, newErr(ErrInvalidParameter, "Invalid conf_target, must be between 1 and 1008")
	}
	return map[string]any{"feerate": Amount(estimateFeeRate(s.b.Mempool, target)), "blocks": target}, nil
}

func median(v []int64) int64 {
	if len(v) == 0 {
		return 0
	}
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	if len(v)%2 == 1 {
		return v[len(v)/2]
	}
	return (v[len(v)/2-1] + v[len(v)/2]) / 2
}

func getBlockStats(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 1, 2, "getblockstats hash_or_height [stats]"); err != nil {
		return nil, err
	}
	c := s.b.Chain
	var idx *consensus.BlockIndex
	if h, err := pInt(ps, 0); err == nil {
		if idx = c.AtHeight(h); idx == nil {
			return nil, newErr(ErrInvalidParameter, "Target block height %d after current tip %d", h, c.Height())
		}
	} else {
		if idx, err = s.blockIndex(ps, 0); err != nil {
			return nil, err
		}
	}
	b, err := c.GetBlock(idx.Hash)
	if err != nil {
		if errors.Is(err, store.ErrPruned) {
			return nil, newErr(ErrMisc, "Block not available (pruned data)")
		}
		return nil, newErr(ErrDatabase, "%v", err)
	}
	var undo *store.Undo
	if idx.Height > 0 {
		raw, err := c.Store().GetUndo(idx.Hash)
		if err != nil {
			return nil, newErr(ErrMisc, "Undo data not available (block not connected or pruned)")
		}
		if undo, err = store.DecodeUndo(raw); err != nil {
			return nil, newErr(ErrDatabase, "%v", err)
		}
	}
	var fees, rates, sizes []int64
	var ins, outs, totalOut, totalSize, totalFee, subsidy int64
	k := 0
	for i, tx := range b.Txs {
		size := int64(len(tx.Bytes()))
		totalSize += size
		var out int64
		for _, o := range tx.Outputs {
			out += o.Value
		}
		outs += int64(len(tx.Outputs))
		if i == 0 {
			subsidy = out
			continue
		}
		ins += int64(len(tx.Inputs))
		totalOut += out
		var in int64
		for range tx.Inputs {
			if undo != nil && k < len(undo.Spent) {
				in += undo.Spent[k].Entry.Value
			}
			k++
		}
		fee := in - out
		totalFee += fee
		fees = append(fees, fee)
		rates = append(rates, fee*1000/max(size, 1))
		sizes = append(sizes, size)
	}
	subsidy -= totalFee
	nTx := int64(len(b.Txs) - 1)
	res := map[string]any{
		"blockhash": idx.Hash.String(), "height": idx.Height, "time": idx.Header.Time, "mediantime": idx.MedianTimePast(),
		"algo": types.AlgoName(idx.Algo), "txs": len(b.Txs), "ins": ins, "outs": outs, "total_out": totalOut,
		"total_size": totalSize, "totalfee": totalFee, "subsidy": subsidy, "utxo_increase": outs - ins,
		"minfee": 0, "maxfee": 0, "medianfee": median(append([]int64(nil), fees...)), "avgfee": 0, "avgfeerate": 0,
		"avgtxsize": 0, "minfeerate": 0, "maxfeerate": 0, "mediantxsize": median(append([]int64(nil), sizes...)),
	}
	if nTx > 0 {
		var sz int64
		for _, v := range sizes {
			sz += v
		}
		res["avgfee"] = totalFee / nTx
		res["avgtxsize"] = sz / nTx
		res["avgfeerate"] = totalFee * 1000 / max(sz, 1)
		sort.Slice(fees, func(i, j int) bool { return fees[i] < fees[j] })
		sort.Slice(rates, func(i, j int) bool { return rates[i] < rates[j] })
		res["minfee"], res["maxfee"] = fees[0], fees[len(fees)-1]
		res["minfeerate"], res["maxfeerate"] = rates[0], rates[len(rates)-1]
	}
	if len(ps) == 2 {
		var want []string
		if err := json.Unmarshal(ps[1], &want); err != nil {
			return nil, newErr(ErrType, "stats must be an array of strings")
		}
		sel := map[string]any{}
		for _, k := range want {
			v, ok := res[k]
			if !ok {
				return nil, newErr(ErrInvalidParameter, "Invalid selected statistic '%s'", k)
			}
			sel[k] = v
		}
		return sel, nil
	}
	return res, nil
}

// ---- help

// usage holds the one-line synopsis of each method (help <method>).
var usage = map[string]string{
	"getblockchaininfo":        "getblockchaininfo: chain state (tip, difficulties per algo, finality, pruning)",
	"getblockcount":            "getblockcount: height of the main chain",
	"getbestblockhash":         "getbestblockhash: hash of the main chain tip",
	"getblockhash":             "getblockhash height",
	"getblock":                 "getblock blockhash [verbosity=1]",
	"getblockheader":           "getblockheader blockhash [verbose=true]",
	"getblockstats":            "getblockstats hash_or_height [stats]: fees, sizes, inputs/outputs of a block",
	"getdifficulty":            "getdifficulty [algo]: tip difficulty, or next difficulty of algo",
	"getfinality":              "getfinality [blockhash]: multi-hardware finality status",
	"getparentregistry":        "getparentregistry [tag] [count=100]: merged-mining parent chain observations",
	"getparentalerts":          "getparentalerts: parent-chain reorganizations observed (with detection time)",
	"getparentregistrysummary": "getparentregistrysummary: per parent-chain tag: entries, parent heights, alerts",
	"gettxoutsetinfo":          "gettxoutsetinfo: UTXO set statistics (txouts, total_amount)",
	"getmininginfo":            "getmininginfo: per-algo difficulty, reward and network hash rate",
	"getnetworkhashps":         "getnetworkhashps [nblocks=120] [height=-1|algo] [algo]: estimated hashes per second",
	"createauxblock":           "createauxblock address [algo=sha256d]: merged-mining work",
	"submitauxblock":           "submitauxblock hash auxpowhex [parenttag]",
	"getauxblock":              "getauxblock [hash auxpowhex]: Namecoin-style merged mining",
	"getblocktemplate":         `getblocktemplate [{"algo":"sha256d"|"scrypt"|"x11"|"groestl"}]`,
	"submitblock":              "submitblock hexdata",
	"generatetoaddress":        "generatetoaddress nblocks address [algo] [aux]: regtest/testnet CPU mining",
	"launchblock":              "launchblock bitcoinheaderhex address: mine block 1, which must carry the header of a Bitcoin block stamped at or after the launch time (mainnet, while the chain is at height 0)",
	"estimatesmartfee":         "estimatesmartfee conf_target: fee rate (VNM/kB) for confirmation within conf_target blocks",
	"getnetworkinfo":           "getnetworkinfo: P2P state",
	"getpeerinfo":              "getpeerinfo: connected peers",
	"getconnectioncount":       "getconnectioncount",
	"addnode":                  "addnode host:port: connect once",
	"setban":                   `setban "ip" "add|remove" [bantime=86400] [absolute]: persistent IP ban (loopback never banned)`,
	"listbanned":               "listbanned",
	"clearbanned":              "clearbanned",
	"getrawtransaction":        "getrawtransaction txid [verbose=false]: mempool or main chain (persistent tx index)",
	"sendrawtransaction":       "sendrawtransaction hexstring",
	"getmempoolinfo":           "getmempoolinfo",
	"getrawmempool":            "getrawmempool [verbose=false]",
	"getnewaddress":            `getnewaddress ["label"]`,
	"getbalance":               `getbalance ["*"] [minconf=1]`,
	"sendtoaddress":            "sendtoaddress address amount",
	"sendmany":                 `sendmany "" {"address":amount,...}: one transaction, several recipients`,
	"validateaddress":          "validateaddress address",
	"listunspent":              "listunspent [minconf=1] [maxconf] [addresses]",
	"getwalletinfo":            "getwalletinfo",
	"listtransactions":         `listtransactions ["label"|"*"] [count=10] [skip=0]`,
	"gettransaction":           "gettransaction txid",
	"setlabel":                 `setlabel address "label"`,
	"listlabels":               "listlabels",
	"getaddressesbylabel":      `getaddressesbylabel "label"`,
	"encryptwallet":            "encryptwallet passphrase: encrypt the wallet seed (scrypt + AES-256-GCM) and lock",
	"walletpassphrase":         "walletpassphrase passphrase timeout: unlock for timeout seconds",
	"walletpassphrasechange":   "walletpassphrasechange oldpassphrase newpassphrase",
	"walletlock":               "walletlock",
	"keypoolrefill":            "keypoolrefill [newsize=100]",
	"backupwallet":             "backupwallet destination",
	"stop":                     "stop: shut veiniumd down",
	"help":                     "help [command]",
	"uptime":                   "uptime: seconds since start",
}

// blockTime returns the header time of a known block (0 if unknown).
func (s *Server) blockTime(h types.Hash) int64 {
	if idx := s.b.Chain.Get(h); idx != nil {
		return int64(idx.Header.Time)
	}
	return 0
}

func getTxOutSetInfo(s *Server, ps []json.RawMessage) (any, error) {
	var res map[string]any
	s.b.Chain.Locked(func(tip *consensus.BlockIndex) {
		var n, total, bogo int64
		txs := map[types.Hash]struct{}{}
		s.b.Chain.Utxo().ForEach(func(op types.OutPoint, e store.UtxoEntry) {
			n++
			total += e.Value
			bogo += 50 + int64(len(e.Script))
			txs[op.TxID] = struct{}{}
		})
		res = map[string]any{"height": tip.Height, "bestblock": tip.Hash.String(), "txouts": n, "transactions": len(txs),
			"bogosize": bogo, "total_amount": Amount(total), "disk_size": int64(0)}
	})
	return res, nil
}

func getParentRegistrySummary(s *Server, ps []json.RawMessage) (any, error) {
	reg := s.b.Chain.Registry()
	alerts := map[string][2]int{}
	for _, a := range reg.Alerts() {
		v := alerts[tagString(a.Tag)]
		v[0]++
		if a.Deep {
			v[1]++
		}
		alerts[tagString(a.Tag)] = v
	}
	out := map[string]any{}
	for _, t := range reg.Tags() {
		es := reg.Entries(t)
		minH, maxH, lastV := int64(-1), int64(-1), int64(-1)
		var lastHash types.Hash
		for _, e := range es {
			if e.ParentHeight >= 0 {
				if minH < 0 || e.ParentHeight < minH {
					minH = e.ParentHeight
				}
				maxH = max(maxH, e.ParentHeight)
			}
			if e.VeinHeight > lastV {
				lastV, lastHash = e.VeinHeight, e.VeinHash
			}
		}
		a := alerts[tagString(t)]
		m := map[string]any{"entries": len(es), "minparentheight": minH, "maxparentheight": maxH, "lastveinheight": lastV,
			"alerts": a[0], "deepalerts": a[1]}
		if lastV >= 0 {
			m["lastveinhash"] = lastHash.String()
			m["lastseen"] = s.blockTime(lastHash)
		}
		out[tagString(t)] = m
	}
	return out, nil
}
