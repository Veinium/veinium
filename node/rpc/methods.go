package rpc

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strings"
	"time"

	"github.com/Veinium/veinium/consensus"
	"github.com/Veinium/veinium/core/types"
	"github.com/Veinium/veinium/node/chain"
	"github.com/Veinium/veinium/node/mempool"
	"github.com/Veinium/veinium/node/mining"
	"github.com/Veinium/veinium/node/p2p"
	"github.com/Veinium/veinium/node/store"
	"github.com/Veinium/veinium/node/wallet"
)

func methods() map[string]handler {
	return map[string]handler{
		// chain
		"getblockchaininfo":        getBlockchainInfo,
		"getblockcount":            getBlockCount,
		"getbestblockhash":         getBestBlockHash,
		"getblockhash":             getBlockHash,
		"getblock":                 getBlock,
		"getblockheader":           getBlockHeader,
		"getdifficulty":            getDifficulty,
		"getfinality":              getFinality,
		"getparentregistry":        getParentRegistry,
		"getparentalerts":          getParentAlerts,
		"getblockstats":            getBlockStats,
		"gettxoutsetinfo":          getTxOutSetInfo,
		"getparentregistrysummary": getParentRegistrySummary,
		// mining
		"getmininginfo":     getMiningInfo,
		"createauxblock":    createAuxBlock,
		"submitauxblock":    submitAuxBlock,
		"getauxblock":       getAuxBlock,
		"getblocktemplate":  getBlockTemplate,
		"submitblock":       submitBlock,
		"generatetoaddress": generateToAddress,
		"launchblock":       launchBlock,
		"getnetworkhashps":  getNetworkHashPS,
		"estimatesmartfee":  estimateSmartFee,
		// network
		"getnetworkinfo":     getNetworkInfo,
		"getpeerinfo":        getPeerInfo,
		"getconnectioncount": getConnectionCount,
		"addnode":            addNode,
		"setban":             setBan,
		"listbanned":         listBanned,
		"clearbanned":        clearBanned,
		// transactions / mempool
		"getrawtransaction":  getRawTransaction,
		"sendrawtransaction": sendRawTransaction,
		"getmempoolinfo":     getMempoolInfo,
		"getrawmempool":      getRawMempool,
		// wallet
		"getnewaddress":          getNewAddress,
		"getbalance":             getBalance,
		"sendtoaddress":          sendToAddress,
		"sendmany":               sendMany,
		"validateaddress":        validateAddress,
		"listunspent":            listUnspent,
		"getwalletinfo":          getWalletInfo,
		"listtransactions":       listTransactions,
		"gettransaction":         getTransaction,
		"setlabel":               setLabel,
		"listlabels":             listLabels,
		"getaddressesbylabel":    getAddressesByLabel,
		"encryptwallet":          encryptWallet,
		"walletpassphrase":       walletPassphrase,
		"walletpassphrasechange": walletPassphraseChange,
		"walletlock":             walletLock,
		"keypoolrefill":          keypoolRefill,
		"backupwallet":           backupWallet,
		// control
		"stop":   stop,
		"help":   help,
		"uptime": uptime,
	}
}

// ---- helpers

var diff1 = consensus.CompactToBig(0x1d00ffff)

// Difficulty is the Bitcoin-style difficulty (diff1 = 0x1d00ffff) of bits.
func Difficulty(bits uint32) float64 {
	t := consensus.CompactToBig(bits)
	if t.Sign() <= 0 {
		return 0
	}
	f, _ := new(big.Rat).SetFrac(diff1, t).Float64()
	return f
}

func targetHexBE(t *big.Int) string { return fmt.Sprintf("%064x", t) }

// targetHexLE is Namecoin's "_target": the 32 target bytes in little-endian order, hex encoded.
func targetHexLE(t *big.Int) string {
	be := make([]byte, 32)
	t.FillBytes(be)
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		be[i], be[j] = be[j], be[i]
	}
	return hex.EncodeToString(be)
}

func parseAlgo(ps []json.RawMessage, i int, def int) (int, error) {
	if i >= len(ps) || string(ps[i]) == "null" {
		return def, nil
	}
	var s string
	if json.Unmarshal(ps[i], &s) == nil {
		if a, ok := types.AlgoFromName(strings.ToLower(strings.TrimSpace(s))); ok {
			return a, nil
		}
		return 0, newErr(ErrInvalidParameter, "unknown algo %q (%s)", s, strings.Join(types.AllAlgos.Names(), ", "))
	}
	v, err := pInt(ps, i)
	if err != nil || !types.ValidAlgo(int(v)) {
		return 0, newErr(ErrInvalidParameter, "unknown algo")
	}
	return int(v), nil
}

func (s *Server) decodeAddr(a string) ([20]byte, error) {
	pkh, err := consensus.DecodeAddress(a, s.b.Params)
	if err != nil {
		return pkh, newErr(ErrInvalidAddress, "Invalid Veinium address: %v", err)
	}
	return pkh, nil
}

func hashParam(ps []json.RawMessage, i int) (types.Hash, error) {
	str, err := pString(ps, i)
	if err != nil {
		return types.Hash{}, err
	}
	h, err := types.HashFromString(str)
	if err != nil {
		return h, newErr(ErrInvalidParameter, "hash must be 64 hex characters")
	}
	return h, nil
}

func (s *Server) requireWallet() error {
	if s.b.Wallet == nil {
		return newErr(ErrMethodNotFound, "Method not found (wallet disabled)")
	}
	return nil
}

func tagFromString(s string) ([8]byte, error) {
	var t [8]byte
	if len(s) > 8 {
		return t, newErr(ErrInvalidParameter, "tag is at most 8 characters")
	}
	copy(t[:], s)
	return t, nil
}

func tagString(t [8]byte) string { return strings.TrimRight(string(t[:]), "\x00") }

// nextEnabled returns the algos enabled for the block after the tip, in id order.
func nextEnabled(c *chain.Chain) []int {
	return c.Params().EnabledAlgos(c.Height() + 1).List()
}

// difficulties lists the algos enabled for the next block (disabled algos have no difficulty to report).
func difficulties(c *chain.Chain) map[string]float64 {
	m := map[string]float64{}
	for _, a := range nextEnabled(c) {
		m[types.AlgoName(a)] = Difficulty(c.NextBits(a))
	}
	return m
}

func (s *Server) isIBD() bool {
	if s.b.P2P == nil {
		return false
	}
	h := s.b.Chain.Height()
	for _, p := range s.b.P2P.Peers() {
		if p.Info().SyncedHeight > h+6 {
			return true
		}
	}
	return false
}

// staleTip is the tip age above which the node reports itself as possibly out of sync: 120 target spacings
// (2 hours at 60 s), far beyond normal variance.
const staleTipSpacings = 120

// restingTipSpacings: a tip this many target spacings old that ends a full run of one algo gets the rest-rule
// warning (5 minutes on a 60 s chain).
const restingTipSpacings = 5

// warnings describes conditions an operator must see: no peers, a tip that is old, and bans that may come from
// this node being behind a rule change. It is "" when the node looks healthy.
func (s *Server) warnings() string {
	var w []string
	tip := s.b.Chain.Tip()
	age := s.b.Chain.Now() - int64(tip.Header.Time)
	stale := tip.Height > 0 && age > staleTipSpacings*s.b.Params.TargetSpacing
	if s.b.P2P != nil {
		peers, bans := s.b.P2P.PeerCount(), len(s.b.P2P.Bans())
		if peers == 0 {
			w = append(w, "no peers connected")
		}
		if bans > 0 && (peers == 0 || stale) {
			w = append(w, fmt.Sprintf("%d peer address(es) banned: if their blocks follow rules this release does not know, upgrade and run clearbanned", bans))
		}
	}
	// Rest rule (SPEC §4): after MaxConsecutive blocks of one algo the next block must come from another one. If
	// nobody mines another algo the chain waits; say so, it is otherwise indistinguishable from a network fault.
	if p := s.b.Params; p.MaxConsecutive > 0 && p.NumEnabled(tip.Height+1) >= 2 && age > restingTipSpacings*p.TargetSpacing {
		n := 0
		for x := tip; x != nil && n < p.MaxConsecutive && x.Algo == tip.Algo; x = x.Parent {
			n++
		}
		if n >= p.MaxConsecutive {
			w = append(w, fmt.Sprintf("the last %d blocks are all %s and the last one is %d minutes old: the chain is waiting for a block from another algorithm",
				n, types.AlgoName(tip.Algo), age/60))
		}
	}
	// Launch (SPEC §6): after the launch time the chain stays at height 0 until someone makes block 1.
	if p := s.b.Params; tip.Height == 0 && p.LaunchAnchorActive(1) && s.b.Chain.Now() >= p.LaunchTime {
		w = append(w, "the launch time has passed and the chain is waiting for block 1, which needs a Bitcoin block stamped after the launch time (launchblock)")
	}
	if stale {
		w = append(w, fmt.Sprintf("the last block is %d hours old: the node may be out of sync or need a newer release", age/3600))
	}
	return strings.Join(w, "; ")
}

// verificationProgress is 1 while the tip is recent, otherwise the share of the chain's time span that is synced.
func (s *Server) verificationProgress() float64 {
	tip := s.b.Chain.Tip()
	now, tt, g := s.b.Chain.Now(), int64(tip.Header.Time), int64(s.b.Params.Genesis.Header.Time)
	if now-tt <= staleTipSpacings*s.b.Params.TargetSpacing || now <= g {
		return 1.0
	}
	return math.Max(0, math.Min(1, float64(tt-g)/float64(now-g)))
}

// ---- chain methods

func getBlockchainInfo(s *Server, ps []json.RawMessage) (any, error) {
	c := s.b.Chain
	tip := c.Tip()
	res := map[string]any{
		"chain":                s.b.Params.Name,
		"blocks":               tip.Height,
		"headers":              max(tip.Height, c.BestHeader().Height),
		"bestblockhash":        tip.Hash.String(),
		"difficulty":           Difficulty(tip.Header.Bits),
		"difficulties":         difficulties(c),
		"time":                 tip.Header.Time,
		"mediantime":           tip.MedianTimePast(),
		"verificationprogress": s.verificationProgress(),
		"initialblockdownload": s.isIBD(),
		"chainwork":            fmt.Sprintf("%064x", tip.Weight),
		"pruned":               c.Pruning(),
		"size_on_disk":         c.DiskUsage(),
		"txindex":              c.TxIndexEnabled(),
		"warnings":             s.warnings(),
	}
	if c.Pruning() {
		res["pruneheight"] = c.PruneHeight() + 1
	}
	if lf := c.LastFinal(); lf != nil {
		res["lastfinal"] = map[string]any{"hash": lf.Hash.String(), "height": lf.Height}
	} else {
		res["lastfinal"] = nil
	}
	res["devfund"] = devFundInfo(s.b.Params, tip.Height+1)
	return res, nil
}

// devFundInfo describes the network's development fund rule (SPEC §6.1) for a block at height.
func devFundInfo(p *consensus.Params, height int64) map[string]any {
	return map[string]any{
		"percent":          float64(consensus.DevFundNumerator) * 100 / float64(consensus.DevFundDenominator),
		"address":          p.DevFundAddress(),
		"script":           hex.EncodeToString(p.DevFundScript),
		"activationheight": p.DevFundHeight,
		"active":           p.DevFundActive(height),
	}
}

// devFundTemplateJSON is the "devfund" object of getblocktemplate / createauxblock: the mandatory coinbase output.
func devFundTemplateJSON(p *consensus.Params, amount int64) map[string]any {
	return map[string]any{
		"script":  hex.EncodeToString(p.DevFundScript),
		"address": p.DevFundAddress(),
		"amount":  amount,
		"percent": float64(consensus.DevFundNumerator) * 100 / float64(consensus.DevFundDenominator),
	}
}

func getBlockCount(s *Server, ps []json.RawMessage) (any, error) { return s.b.Chain.Height(), nil }

func getBestBlockHash(s *Server, ps []json.RawMessage) (any, error) {
	return s.b.Chain.Tip().Hash.String(), nil
}

func getBlockHash(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 1, 1, "getblockhash height"); err != nil {
		return nil, err
	}
	h, err := pInt(ps, 0)
	if err != nil {
		return nil, err
	}
	idx := s.b.Chain.AtHeight(h)
	if idx == nil {
		return nil, newErr(ErrInvalidParameter, "Block height out of range")
	}
	return idx.Hash.String(), nil
}

func (s *Server) blockIndex(ps []json.RawMessage, i int) (*consensus.BlockIndex, error) {
	h, err := hashParam(ps, i)
	if err != nil {
		return nil, err
	}
	idx := s.b.Chain.HaveBlock(h)
	if idx == nil {
		return nil, newErr(ErrInvalidAddress, "Block not found")
	}
	return idx, nil
}

func (s *Server) headerJSON(idx *consensus.BlockIndex) map[string]any {
	c := s.b.Chain
	conf := int64(-1)
	if c.InMainChain(idx.Hash) {
		conf = c.Height() - idx.Height + 1
	}
	h := idx.Header
	m := map[string]any{
		"hash":          idx.Hash.String(),
		"confirmations": conf,
		"height":        idx.Height,
		"version":       h.Version,
		"versionHex":    fmt.Sprintf("%08x", uint32(h.Version)),
		"algo":          types.AlgoName(idx.Algo),
		"auxpow":        idx.HasAuxPow,
		"merkleroot":    h.MerkleRoot.String(),
		"time":          h.Time,
		"mediantime":    idx.MedianTimePast(),
		"nonce":         h.Nonce,
		"bits":          fmt.Sprintf("%08x", h.Bits),
		"difficulty":    Difficulty(h.Bits),
		"chainwork":     fmt.Sprintf("%064x", idx.Weight),
	}
	if idx.Parent != nil {
		m["previousblockhash"] = idx.Parent.Hash.String()
	}
	if next := c.AtHeight(idx.Height + 1); next != nil && conf > 0 {
		m["nextblockhash"] = next.Hash.String()
	}
	final, _ := c.IsFinal(idx.Hash)
	m["final"] = final
	return m
}

func getBlockHeader(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 1, 2, "getblockheader hash [verbose=true]"); err != nil {
		return nil, err
	}
	idx, err := s.blockIndex(ps, 0)
	if err != nil {
		return nil, err
	}
	v, err := pVerbosity(ps, 1, 1)
	if err != nil {
		return nil, err
	}
	if v == 0 {
		return hex.EncodeToString(idx.Header.Bytes()), nil
	}
	return s.headerJSON(idx), nil
}

func getBlock(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 1, 2, "getblock hash [verbosity=1]"); err != nil {
		return nil, err
	}
	idx, err := s.blockIndex(ps, 0)
	if err != nil {
		return nil, err
	}
	v, err := pVerbosity(ps, 1, 1)
	if err != nil {
		return nil, err
	}
	raw, err := s.b.Chain.Store().GetBlockBytes(idx.Hash)
	if err != nil {
		return nil, newErr(ErrDatabase, "Block not available: %v", err)
	}
	if v == 0 {
		return hex.EncodeToString(raw), nil
	}
	b, err := types.DeserializeBlock(bytes.NewReader(raw))
	if err != nil {
		return nil, newErr(ErrDatabase, "corrupt block: %v", err)
	}
	m := s.headerJSON(idx)
	m["size"] = len(raw)
	m["nTx"] = len(b.Txs)
	if idx.Parent != nil {
		reward := consensus.BlockReward(idx.Parent, idx.Algo, s.b.Params)
		m["subsidy"] = Amount(reward)
		m["devfund"] = Amount(consensus.DevFundAt(idx.Height, reward, s.b.Params))
		if base := consensus.BaseSubsidyAt(idx.Height, s.b.Params); base > 0 {
			m["rewardmultiplier"] = float64(reward) / float64(base)
		}
	}
	if v >= 2 {
		var spent []store.SpentOutput
		if v >= 3 && idx.Height > 0 {
			if ur, err := s.b.Chain.Store().GetUndo(idx.Hash); err == nil {
				if u, err := store.DecodeUndo(ur); err == nil {
					spent = u.Spent
				}
			}
		}
		var txs []any
		k := 0
		for _, tx := range b.Txs {
			tj := s.txJSON(tx, idx)
			if v >= 3 && !tx.IsCoinbase() {
				// Verbosity 3: each input carries the output it spends (from the block's undo data).
				var in int64
				ok := true
				for _, vin := range tj["vin"].([]any) {
					if k >= len(spent) {
						ok = false
						break
					}
					e := spent[k].Entry
					k++
					in += e.Value
					vin.(map[string]any)["prevout"] = map[string]any{"generated": e.Coinbase, "height": e.Height,
						"value": Amount(e.Value), "scriptPubKey": scriptJSON(e.Script, s.b.Params)}
				}
				if ok {
					var out int64
					for _, o := range tx.Outputs {
						out += o.Value
					}
					tj["fee"] = Amount(in - out)
				}
			}
			txs = append(txs, tj)
		}
		m["tx"] = txs
	} else {
		var ids []string
		for _, tx := range b.Txs {
			ids = append(ids, tx.TxID().String())
		}
		m["tx"] = ids
	}
	if b.AuxPow != nil && b.Header.IsAuxPow() {
		ph, pprev, pheight := consensus.ParentInfo(b.AuxPow, idx.Algo)
		m["auxpowdata"] = map[string]any{
			"parentchaintag":    tagString(b.AuxPow.ParentChainTag),
			"parenthash":        ph.String(),
			"parentprevhash":    pprev.String(),
			"parentheight":      pheight,
			"parentheader":      hex.EncodeToString(b.AuxPow.ParentHeader),
			"parentcoinbase":    hex.EncodeToString(b.AuxPow.ParentCoinbase),
			"chainindex":        b.AuxPow.ChainIndex,
			"chainbranchlen":    len(b.AuxPow.ChainBranch),
			"coinbasebranchlen": len(b.AuxPow.CoinbaseBranch),
		}
	}
	return m, nil
}

func getDifficulty(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 0, 1, "getdifficulty [algo]"); err != nil {
		return nil, err
	}
	a, err := parseAlgo(ps, 0, -1)
	if err != nil {
		return nil, err
	}
	if a < 0 {
		return Difficulty(s.b.Chain.Tip().Header.Bits), nil
	}
	return Difficulty(s.b.Chain.NextBits(a)), nil
}

func getFinality(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 0, 1, "getfinality [hash]"); err != nil {
		return nil, err
	}
	c := s.b.Chain
	p := s.b.Params
	res := map[string]any{
		"finalitydepth":     p.FinalityDepth,
		"finalityperfamily": p.FinalityPerFamily,
		"finalityfamilies":  p.FinalityFamilies,
		// No block is final while the tip is below this height (mainnet: the first week).
		"finalitystartheight": p.FinalityStartHeight,
		"finalitystarted":     c.Height() >= p.FinalityStartHeight,
		"tipheight":           c.Height(),
	}
	if lf := c.LastFinal(); lf != nil {
		res["lastfinal"] = map[string]any{"hash": lf.Hash.String(), "height": lf.Height}
	} else {
		res["lastfinal"] = nil
	}
	if len(ps) == 1 {
		h, err := hashParam(ps, 0)
		if err != nil {
			return nil, err
		}
		final, idx := c.IsFinal(h)
		if idx == nil {
			return nil, newErr(ErrInvalidAddress, "Block not found")
		}
		res["hash"] = h.String()
		res["height"] = idx.Height
		res["final"] = final
		res["inmainchain"] = c.InMainChain(h)
		if c.InMainChain(h) {
			res["depth"] = c.Height() - idx.Height
		}
	}
	return res, nil
}

func registryEntryJSON(e consensus.RegistryEntry) map[string]any {
	return map[string]any{
		"tag":          tagString(e.Tag),
		"parenthash":   e.ParentHash.String(),
		"parentprev":   e.ParentPrev.String(),
		"parentheight": e.ParentHeight,
		"veinheight":   e.VeinHeight,
		"veinhash":     e.VeinHash.String(),
	}
}

func getParentRegistry(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 0, 2, "getparentregistry [tag] [count=100]"); err != nil {
		return nil, err
	}
	reg := s.b.Chain.Registry()
	if len(ps) == 0 {
		out := map[string]int{}
		for _, t := range reg.Tags() {
			out[tagString(t)] = len(reg.Entries(t))
		}
		return out, nil
	}
	ts, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	tag, err := tagFromString(ts)
	if err != nil {
		return nil, err
	}
	n := int64(100)
	if len(ps) == 2 {
		if n, err = pInt(ps, 1); err != nil {
			return nil, err
		}
	}
	es := reg.Entries(tag)
	if int64(len(es)) > n && n > 0 {
		es = es[int64(len(es))-n:]
	}
	out := make([]any, 0, len(es))
	for _, e := range es {
		out = append(out, registryEntryJSON(e))
	}
	return out, nil
}

func getParentAlerts(s *Server, ps []json.RawMessage) (any, error) {
	out := []any{}
	for _, a := range s.b.Chain.Registry().Alerts() {
		out = append(out, map[string]any{
			"tag":          tagString(a.Tag),
			"parentheight": a.ParentHeight,
			"depth":        a.Depth,
			"deep":         a.Deep,
			"old":          registryEntryJSON(a.Old),
			"new":          registryEntryJSON(a.New),
			// Detection time: header time of the Veinium block whose AuxPoW revealed the parent reorg.
			"detectedtime":   s.blockTime(a.New.VeinHash),
			"detectedheight": a.New.VeinHeight,
		})
	}
	return out, nil
}

// ---- mining

func getMiningInfo(s *Server, ps []json.RawMessage) (any, error) {
	c := s.b.Chain
	tip := c.Tip()
	algos := map[string]any{}
	for _, a := range nextEnabled(c) {
		bits := c.NextBits(a)
		t := consensus.CompactToBig(bits)
		algos[types.AlgoName(a)] = map[string]any{
			"id":            a,
			"parentformat":  types.AlgoParentFormat(a).String(),
			"difficulty":    Difficulty(bits),
			"bits":          fmt.Sprintf("%08x", bits),
			"target":        targetHexBE(t),
			"reward":        Amount(c.NextReward(a)),
			"rewardsat":     c.NextReward(a),
			"devfundsat":    consensus.DevFundAt(tip.Height+1, c.NextReward(a), s.b.Params),
			"family":        types.FamilyName(types.AlgoFamily(a)),
			"direct":        types.AlgoDirect(a),
			"networkhashps": NetworkHashPS(tip, a, 120),
		}
	}
	n, _ := s.mempoolInfo()
	return map[string]any{
		"blocks":       c.Height(),
		"difficulty":   Difficulty(c.Tip().Header.Bits),
		"difficulties": difficulties(c),
		"algos":        algos,
		"chainid":      s.b.Params.ChainID,
		"pooledtx":     n,
		"chain":        s.b.Params.Name,
		"devfund":      devFundInfo(s.b.Params, tip.Height+1),
		"warnings":     s.warnings(),
		// RandomX seed-cache DoS policy counters (monitoring: alert when cachebuilds grows by more than 3/hour).
		"randomx":    c.RandomXStats(),
		"lightcache": c.LightStats(),
	}, nil
}

func (s *Server) mempoolInfo() (int, int) {
	if s.b.Mempool == nil {
		return 0, 0
	}
	return s.b.Mempool.Info()
}

// auxBlockJSON: the node builds the coinbase, so "coinbasevalue" is what the requested address receives (reward +
// fees - development fund) and "devfund" reports the fund output already in the block (amount 0 before activation).
func auxBlockJSON(t *mining.Template, p *consensus.Params) map[string]any {
	return map[string]any{
		"hash":              t.Block.Hash().String(),
		"chainid":           p.ChainID,
		"previousblockhash": t.Block.Header.PrevBlock.String(),
		"coinbasevalue":     t.MinerValue(),
		"devfund":           devFundTemplateJSON(p, t.DevFund),
		"bits":              fmt.Sprintf("%08x", t.Block.Header.Bits),
		"height":            t.Height,
		"target":            targetHexBE(t.Target),
		"_target":           targetHexLE(t.Target),
		"algo":              types.AlgoName(t.Algo),
		"algoid":            t.Algo,
	}
}

func createAuxBlock(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 1, 2, "createauxblock address [algo=sha256d]"); err != nil {
		return nil, err
	}
	addr, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	pkh, err := s.decodeAddr(addr)
	if err != nil {
		return nil, err
	}
	algo, err := parseAlgo(ps, 1, types.AlgoSHA256D)
	if err != nil {
		return nil, err
	}
	if s.b.P2P != nil && len(s.b.P2P.Peers()) == 0 && s.b.Params.Name == "mainnet" {
		return nil, newErr(ErrClientNotConnected, "Veinium is not connected!")
	}
	t, err := s.b.Aux.Get(s.b.Chain, s.b.Mempool, algo, consensus.P2PKHScript(pkh))
	if err != nil {
		return nil, templateErr(err)
	}
	return auxBlockJSON(t, s.b.Params), nil
}

// DecodeAuxPow parses an AuxPoW in the Veinium layout (SPEC §3, types.AuxPow serialization) or, failing that, in
// the classic Namecoin layout (CMerkleTx parent coinbase + chain branch + parent header). tag is used for the
// Namecoin layout, which has no ParentChainTag field.
func DecodeAuxPow(raw []byte, tag [8]byte) (*types.AuxPow, error) {
	r := bytes.NewReader(raw)
	if a, err := types.DeserializeAuxPow(r); err == nil && r.Len() == 0 {
		return a, nil
	}
	return decodeNamecoinAuxPow(raw, tag)
}

func decodeNamecoinAuxPow(raw []byte, tag [8]byte) (*types.AuxPow, error) {
	r := bytes.NewReader(raw)
	if _, err := types.DeserializeTx(r); err != nil {
		return nil, fmt.Errorf("auxpow: parent coinbase: %w", err)
	}
	cbLen := len(raw) - r.Len()
	a := &types.AuxPow{ParentCoinbase: append([]byte(nil), raw[:cbLen]...), ParentChainTag: tag}
	var hashBlock [32]byte
	if _, err := r.Read(hashBlock[:]); err != nil {
		return nil, errors.New("auxpow: truncated")
	}
	readBranch := func() ([]types.Hash, uint32, error) {
		n, err := types.ReadVarInt(r)
		if err != nil || n > 64 {
			return nil, 0, errors.New("auxpow: bad branch")
		}
		br := make([]types.Hash, n)
		for i := range br {
			if _, err := r.Read(br[i][:]); err != nil {
				return nil, 0, errors.New("auxpow: truncated branch")
			}
		}
		var ib [4]byte
		if _, err := r.Read(ib[:]); err != nil {
			return nil, 0, errors.New("auxpow: truncated index")
		}
		return br, binary.LittleEndian.Uint32(ib[:]), nil
	}
	var err error
	if a.CoinbaseBranch, a.CoinbaseIndex, err = readBranch(); err != nil {
		return nil, err
	}
	if a.ChainBranch, a.ChainIndex, err = readBranch(); err != nil {
		return nil, err
	}
	// Namecoin layout: bitcoin80 / kawpow parents (80 or 124 bytes) or a Zcash-family header (140 + solution).
	rest := r.Len()
	if rest != consensus.ParentHeaderLenStd && rest != consensus.ParentHeaderLenKawPow && rest < 140+3 {
		return nil, fmt.Errorf("auxpow: parent header must be 80, 124 or a full Zcash header, got %d bytes", rest)
	}
	a.ParentHeader = make([]byte, rest)
	r.Read(a.ParentHeader)
	return a, nil
}

func submitAuxBlock(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 2, 3, "submitauxblock hash auxpowhex [parenttag]"); err != nil {
		return nil, err
	}
	h, err := hashParam(ps, 0)
	if err != nil {
		return nil, err
	}
	hx, err := pString(ps, 1)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(hx)
	if err != nil {
		return nil, newErr(ErrDeserialization, "auxpow: invalid hex")
	}
	var tag [8]byte
	if len(ps) == 3 {
		ts, err := pString(ps, 2)
		if err != nil {
			return nil, err
		}
		if tag, err = tagFromString(ts); err != nil {
			return nil, err
		}
	}
	t := s.b.Aux.Lookup(h)
	if t == nil {
		return nil, newErr(ErrInvalidParameter, "block hash unknown")
	}
	aux, err := DecodeAuxPow(raw, tag)
	if err != nil {
		s.log.Printf("rpc: submitauxblock %s: undecodable auxpow: %v", h, err)
		return "bad-auxpow: " + err.Error(), nil
	}
	if prev := s.b.Chain.HaveBlock(t.Block.Header.PrevBlock); prev == nil {
		return "bad-prevblk", nil // the template's parent was invalidated meanwhile
	}
	// Copy the template block so concurrent submissions do not race on the cached object.
	blk := *t.Block
	blk.AuxPow = aux
	perr := s.b.Chain.ProcessBlock(&blk)
	if perr == nil && s.b.Chain.InMainChain(h) {
		s.log.Printf("rpc: aux block %s accepted (algo %s, parent %q)", h, types.AlgoName(t.Algo), tagString(aux.ParentChainTag))
		return true, nil
	}
	reason := AuxRejectReason(perr)
	s.log.Printf("rpc: submitauxblock %s: %s", h, reason)
	return reason, nil
}

// AuxRejectReason maps a ProcessBlock result for a merged-mined block to a BIP22-style reason string:
// "duplicate", "duplicate-invalid", "inconclusive" (valid but not on the main chain, e.g. stale), "high-hash"
// (parent PoW above the Veinium target), "bad-auxpow" (proof structure), "bad-prevblk", or "rejected: <reason>".
func AuxRejectReason(err error) string {
	switch {
	case err == nil:
		return "inconclusive"
	case errors.Is(err, chain.ErrDuplicate):
		return "duplicate"
	case errors.Is(err, chain.ErrKnownInvalid):
		return "duplicate-invalid"
	case errors.Is(err, chain.ErrOrphan):
		return "bad-prevblk"
	case errors.Is(err, consensus.ErrAuxParentPow), errors.Is(err, consensus.ErrHighHash):
		return "high-hash"
	case errors.Is(err, consensus.ErrDevFund), errors.Is(err, consensus.ErrDevFundUnset):
		return "bad-cb-devfund"
	}
	for _, e := range []error{consensus.ErrAuxMissing, consensus.ErrAuxNonceNotZero, consensus.ErrAuxCoinbaseIndex,
		consensus.ErrAuxBranchTooLong, consensus.ErrAuxParentHeader, consensus.ErrAuxCoinbase, consensus.ErrAuxParentMerkle,
		consensus.ErrAuxNoMagic, consensus.ErrAuxMultipleMagic, consensus.ErrAuxRootMismatch, consensus.ErrAuxNoSizeNonce,
		consensus.ErrAuxMerkleSize, consensus.ErrAuxChainIndex, consensus.ErrAuxDataOnDirect} {
		if errors.Is(err, e) {
			return "bad-auxpow: " + e.Error()
		}
	}
	return "rejected: " + err.Error()
}

// getauxblock: Namecoin legacy interface. No params -> createauxblock with a wallet address; (hash, auxpow) ->
// submitauxblock.
func getAuxBlock(s *Server, ps []json.RawMessage) (any, error) {
	if len(ps) == 0 {
		if err := s.requireWallet(); err != nil {
			return nil, err
		}
		addr, err := s.b.Wallet.NewAddress()
		if err != nil {
			return nil, err
		}
		q, _ := json.Marshal(addr)
		return createAuxBlock(s, []json.RawMessage{q})
	}
	return submitAuxBlock(s, ps)
}

func getBlockTemplate(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 0, 1, `getblocktemplate {"algo":"sha256d"|"scrypt"}`); err != nil {
		return nil, err
	}
	algo := s.b.GBTAlgo
	if len(ps) == 1 {
		var req map[string]json.RawMessage
		if json.Unmarshal(ps[0], &req) == nil {
			if m, ok := req["mode"]; ok {
				var mode string
				json.Unmarshal(m, &mode)
				if mode != "" && mode != "template" {
					return nil, newErr(ErrInvalidParameter, "Invalid mode")
				}
			}
			if a, ok := req["algo"]; ok {
				v, err := parseAlgo([]json.RawMessage{a}, 0, algo)
				if err != nil {
					return nil, err
				}
				algo = v
			}
		} else {
			v, err := parseAlgo(ps, 0, algo)
			if err != nil {
				return nil, err
			}
			algo = v
		}
	}
	if !types.AlgoDirect(algo) {
		return nil, newErr(ErrInvalidParameter, "%s is merged-mined only: use createauxblock", types.AlgoName(algo))
	}
	if s.b.P2P != nil && len(s.b.P2P.Peers()) == 0 && s.b.Params.Name == "mainnet" {
		return nil, newErr(ErrClientNotConnected, "Veinium is not connected!")
	}
	t, err := mining.NewTemplate(s.b.Chain, s.b.Mempool, algo, false, []byte{0x51})
	if err != nil {
		return nil, templateErr(err)
	}
	b := t.Block
	pos := map[types.Hash]int{}
	for i, tx := range b.Txs[1:] {
		pos[tx.TxID()] = i + 1
	}
	txs := []any{}
	for i, tx := range b.Txs[1:] {
		var deps []int
		for _, in := range tx.Inputs {
			if j, ok := pos[in.Prev.TxID]; ok {
				deps = append(deps, j)
			}
		}
		if deps == nil {
			deps = []int{}
		}
		raw := tx.Bytes()
		txs = append(txs, map[string]any{
			"data": hex.EncodeToString(raw), "txid": tx.TxID().String(), "hash": tx.TxID().String(),
			"depends": deps, "fee": t.TxFees[i], "sigops": 0, "weight": 4 * len(raw),
		})
	}
	res := map[string]any{
		"version":           b.Header.Version,
		"rules":             []string{},
		"vbavailable":       map[string]any{},
		"vbrequired":        0,
		"capabilities":      []string{"proposal"},
		"previousblockhash": b.Header.PrevBlock.String(),
		"transactions":      txs,
		"coinbaseaux":       map[string]string{"flags": ""},
		"coinbasevalue":     t.CoinbaseValue(), // total of the coinbase outputs, devfund.amount included
		"devfund":           devFundTemplateJSON(s.b.Params, t.DevFund),
		"longpollid":        b.Header.PrevBlock.String() + fmt.Sprint(len(txs)),
		"target":            targetHexBE(t.Target),
		"mintime":           t.MinTime,
		"mutable":           []string{"time", "transactions", "prevblock"},
		"noncerange":        "00000000ffffffff",
		"sigoplimit":        80000,
		"sizelimit":         consensus.MaxBlockSize,
		"weightlimit":       4 * consensus.MaxBlockSize,
		"curtime":           b.Header.Time,
		"bits":              fmt.Sprintf("%08x", b.Header.Bits),
		"height":            t.Height,
		"algo":              types.AlgoName(algo),
		"chainid":           s.b.Params.ChainID,
	}
	if t.DevFund > 0 {
		// Mandatory coinbase output (SPEC §6.1), also in the "founder" shape that pool software already pays
		// (Miningcore HasFounderFee: payee + amount, deducted from coinbasevalue).
		res["founder"] = map[string]any{"payee": s.b.Params.DevFundAddress(),
			"script": hex.EncodeToString(s.b.Params.DevFundScript), "amount": t.DevFund}
		res["founder_payments_started"] = true
	}
	return res, nil
}

func submitBlock(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 1, 2, "submitblock hexdata"); err != nil {
		return nil, err
	}
	hx, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(hx)
	if err != nil {
		return nil, newErr(ErrDeserialization, "Block decode failed")
	}
	r := bytes.NewReader(raw)
	b, err := types.DeserializeBlock(r)
	if err != nil || r.Len() != 0 {
		return nil, newErr(ErrDeserialization, "Block decode failed")
	}
	return bip22(s.b.Chain.ProcessBlock(b), s.b.Chain, b.Hash()), nil
}

// bip22 maps a ProcessBlock result to BIP22 submitblock results (null = accepted).
func bip22(err error, c *chain.Chain, h types.Hash) any {
	switch {
	case err == nil:
		if c.InMainChain(h) {
			return nil
		}
		return "inconclusive" // valid but on a side branch
	case errors.Is(err, chain.ErrDuplicate):
		return "duplicate"
	case errors.Is(err, chain.ErrKnownInvalid):
		return "duplicate-invalid"
	case errors.Is(err, chain.ErrOrphan):
		return "inconclusive"
	case errors.Is(err, consensus.ErrDevFund), errors.Is(err, consensus.ErrDevFundUnset):
		return "bad-cb-devfund"
	}
	return "rejected: " + err.Error()
}

func generateToAddress(s *Server, ps []json.RawMessage) (any, error) {
	return generateToAddressCtx(context.Background(), s, ps)
}

// generateToAddressCtx stops searching when ctx ends (the client went away or gave up waiting): the node must not
// keep a CPU core busy for a caller that no longer listens.
func generateToAddressCtx(ctx context.Context, s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 2, 4, "generatetoaddress nblocks address [algo=sha256d] [aux=false]"); err != nil {
		return nil, err
	}
	if s.b.Params.Name == "mainnet" {
		return nil, newErr(ErrMethodNotFound, "generatetoaddress is only available on regtest/testnet")
	}
	n, err := pInt(ps, 0)
	if err != nil {
		return nil, err
	}
	if n < 0 || n > 10000 {
		return nil, newErr(ErrInvalidParameter, "nblocks out of range")
	}
	addr, err := pString(ps, 1)
	if err != nil {
		return nil, err
	}
	pkh, err := s.decodeAddr(addr)
	if err != nil {
		return nil, err
	}
	// Default: rotate sha256d/scrypt so MaxConsecutive is never hit.
	algo, err := parseAlgo(ps, 2, -1)
	if err != nil {
		return nil, err
	}
	aux := algo >= 0 && !types.AlgoDirect(algo)
	if len(ps) == 4 {
		v, err := pVerbosity(ps, 3, 0)
		if err != nil {
			return nil, err
		}
		aux = v != 0
	}
	hashes := []string{}
	for i := int64(0); i < n; i++ {
		a := algo
		if a < 0 {
			a = defaultGenerateAlgo(s.b.Chain, s.b.Params)
		}
		if ctx.Err() != nil {
			return nil, newErr(ErrMisc, "%v", errGenerateStopped)
		}
		h, err := mineBlock(ctx, s.b.Chain, s.b.Mempool, a, aux, consensus.P2PKHScript(pkh))
		if err != nil {
			return nil, newErr(ErrMisc, "%v", err)
		}
		hashes = append(hashes, h.String())
	}
	return hashes, nil
}

// defaultGenerateAlgo picks sha256d (cheapest on CPU) unless the last MaxConsecutive-1 blocks are all sha256d,
// in which case scrypt is used so the next block respects the max-consecutive rule.
func defaultGenerateAlgo(c *chain.Chain, p *consensus.Params) int {
	n := 0
	for x := c.Tip(); x != nil && x.Algo == types.AlgoSHA256D; x = x.Parent {
		n++
		if n >= p.MaxConsecutive-1 {
			return types.AlgoScrypt
		}
	}
	return types.AlgoSHA256D
}

// launchBlock builds, solves and submits block 1 of a network with a launch anchor (SPEC §6): the block every
// other block waits for. Anyone may call it, on any node, with the header of a Bitcoin block stamped at or after
// the launch time; the node checks the header, so its source need not be trusted. Block 1 is a sha256d block at
// the starting difficulty, which a CPU solves at once.
func launchBlock(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 2, 2, "launchblock bitcoinheaderhex address"); err != nil {
		return nil, err
	}
	hx, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	hdr, err := hex.DecodeString(strings.TrimSpace(hx))
	if err != nil || len(hdr) != consensus.BitcoinHeaderSize {
		return nil, newErr(ErrDeserialization, "the Bitcoin header must be %d bytes of hex (bitcoin-cli getblockheader <hash> false)", consensus.BitcoinHeaderSize)
	}
	addr, err := pString(ps, 1)
	if err != nil {
		return nil, err
	}
	pkh, err := s.decodeAddr(addr)
	if err != nil {
		return nil, err
	}
	c := s.b.Chain
	for {
		t, err := mining.NewLaunchTemplate(c, consensus.P2PKHScript(pkh), hdr)
		if err != nil {
			if errors.Is(err, mining.ErrBeforeLaunch) {
				return nil, templateErr(err)
			}
			return nil, newErr(ErrMisc, "%v", err)
		}
		b := t.Block
		stale, err := solveUnlessStale(b, 1<<32, func() bool { return c.Tip().Hash != b.Header.PrevBlock })
		if err != nil {
			return nil, newErr(ErrMisc, "%v", err)
		}
		if stale {
			continue // another block 1 arrived: NewLaunchTemplate now answers that the chain has started
		}
		if err := c.ProcessBlock(b); err != nil {
			return nil, newErr(ErrMisc, "%v", err)
		}
		return b.Hash().String(), nil
	}
}

// MineBlock builds, solves (CPU) and submits one block (regtest/testnet helper).
func MineBlock(c *chain.Chain, mp *mempool.Mempool, algo int, aux bool, payScript []byte) (types.Hash, error) {
	return mineBlock(context.Background(), c, mp, algo, aux, payScript)
}

// errGenerateStopped: the caller of generatetoaddress went away during the search.
var errGenerateStopped = errors.New("generatetoaddress: stopped, the client went away")

func mineBlock(ctx context.Context, c *chain.Chain, mp *mempool.Mempool, algo int, aux bool, payScript []byte) (types.Hash, error) {
	t, err := mining.NewTemplate(c, mp, algo, aux, payScript)
	if err != nil {
		return types.Hash{}, err
	}
	b := t.Block
	if aux {
		a, err := mining.FakeAuxPowForBlock(b, t.Target, "REGT", t.Height, 1<<32)
		if err != nil {
			return types.Hash{}, err
		}
		b.AuxPow = a
	} else {
		stale, err := solveUnlessStale(b, 1<<32, func() bool { return ctx.Err() != nil || c.Tip().Hash != b.Header.PrevBlock })
		if err != nil {
			return types.Hash{}, err
		}
		if ctx.Err() != nil {
			return types.Hash{}, errGenerateStopped
		}
		if stale {
			return mineBlock(ctx, c, mp, algo, aux, payScript)
		}
	}
	if err := c.ProcessBlock(b); err != nil {
		return types.Hash{}, err
	}
	return b.Hash(), nil
}

// solveUnlessStale grinds b's header nonce in short runs (SolveDirect continues from the nonce it stopped at) and
// gives up, returning true, as soon as stale reports that another block took this height: a slow CPU search must
// not keep working on an old parent.
func solveUnlessStale(b *types.Block, maxTries uint64, stale func() bool) (bool, error) {
	const run = 256
	for tries := uint64(0); tries < maxTries; tries += run {
		err := mining.SolveDirect(b, run)
		if err == nil {
			return false, nil
		}
		if !errors.Is(err, mining.ErrNoSolution) {
			return false, err
		}
		if stale() {
			return true, nil
		}
	}
	return false, mining.ErrNoSolution
}

// templateErr maps a template error to an RPC error. Before the announced launch the code is -10 (the code
// Bitcoin Core uses while it cannot hand out work yet), so pool software waits and asks again.
func templateErr(err error) *Error {
	if errors.Is(err, mining.ErrBeforeLaunch) || errors.Is(err, mining.ErrWaitingLaunchBlock) {
		return newErr(ErrInInitialDownload, "%v", err)
	}
	return newErr(ErrMisc, "%v", err)
}

// ---- network

func getNetworkInfo(s *Server, ps []json.RawMessage) (any, error) {
	in, out := 0, 0
	if s.b.P2P != nil {
		for _, p := range s.b.P2P.Peers() {
			if p.Info().Inbound {
				in++
			} else {
				out++
			}
		}
	}
	return map[string]any{
		"version":         10000,
		"subversion":      p2p.DefaultUserAgent,
		"protocolversion": p2p.ProtocolVersion,
		"connections":     in + out,
		"connections_in":  in,
		"connections_out": out,
		"networkactive":   s.b.P2P != nil,
		"localaddresses":  []any{},
		"relayfee":        Amount(mempool.DefaultMinRelayFee),
		"timeoffset":      s.timeOffset(),
		"warnings":        s.warnings(),
	}, nil
}

func (s *Server) timeOffset() int64 {
	if s.b.P2P == nil {
		return 0
	}
	return s.b.P2P.TimeOffset()
}

func getPeerInfo(s *Server, ps []json.RawMessage) (any, error) {
	out := []any{}
	if s.b.P2P != nil {
		for _, p := range s.b.P2P.Peers() {
			out = append(out, p.Info())
		}
	}
	return out, nil
}

func getConnectionCount(s *Server, ps []json.RawMessage) (any, error) {
	if s.b.P2P == nil {
		return 0, nil
	}
	return len(s.b.P2P.Peers()), nil
}

func addNode(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 1, 2, "addnode host:port [onetry]"); err != nil {
		return nil, err
	}
	if s.b.P2P == nil {
		return nil, newErr(ErrClientNotConnected, "P2P disabled")
	}
	a, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	if err := s.b.P2P.Connect(a); err != nil {
		return nil, newErr(ErrClientNotConnected, "%v", err)
	}
	return nil, nil
}

// ---- transactions

func scriptJSON(script []byte, p *consensus.Params) map[string]any {
	m := map[string]any{"hex": hex.EncodeToString(script)}
	if pkh, ok := consensus.ExtractP2PKH(script); ok {
		m["type"] = "pubkeyhash"
		m["address"] = consensus.EncodeAddress(pkh, p)
	} else if len(script) > 0 && script[0] == 0x6a {
		m["type"] = "nulldata"
	} else {
		m["type"] = "nonstandard"
	}
	return m
}

func (s *Server) txJSON(tx *types.Tx, in *consensus.BlockIndex) map[string]any {
	raw := tx.Bytes()
	vin := []any{}
	for _, i := range tx.Inputs {
		if tx.IsCoinbase() {
			vin = append(vin, map[string]any{"coinbase": hex.EncodeToString(i.ScriptSig), "sequence": i.Sequence})
			continue
		}
		vin = append(vin, map[string]any{"txid": i.Prev.TxID.String(), "vout": i.Prev.Index,
			"scriptSig": map[string]any{"hex": hex.EncodeToString(i.ScriptSig)}, "sequence": i.Sequence})
	}
	vout := []any{}
	fund := -1
	if tx.IsCoinbase() {
		fund = consensus.DevFundOutputIndex(tx, s.b.Params)
	}
	for n, o := range tx.Outputs {
		vo := map[string]any{"value": Amount(o.Value), "n": n, "scriptPubKey": scriptJSON(o.ScriptPubKey, s.b.Params)}
		if n == fund {
			vo["devfund"] = true // the coinbase output paying the development fund (SPEC §6.1)
		}
		vout = append(vout, vo)
	}
	m := map[string]any{
		"hex": hex.EncodeToString(raw), "txid": tx.TxID().String(), "hash": tx.TxID().String(), "size": len(raw),
		"version": tx.Version, "locktime": tx.LockTime, "vin": vin, "vout": vout,
	}
	if in != nil {
		m["blockhash"] = in.Hash.String()
		if s.b.Chain.InMainChain(in.Hash) {
			m["confirmations"] = s.b.Chain.Height() - in.Height + 1
		} else {
			m["confirmations"] = 0
		}
		m["time"] = in.Header.Time
		m["blocktime"] = in.Header.Time
	}
	return m
}

func getRawTransaction(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 1, 3, "getrawtransaction txid [verbose=false] [blockhash]"); err != nil {
		return nil, err
	}
	id, err := hashParam(ps, 0)
	if err != nil {
		return nil, err
	}
	v, err := pVerbosity(ps, 1, 0)
	if err != nil {
		return nil, err
	}
	var tx *types.Tx
	var idx *consensus.BlockIndex
	if s.b.Mempool != nil {
		tx = s.b.Mempool.Get(id)
	}
	if tx == nil {
		tx, idx, err = s.b.Chain.FindTx(id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, newErr(ErrInvalidAddress, "No such mempool or blockchain transaction")
			}
			return nil, newErr(ErrDatabase, "%v", err)
		}
	}
	if v == 0 {
		return hex.EncodeToString(tx.Bytes()), nil
	}
	res := s.txJSON(tx, idx)
	if idx == nil && s.b.Mempool != nil {
		if d := s.b.Mempool.Desc(id); d != nil {
			res["fee"] = Amount(d.Fee)
			res["confirmations"] = 0
		}
	}
	return res, nil
}

func sendRawTransaction(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 1, 2, "sendrawtransaction hexstring"); err != nil {
		return nil, err
	}
	hx, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(hx)
	if err != nil {
		return nil, newErr(ErrDeserialization, "TX decode failed")
	}
	r := bytes.NewReader(raw)
	tx, err := types.DeserializeTx(r)
	if err != nil || r.Len() != 0 {
		return nil, newErr(ErrDeserialization, "TX decode failed")
	}
	if s.b.Mempool == nil {
		return nil, newErr(ErrMisc, "mempool disabled")
	}
	if _, err := s.b.Mempool.Accept(tx); err != nil {
		switch {
		case errors.Is(err, mempool.ErrDuplicate):
			return tx.TxID().String(), nil
		case errors.Is(err, mempool.ErrInChain):
			return nil, newErr(ErrVerifyAlreadyChain, "Transaction already in block chain")
		case errors.Is(err, mempool.ErrMissing):
			return nil, newErr(ErrVerify, "bad-txns-inputs-missingorspent")
		}
		return nil, newErr(ErrVerifyRejected, "%v", err)
	}
	return tx.TxID().String(), nil
}

func getMempoolInfo(s *Server, ps []json.RawMessage) (any, error) {
	n, b := s.mempoolInfo()
	maxb := 0
	if s.b.Mempool != nil {
		maxb = s.b.Mempool.MaxBytes
	}
	orph := 0
	if s.b.Mempool != nil {
		orph = s.b.Mempool.OrphanCount()
	}
	return map[string]any{"loaded": true, "size": n, "bytes": b, "usage": b, "maxmempool": maxb, "orphans": orph,
		"mempoolminfee": Amount(mempool.DefaultMinRelayFee), "minrelaytxfee": Amount(mempool.DefaultMinRelayFee)}, nil
}

func getRawMempool(s *Server, ps []json.RawMessage) (any, error) {
	v, err := pVerbosity(ps, 0, 0)
	if err != nil {
		return nil, err
	}
	if s.b.Mempool == nil {
		return []string{}, nil
	}
	if v == 0 {
		out := []string{}
		for _, d := range s.b.Mempool.Txs() {
			out = append(out, d.ID.String())
		}
		return out, nil
	}
	out := map[string]any{}
	for _, d := range s.b.Mempool.Txs() {
		out[d.ID.String()] = map[string]any{"size": d.Size, "fee": Amount(d.Fee), "time": d.Added.Unix()}
	}
	return out, nil
}

// ---- wallet

func getNewAddress(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	label := ""
	if len(ps) > 0 && string(ps[0]) != "null" {
		var err error
		if label, err = pString(ps, 0); err != nil {
			return nil, err
		}
	}
	a, err := s.b.Wallet.NewAddress(label)
	if err != nil {
		return nil, walletErr(err)
	}
	return a, nil
}

func getBalance(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	minConf := int64(1)
	// Bitcoin signature: getbalance ("*" [minconf]).
	if len(ps) >= 2 {
		v, err := pInt(ps, 1)
		if err != nil {
			return nil, err
		}
		minConf = v
	} else if len(ps) == 1 {
		if v, err := pInt(ps, 0); err == nil {
			minConf = v
		}
	}
	bal, _ := s.b.Wallet.Balance(minConf)
	return Amount(bal), nil
}

func sendToAddress(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	if err := argCount(ps, 2, 5, "sendtoaddress address amount"); err != nil {
		return nil, err
	}
	addr, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	if _, err := s.decodeAddr(addr); err != nil {
		return nil, err
	}
	amt, err := pAmount(ps, 1)
	if err != nil {
		return nil, err
	}
	id, err := s.b.Wallet.Send(addr, amt)
	if err != nil {
		if errors.Is(err, wallet.ErrInsufficientFunds) || errors.Is(err, wallet.ErrLocked) || errors.Is(err, wallet.ErrKeypoolRanOut) {
			return nil, walletErr(err)
		}
		return nil, newErr(ErrVerifyRejected, "%v", err)
	}
	return id.String(), nil
}

// sendMany is Bitcoin's sendmany "" {"address":amount,...} [minconf] [comment]: one transaction, several recipients
// (recipient order kept), used by pool payouts. minconf and comment are accepted and ignored.
func sendMany(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	if err := argCount(ps, 2, 9, `sendmany "" {"address":amount,...}`); err != nil {
		return nil, err
	}
	pays, err := parsePayments(ps[1], func(addr string) error {
		_, err := s.decodeAddr(addr)
		return err
	})
	if err != nil {
		return nil, err
	}
	id, err := s.b.Wallet.SendMany(pays)
	if err != nil {
		if errors.Is(err, wallet.ErrInsufficientFunds) || errors.Is(err, wallet.ErrLocked) || errors.Is(err, wallet.ErrKeypoolRanOut) {
			return nil, walletErr(err)
		}
		return nil, newErr(ErrVerifyRejected, "%v", err)
	}
	return id.String(), nil
}

// parsePayments decodes the sendmany amounts object {"address":amount,...}: every address checked with
// checkAddr, amounts positive and exact (8 decimals), no duplicated address, at most wallet.MaxPayments entries,
// nothing after the closing brace.
func parsePayments(obj json.RawMessage, checkAddr func(string) error) ([]wallet.Payment, error) {
	dec := json.NewDecoder(bytes.NewReader(obj))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, newErr(ErrType, "amounts must be an object {\"address\":amount}")
	}
	var pays []wallet.Payment
	seen := map[string]bool{}
	for dec.More() {
		if len(pays) >= wallet.MaxPayments {
			return nil, newErr(ErrInvalidParameter, "too many recipients (max %d)", wallet.MaxPayments)
		}
		k, err := dec.Token()
		if err != nil {
			return nil, newErr(ErrType, "bad amounts object")
		}
		addr, _ := k.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, newErr(ErrType, "bad amounts object")
		}
		if err := checkAddr(addr); err != nil {
			return nil, err
		}
		if seen[addr] {
			return nil, newErr(ErrInvalidParameter, "Invalid parameter, duplicated address: %s", addr)
		}
		seen[addr] = true
		amt, err := pAmount([]json.RawMessage{raw}, 0)
		if err != nil {
			return nil, err
		}
		pays = append(pays, wallet.Payment{Address: addr, Amount: amt})
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, newErr(ErrType, "bad amounts object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, newErr(ErrType, "bad amounts object")
	}
	if len(pays) == 0 {
		return nil, newErr(ErrInvalidParameter, "no recipients")
	}
	return pays, nil
}

func validateAddress(s *Server, ps []json.RawMessage) (any, error) {
	if err := argCount(ps, 1, 1, "validateaddress address"); err != nil {
		return nil, err
	}
	addr, err := pString(ps, 0)
	if err != nil {
		return nil, err
	}
	pkh, derr := consensus.DecodeAddress(addr, s.b.Params)
	if derr != nil {
		return map[string]any{"isvalid": false, "address": addr, "error": derr.Error()}, nil
	}
	res := map[string]any{"isvalid": true, "address": addr,
		"scriptPubKey": hex.EncodeToString(consensus.P2PKHScript(pkh)), "isscript": false, "iswitness": false}
	if s.b.Wallet != nil {
		mine := s.b.Wallet.IsMine(pkh)
		res["ismine"] = mine
		res["iswatchonly"] = false
		if mine {
			res["pubkey"] = hex.EncodeToString(s.b.Wallet.PubKey(pkh))
			res["ischange"] = s.b.Wallet.IsChange(pkh)
		}
		if l := s.b.Wallet.Label(addr); l != "" {
			res["label"] = l
		}
	}
	return res, nil
}

func listUnspent(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	minConf, maxConf := int64(1), int64(9999999)
	var err error
	if len(ps) >= 1 {
		if minConf, err = pInt(ps, 0); err != nil {
			return nil, err
		}
	}
	if len(ps) >= 2 {
		if maxConf, err = pInt(ps, 1); err != nil {
			return nil, err
		}
	}
	filter := map[string]bool{}
	if len(ps) >= 3 {
		var as []string
		if err := json.Unmarshal(ps[2], &as); err != nil {
			return nil, newErr(ErrType, "addresses must be an array of strings")
		}
		for _, a := range as {
			if _, err := s.decodeAddr(a); err != nil {
				return nil, err
			}
			filter[a] = true
		}
	}
	out := []any{}
	for _, u := range s.b.Wallet.ListUnspent(minConf) {
		if u.Confirmations > maxConf || (len(filter) > 0 && !filter[u.Address]) {
			continue
		}
		out = append(out, map[string]any{
			"txid": u.OutPoint.TxID.String(), "vout": u.OutPoint.Index, "address": u.Address,
			"scriptPubKey": hex.EncodeToString(u.Script), "amount": Amount(u.Value), "confirmations": u.Confirmations,
			"spendable": u.Spendable, "solvable": true, "safe": true, "coinbase": u.Coinbase,
		})
	}
	return out, nil
}

func getWalletInfo(s *Server, ps []json.RawMessage) (any, error) {
	if err := s.requireWallet(); err != nil {
		return nil, err
	}
	w := s.b.Wallet
	bal, immature := w.Balance(1)
	res := map[string]any{"walletname": "wallet.dat", "walletversion": 2, "balance": Amount(bal),
		"unconfirmed_balance": Amount(w.PendingChange()), "immature_balance": Amount(immature), "txcount": w.TxCount(),
		"keypoolsize": w.KeypoolSize(), "paytxfee": Amount(w.FeeRate), "encrypted": w.IsEncrypted()}
	if w.IsEncrypted() {
		res["unlocked_until"] = w.UnlockedUntil().Unix()
		if w.UnlockedUntil().IsZero() {
			res["unlocked_until"] = 0
		}
	}
	return res, nil
}

// ---- control

func stop(s *Server, ps []json.RawMessage) (any, error) {
	if s.b.Shutdown != nil {
		go func() {
			time.Sleep(100 * time.Millisecond)
			s.b.Shutdown()
		}()
	}
	return "Veinium server stopping", nil
}

func help(s *Server, ps []json.RawMessage) (any, error) {
	if len(ps) > 0 {
		name, err := pString(ps, 0)
		if err != nil {
			return nil, err
		}
		if _, ok := s.handlers[name]; !ok {
			return "help: unknown command: " + name, nil
		}
		if u, ok := usage[name]; ok {
			return u, nil
		}
		return name, nil
	}
	var lines []string
	for _, n := range MethodNames() {
		if u, ok := usage[n]; ok {
			lines = append(lines, u)
		} else {
			lines = append(lines, n)
		}
	}
	return "Veinium (VNM) RPC commands:\n" + strings.Join(lines, "\n"), nil
}

func uptime(s *Server, ps []json.RawMessage) (any, error) {
	return int64(time.Since(s.b.Started).Seconds()), nil
}
