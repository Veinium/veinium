package rpc

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/Veinium/veinium/core/types"
)

// AuxBlock is the createauxblock result (SPEC §11).
type AuxBlock struct {
	Hash          string
	ChainID       uint32
	PrevHash      string
	CoinbaseValue int64 // value paid to the requested address (reward + fees - development fund)
	DevFund       int64 // development fund output already in the node-built coinbase (SPEC §6.1)
	Bits          uint32
	Height        int64
	Target        string
	Algo          int
}

// flexible decoders: the node may return numbers or strings for some fields.
func flexUint(raw json.RawMessage, hexDefault bool) (uint64, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		s = strings.TrimPrefix(strings.TrimSpace(s), "0x")
		if hexDefault {
			return strconv.ParseUint(s, 16, 64)
		}
		return strconv.ParseUint(s, 10, 64)
	}
	var f json.Number
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&f); err != nil {
		return 0, err
	}
	if i, err := f.Int64(); err == nil {
		return uint64(i), nil
	}
	fl, err := f.Float64()
	return uint64(fl), err
}

// CreateAuxBlock calls createauxblock address algo. algo is sent as its name ("sha256d", "scrypt", "kawpow").
func (c *Client) CreateAuxBlock(ctx context.Context, address string, algo int) (*AuxBlock, error) {
	var m map[string]json.RawMessage
	if err := c.Call(ctx, "createauxblock", &m, address, types.AlgoName(algo)); err != nil {
		return nil, err
	}
	ab := &AuxBlock{Algo: algo}
	_ = json.Unmarshal(m["hash"], &ab.Hash)
	_ = json.Unmarshal(m["previousblockhash"], &ab.PrevHash)
	_ = json.Unmarshal(m["target"], &ab.Target)
	if v, err := flexUint(m["chainid"], false); err == nil && v <= math.MaxUint32 {
		ab.ChainID = uint32(v)
	}
	if v, err := flexUint(m["coinbasevalue"], false); err == nil && v <= math.MaxInt64 {
		ab.CoinbaseValue = int64(v)
	}
	if raw, ok := m["devfund"]; ok {
		var df map[string]json.RawMessage
		if json.Unmarshal(raw, &df) == nil {
			if v, err := flexUint(df["amount"], false); err == nil && v <= math.MaxInt64 {
				ab.DevFund = int64(v)
			}
		}
	}
	if v, err := flexUint(m["height"], false); err == nil && v <= math.MaxInt64 {
		ab.Height = int64(v)
	}
	if v, err := flexUint(m["bits"], true); err == nil && v <= math.MaxUint32 {
		ab.Bits = uint32(v)
	}
	if raw, ok := m["algo"]; ok {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			if a, ok := types.AlgoFromName(s); ok {
				ab.Algo = a
			}
		} else if v, err := flexUint(raw, false); err == nil && v < uint64(types.NumAlgos) {
			ab.Algo = int(v)
		}
	}
	if ab.Hash == "" {
		return nil, fmt.Errorf("createauxblock: no hash in result")
	}
	return ab, nil
}

// SubmitAuxBlock calls submitauxblock hash auxpowhex. A false result is returned as (false, nil).
func (c *Client) SubmitAuxBlock(ctx context.Context, hash string, ap *types.AuxPow) (bool, error) {
	var raw json.RawMessage
	if err := c.Call(ctx, "submitauxblock", &raw, hash, hex.EncodeToString(ap.Bytes())); err != nil {
		return false, err
	}
	var ok bool
	if json.Unmarshal(raw, &ok) == nil {
		return ok, nil
	}
	// some nodes return null on success (like submitblock) or a reject reason string
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if s == "" {
			return true, nil
		}
		return false, fmt.Errorf("rejected: %s", s)
	}
	return string(raw) == "null" || len(raw) == 0, nil
}

func (c *Client) GetBlockCount(ctx context.Context) (int64, error) {
	var n int64
	err := c.Call(ctx, "getblockcount", &n)
	return n, err
}

func (c *Client) GetBestBlockHash(ctx context.Context) (string, error) {
	var s string
	err := c.Call(ctx, "getbestblockhash", &s)
	return s, err
}

func (c *Client) GetBlockHash(ctx context.Context, height int64) (string, error) {
	var s string
	err := c.Call(ctx, "getblockhash", &s, height)
	return s, err
}

// GetBlock fetches a block as raw hex (verbose=false) and decodes it with the shared types.
func (c *Client) GetBlock(ctx context.Context, hash string) (*types.Block, error) {
	var s string
	if err := c.Call(ctx, "getblock", &s, hash, false); err != nil {
		// tolerate verbosity as int
		if err2 := c.Call(ctx, "getblock", &s, hash, 0); err2 != nil {
			return nil, err
		}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return types.DeserializeBlock(bytes.NewReader(b))
}

// GetBlockVerbose returns the verbose JSON of a block.
func (c *Client) GetBlockVerbose(ctx context.Context, hash string) (map[string]interface{}, error) {
	var m map[string]interface{}
	err := c.Call(ctx, "getblock", &m, hash, true)
	return m, err
}

func (c *Client) GetNewAddress(ctx context.Context) (string, error) {
	var s string
	err := c.Call(ctx, "getnewaddress", &s)
	return s, err
}

// GetBalance returns the wallet balance in VNM (float as returned by the node).
func (c *Client) GetBalance(ctx context.Context) (float64, error) {
	var f float64
	err := c.Call(ctx, "getbalance", &f)
	return f, err
}

func (c *Client) SendToAddress(ctx context.Context, addr string, amount float64) (string, error) {
	var s string
	err := c.Call(ctx, "sendtoaddress", &s, addr, amount)
	return s, err
}

func (c *Client) SendRawTransaction(ctx context.Context, tx *types.Tx) (string, error) {
	var s string
	err := c.Call(ctx, "sendrawtransaction", &s, hex.EncodeToString(tx.Bytes()))
	return s, err
}

// GetRawTransaction returns the decoded transaction (verbose=false hex).
func (c *Client) GetRawTransaction(ctx context.Context, txid string) (*types.Tx, error) {
	var s string
	if err := c.Call(ctx, "getrawtransaction", &s, txid); err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return types.DeserializeTx(bytes.NewReader(b))
}

// Map calls a method returning a JSON object.
func (c *Client) Map(ctx context.Context, method string, params ...interface{}) (map[string]interface{}, error) {
	var m map[string]interface{}
	err := c.Call(ctx, method, &m, params...)
	return m, err
}

// Any calls a method returning anything.
func (c *Client) Any(ctx context.Context, method string, params ...interface{}) (interface{}, error) {
	var v interface{}
	err := c.Call(ctx, method, &v, params...)
	return v, err
}

// MempoolSize returns getmempoolinfo.size.
func (c *Client) MempoolSize(ctx context.Context) (int, error) {
	m, err := c.Map(ctx, "getmempoolinfo")
	if err != nil {
		return 0, err
	}
	if f, ok := m["size"].(float64); ok {
		return int(f), nil
	}
	return 0, fmt.Errorf("getmempoolinfo: no size")
}

// PeerCount returns len(getpeerinfo).
func (c *Client) PeerCount(ctx context.Context) (int, error) {
	var v []interface{}
	err := c.Call(ctx, "getpeerinfo", &v)
	return len(v), err
}
