//go:build js && wasm

// Command wasm is the signing engine of the Veinium web wallet, compiled with GOOS=js GOARCH=wasm into
// webwallet/static/wallet.wasm (go run ./webwallet/build). It exposes globalThis.veiniumCore, a small API over
// webwallet/walletcore; every function returns a JSON string {"ok":true,"result":...} or {"ok":false,"error":"..."}
// (webwallet/static/js/core.js wraps it). The unlocked keys stay inside this WebAssembly instance's memory and
// are wiped by lock(). Nothing here performs network I/O.
package main

import (
	"encoding/json"
	"fmt"
	"syscall/js"
	"time"

	"github.com/Veinium/veinium/hd"
	"github.com/Veinium/veinium/internal/qr"
	"github.com/Veinium/veinium/webwallet/walletcore"
)

var session *walletcore.Session

func reply(v any, err error) any {
	if err != nil {
		b, _ := json.Marshal(map[string]any{"ok": false, "error": err.Error()})
		return string(b)
	}
	b, err := json.Marshal(map[string]any{"ok": true, "result": v})
	if err != nil {
		b, _ = json.Marshal(map[string]any{"ok": false, "error": err.Error()})
	}
	return string(b)
}

// fn wraps a Go function: argument count checked, panics turned into errors.
func fn(n int, f func(args []js.Value) (any, error)) js.Func {
	return js.FuncOf(func(this js.Value, args []js.Value) (res any) {
		defer func() {
			if r := recover(); r != nil {
				res = reply(nil, fmt.Errorf("internal error: %v", r))
			}
		}()
		if len(args) < n {
			return reply(nil, fmt.Errorf("expected %d arguments", n))
		}
		return reply(f(args))
	})
}

func needSession() error {
	if session == nil {
		return walletcore.ErrNoSession
	}
	return nil
}

func main() {
	api := map[string]any{
		"version": "1",
		"newMnemonic": fn(1, func(a []js.Value) (any, error) {
			return walletcore.NewMnemonic(a[0].Int())
		}),
		"checkMnemonic": fn(1, func(a []js.Value) (any, error) {
			return walletcore.CheckMnemonic(a[0].String())
		}),
		"suggest": fn(1, func(a []js.Value) (any, error) {
			return hd.Suggest(a[0].String(), 6), nil
		}),
		"isWord": fn(1, func(a []js.Value) (any, error) {
			_, ok := hd.WordIndex(a[0].String())
			return ok, nil
		}),
		// restore(mnemonic, passphrase, network): unlocks the wallet in this instance.
		"restore": fn(3, func(a []js.Value) (any, error) {
			s, err := walletcore.Open(a[0].String(), a[1].String(), a[2].String(), time.Now())
			if err != nil {
				return nil, err
			}
			session.Close()
			session = s
			return s.Info(), nil
		}),
		"lock": fn(0, func(a []js.Value) (any, error) {
			session.Close()
			session = nil
			return true, nil
		}),
		"isUnlocked": fn(0, func(a []js.Value) (any, error) { return session != nil, nil }),
		"deriveAddresses": fn(3, func(a []js.Value) (any, error) {
			if err := needSession(); err != nil {
				return nil, err
			}
			return session.Addresses(uint32(a[0].Int()), uint32(a[1].Int()), uint32(a[2].Int()))
		}),
		// buildAndSign(utxosJSON, outputsJSON, feeRate, changeAddr, changeIndex, sendMax)
		"buildAndSign": fn(4, func(a []js.Value) (any, error) {
			if err := needSession(); err != nil {
				return nil, err
			}
			var r walletcore.SendRequest
			if err := json.Unmarshal([]byte(a[0].String()), &r.UTXOs); err != nil {
				return nil, fmt.Errorf("utxos: %w", err)
			}
			if err := json.Unmarshal([]byte(a[1].String()), &r.Outputs); err != nil {
				return nil, fmt.Errorf("outputs: %w", err)
			}
			r.FeeRate = int64(a[2].Int())
			r.ChangeAddress = a[3].String()
			if len(a) > 4 && a[4].Type() == js.TypeNumber {
				r.ChangeIndex = uint32(a[4].Int())
			}
			if len(a) > 5 && a[5].Type() == js.TypeBoolean {
				r.SendMax = a[5].Bool()
			}
			return session.BuildAndSign(r)
		}),
		"validateAddress": fn(2, func(a []js.Value) (any, error) {
			if err := walletcore.ValidateAddress(a[0].String(), a[1].String()); err != nil {
				return nil, err
			}
			return true, nil
		}),
		"parseAmount": fn(1, func(a []js.Value) (any, error) { return walletcore.ParseAmount(a[0].String()) }),
		"formatAmount": fn(1, func(a []js.Value) (any, error) {
			return walletcore.FormatAmount(int64(a[0].Float())), nil
		}),
		"feeFor": fn(3, func(a []js.Value) (any, error) {
			return walletcore.FeeFor(a[0].Int(), a[1].Int(), int64(a[2].Int())), nil
		}),
		// summary(utxosJSON, feeRate): balances and the send-max amount.
		"summary": fn(2, func(a []js.Value) (any, error) {
			var us []walletcore.UTXO
			if err := json.Unmarshal([]byte(a[0].String()), &us); err != nil {
				return nil, err
			}
			maturity := 100
			if session != nil {
				maturity = session.Params().CoinbaseMaturity
			}
			c, p, i := walletcore.Balances(us, maturity)
			return map[string]int64{"confirmed": c, "pending": p, "immature": i,
				"max": walletcore.MaxSendable(us, int64(a[1].Int()), maturity)}, nil
		}),
		"qrSVG": fn(1, func(a []js.Value) (any, error) {
			q, err := qr.Encode([]byte(a[0].String()))
			if err != nil {
				return nil, err
			}
			return q.SVGColors("#0b0a09", "#fdf9f0"), nil
		}),
	}
	js.Global().Set("veiniumCore", js.ValueOf(api))
	if cb := js.Global().Get("onVeiniumCoreReady"); cb.Type() == js.TypeFunction {
		cb.Invoke()
	}
	select {}
}
