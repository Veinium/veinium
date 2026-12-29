# Veinium Wallet (web / installable app)

A non-custodial wallet for VNM, the Veinium proof-of-work cryptocurrency, that runs in any modern browser on a
phone or a computer and can be installed to the home screen (PWA). Nothing to install from a terminal.

- **Create** a wallet: 12-word recovery phrase (BIP39), a 3-word backup check, then a password for this device.
- **Restore** from 12 or 24 words (optional BIP39 passphrase), with word suggestions and paste support.
- **Balance** split into available, pending (unconfirmed) and immature (mined, waiting for 100 blocks).
- **Receive**: the first unused address, a QR code (`veinium:<address>`), copy, and new addresses (gap limit 20).
- **Send**: address check (wrong network detected), MAX, normal or fast fee with a preview, then a review step.
- **History** with links to the explorer. **Settings**: show the phrase again (password required), change the
  password, testnet/mainnet, auto-lock delay, remove the wallet. Before the mainnet launch time a mainnet wallet
  shows its addresses only (to give to a pool or a miner): no balance is read and nothing can be signed.

## How it works

```
 phone / browser                                   wallet server (cmd/veinium-webwallet)       explorer        node
 ┌──────────────────────────────────────┐          ┌──────────────────────────────────┐      ┌──────────┐   ┌──────────┐
 │ app.js (UI)                          │  static  │ static files + wallet.wasm       │      │          │   │          │
 │ vault.js: IndexedDB, AES-GCM, PBKDF2 │ ◄─────── │ /config.json                     │      │          │   │          │
 │ wallet.wasm (Go): BIP39/32/44,       │  /api/*  │ /api/<net>/… allowlisted proxy ──┼────► │ /api/…   │──►│ RPC      │
 │   build + sign, address checks, QR   │ ───────► │ (no Origin/Cookie forwarded)     │      │          │   │          │
 └──────────────────────────────────────┘          └──────────────────────────────────┘      └──────────┘   └──────────┘
```

- `hd/`: BIP39 (official English wordlist, SHA-256 checked at start-up), BIP32 on secp256k1, BIP44 accounts.
- `webwallet/walletcore/`: everything the wallet decides, in Go: networks and the mainnet gate, address and
  amount parsing, balances, coin selection, change, fees, signing (`consensus.SignP2PKH`, RFC 6979, low-S) and a
  self-verification of every signature before the transaction is returned. It is compiled to WebAssembly
  (`webwallet/wasm`) and tested natively, so the browser runs the same code as the tests and the e2e run.
- `webwallet/static/`: plain HTML/CSS/JS, no framework, no CDN, no external font, no analytics.
- `webwallet/server.go` + `cmd/veinium-webwallet`: serves the app (embedded), `/config.json`, and proxies a small
  allowlist of explorer endpoints: `GET address/{a}/utxo`, `GET fee`, `GET status`, `GET tx/{id}`,
  `POST wallet/sync`, `POST tx/broadcast`. Mainnet requests are refused before the launch time (the app does not
  send any: before the launch it only derives mainnet addresses on the device).
- Explorer additions used by the wallet (`explorer/wallet.go`): UTXOs with height/confirmations/coinbase flag,
  a batch sync of up to 200 addresses (balances, pending, history), a fee estimate, and broadcast through the
  node's `sendrawtransaction` with clear error messages. POSTs are rate-limited per IP and accept cross-origin
  requests only from `-corsorigins`.

Derivation: `m/44'/5656141'/0'/{0 receive, 1 change}/i` on mainnet (coin type **provisional**, see SPEC.md §13),
`m/44'/1'/0'/…` on testnet and regtest. The same phrase gives different addresses on each network.

## Build and run

```powershell
go run ./webwallet/build                       # builds static/wallet.wasm (~6.8 MB, ~2.3 MB gzipped) + wasm_exec.js
go build -o bin\veinium-webwallet.exe .\cmd\veinium-webwallet
bin\veinium-webwallet.exe -testnet http://127.0.0.1:18090     # explorer of the testnet node
# open http://127.0.0.1:8095
```

`wallet.wasm` and `wasm_exec.js` are build outputs (git-ignored) and are embedded in the binary: build them
before `go build`. Flags: `-listen`, `-testnet/-mainnet/-regtest <explorer URL>`, `-*-public <explorer URL shown in
links>`, `-default`, `-origins`, `-hsts`, `-trustproxy`, `-static <dir>` (serve files from disk while developing).

Browsers only give secure storage (WebCrypto, IndexedDB, service worker) to HTTPS pages and to `localhost`: in
production the wallet must be served over HTTPS.

## Security model

**The keys never leave the device.** The recovery phrase is generated in the browser (`crypto.getRandomValues`
through Go's `crypto/rand`), shown once, and stored only encrypted:

| item | where | protection |
|---|---|---|
| recovery phrase (+ optional passphrase) | IndexedDB `veinium-wallet` / `kv` / `vault` | AES-256-GCM, key = PBKDF2-HMAC-SHA256(password, 16-byte random salt, **600 000** iterations), non-extractable WebCrypto key, 12-byte random IV, AAD `veinium-webwallet\|vault\|v1` |
| settings (network, auto-lock delay, backup done, scan depth) | IndexedDB `settings` | none (no secret) |
| private keys | wasm memory only, while unlocked | derived on unlock, zeroed on lock / auto-lock |

- Nothing secret is sent anywhere: requests carry addresses and signed transactions only. The xpub is not sent.
- The password never leaves the page and cannot be recovered; forgetting it means restoring from the phrase.
- Auto-lock after 1, 5, 15 or 30 minutes of inactivity (default 5), and on return if the tab slept past the delay.
- Strict CSP: `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; frame-ancestors
  'none'`, no inline script or style. Plus `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`,
  COOP/CORP same-origin, a restrictive `Permissions-Policy`, and HSTS with `-hsts`.
- Data from the network is never inserted as HTML; the QR SVG is generated by the wasm engine from a derived
  address.
- Every input the wallet signs must belong to the derivation path it claims; the change address must equal the
  wallet's own change address at the given index; fee rates are bounded (1 000 – 1 000 000 sat/kB); dust change
  goes to the fee; the result is deserialized again and every signature verified before broadcast.
- Fetches use `credentials: 'omit'`, `no-referrer`, `no-store`. The proxy removes Origin, Referer and Cookie and
  never forwards CORS headers. POSTs through the proxy are accepted only from the wallet's own origin (plus
  `-origins`) and bodies are capped at 256 KB.
- The service worker caches only the app shell (pages, scripts, styles, fonts, `wallet.wasm`) so the wallet
  opens offline; it never caches `/api/`.

## Threat model

| threat | effect | mitigation |
|---|---|---|
| Lost or stolen phone / laptop | attacker gets the encrypted vault | password + 600k PBKDF2; auto-lock; restore elsewhere from the phrase and move the coins. Use a long password. |
| Someone sees the recovery phrase | full loss of the coins | creation flow: 3 warnings to accept, phrase hidden until "Show", backup check; never asked for again except in Settings behind the password |
| Malicious or compromised wallet server | could serve modified JavaScript that steals the phrase | **the main risk of every web wallet.** Serve only from `wallet.veinium.org` over HTTPS with HSTS; self-host from source; publish the SHA-256 of `wallet.wasm` and `app.js` printed by `go run ./webwallet/build`; native store apps (below) ship the code inside the app. |
| Malicious or wrong explorer | can hide coins, invent unconfirmed coins, refuse broadcasts | it cannot spend: keys never reach it, signatures cover outputs. Legacy SIGHASH does not commit to input amounts, so an explorer lying about an input's value could make the real fee higher than the preview. Run your own explorer for large amounts; next step: verify each input against its full previous transaction before signing. |
| XSS / third-party script | phrase theft | no third-party code, strict CSP without `unsafe-inline`, no HTML from the network |
| Phishing copy of the site | user types the phrase into it | the wallet never asks for the phrase except to restore; users should bookmark/install the app |
| Clipboard hijackers (malware) | address replaced on paste | the review screen shows the full address to check; address checksum + network validated |
| Privacy | the server sees which addresses belong together and the client IP | inherent to a light wallet; self-host the stack, or use Tor/VPN |
| Server rate limits | a client floods the explorer | per-IP token buckets on the explorer (`-broadcastrate/-broadcastburst` for broadcasts); behind nginx use `-trustproxy` on both servers |

## Self-hosting / going live on wallet.veinium.org

1. On the server that runs the explorer for each network: `veinium-explorer ... -listen 127.0.0.1:8090
   -trustproxy` (testnet explorer on its own port).
2. Run the wallet server next to it, as a service:
   `veinium-webwallet -listen 127.0.0.1:8095 -testnet http://127.0.0.1:18090 -mainnet http://127.0.0.1:8090
   -hsts -trustproxy`. With `-mainnet` set, mainnet is the network selected on first use; its API only opens at
   the launch time (2027-01-02 17:00 UTC), no restart needed, and the mainnet explorer need not run before then.
3. DNS: `wallet.veinium.org` A/AAAA → the web server (the certificate already exists).
4. nginx: replace the current redirect in the `wallet.veinium.org` 443 server block with:

```nginx
location / {
    proxy_pass http://127.0.0.1:8095;
    proxy_http_version 1.1;
    proxy_set_header Host $host;                                   # origin check of POSTs
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;   # the wallet server reads the last entry
    proxy_set_header X-Forwarded-Proto https;
    client_max_body_size 300k;
    proxy_read_timeout 30s;
}
```

   Do not add security headers in nginx: the wallet server sends them (duplicates would conflict).
5. Check: `curl -sI https://wallet.veinium.org/` shows the CSP; `/config.json` lists the networks; open it on a
   phone, create a testnet wallet, receive from a faucet/miner, send back.

## Native apps (App Store / Play Store)

The PWA already installs from the browser ("Add to Home Screen" on iOS, "Install app" on Android/desktop). For
store listings:

- Wrap `webwallet/static` (with `wallet.wasm`) in **Capacitor** (iOS + Android). The code ships inside the app, so
  the "compromised server" risk disappears; `/api` calls go to `https://wallet.veinium.org/api/...` (add the app
  origin, e.g. `capacitor://localhost`, to `-origins`).
- Store the vault with the platform keystore (Keychain / Android Keystore via a Capacitor secure-storage plugin)
  in addition to the password, and enable biometric unlock.
- Accounts: Apple Developer Program (99 USD/year, organisation account needs a D-U-N-S number) and Google Play
  Console (25 USD once). Both stores require a privacy policy URL and crypto-wallet declarations; Apple reviews
  wallets as "cryptocurrency" apps (organisation account, no in-app purchase for coins).
- Same code, same tests: `walletcore` unit tests, the regtest e2e and the browser flows.

## Desktop wallet

`veinium-wallet` (walletui) drives the node's own wallet over RPC; its keys use the node wallet's derivation
(`veinium-wallet-key/` HMAC chain), not BIP39/BIP44. Importing a recovery phrase there needs a new key source in
`node/wallet` (BIP44 account + gap-limit rescan), which belongs to the node wallet work and is left as the next
step. Until then the same phrase can be used in this app on a desktop browser.

## Tests

```powershell
go test ./hd/ ./webwallet/... ./explorer/                     # vectors, walletcore, server, explorer API
go run ./webwallet/build
go test -tags integration -v -run TestWalletE2E ./webwallet/  # regtest node + explorer + wallet server
# browser flows (one headless Chrome/Edge, screenshots at 390 and 1440 px):
$env:VNM_WEBWALLET_HOLD="$env:TEMP\ww-hold.txt"; go test -tags integration -run TestWalletE2E -timeout 20m ./webwallet/   # in a second terminal
node webwallet/e2e/browser.mjs $env:TEMP\ww-hold.txt <screenshots dir> <path to node_modules\puppeteer-core> <chrome.exe>
```

Fonts: Playfair Display, Inter and Geist Mono, under the SIL Open Font License 1.1. The logo is the Veinium O4-C
artwork.
