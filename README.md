# Veinium (VNM)

[![Telegram chat](https://img.shields.io/badge/Telegram-chat-26A5E4?logo=telegram&logoColor=white)](https://t.me/veinium_chat) [![Telegram news](https://img.shields.io/badge/Telegram-news-26A5E4?logo=telegram&logoColor=white)](https://t.me/veinium_vnm) [![X](https://img.shields.io/badge/X-@veinium__vnm-000000?logo=x&logoColor=white)](https://x.com/veinium_vnm) [![Website](https://img.shields.io/badge/web-veinium.org-C9A227)](https://veinium.org)

**Mine what you want, earn VNM too, and help protect small chains against 51 % attacks.**

Veinium is a proof-of-work cryptocurrency written in pure Go. Its blocks are secured by several proof-of-work
algorithms at once: **five at the mainnet launch** (sha256d, scrypt, KawPow, X11, Groestl) and up to thirteen as the
others activate at announced heights (Equihash 200,9 and 144,5, RandomX, SHA-512/256d, Skein, Qubit, Odocrypt, FiroPoW).
VNM is mined **by algorithm, not by coin**. Whatever you mine today (ASIC, GPU or CPU), there are two ways to earn VNM:

- **Merged mining** with **any** coin that uses one of these algorithms, for example SHA-256d (Bitcoin, Bitcoin Cash,
  eCash, Namecoin, Syscoin...), Scrypt (Litecoin, Dogecoin, Pepecoin...), KawPow (Ravencoin, Neoxa, Satox...), X11
  (Dash...) or Groestl (Groestlcoin...). The parent coin changes nothing; the pool adds the VNM commitment, the same work
  counts for both chains, and you keep mining the coin you chose with VNM on top, at no extra hashing cost.
- **Direct mining** of VNM with the same algorithm, solo or in a pool, with no other coin involved.

No premine, no presale. Every VNM comes from block rewards: 97 % of each block subsidy (and all fees) goes to the
miner, 3 % to a protocol development fund written in the consensus rules and visible on-chain.

> Status: **mainnet release 1.0.0**. Mainnet mining starts on 2 January 2027 with the first Bitcoin block after
> 17:00 UTC; until then a mainnet node stays at height 0. The public testnet keeps running.
> The code name during development was "VEIN".

French version: [README.fr.md](README.fr.md). Design and economics: [WHITEPAPER.md](WHITEPAPER.md).
Exact consensus rules: [SPEC.md](SPEC.md).

Community: [Telegram news](https://t.me/veinium_vnm) · [Telegram chat](https://t.me/veinium_chat) · [X @veinium_vnm](https://x.com/veinium_vnm) · [website](https://veinium.org) ([official links](https://veinium.org/official-links/)).

Guides: [running a node](docs/running-a-node.md) (Windows, Linux, macOS, Docker) · [mining](docs/mining.md) ·
[RPC reference](docs/rpc.md) · [command-line reference](docs/cli.md) · [changelog](CHANGELOG.md) ·
[contributing](CONTRIBUTING.md).

## Why Veinium is different

| Feature | What it means |
|---|---|
| Multi-algo merged mining (AuxPoW) | Namecoin-compatible AuxPoW for **sha256d**, **scrypt**, **KawPow**, **X11** and **Groestl** parents at launch (13 algorithms in the code, see [docs/mining.md](docs/mining.md)). Pools add Veinium as an aux chain, next to Namecoin/Dogecoin-style aux chains. |
| LWMA per algorithm | Each algo has its own difficulty (LWMA-1, 45-block window, target 60 s × the number of enabled algos, so 300 s per algo with the five launch algos and one block per minute on average), so a hashrate swing on one algo does not disturb the others. |
| Geometric chain weight | The best chain is the one with the most *geometric* work across all algos, so hashrate on one algo alone cannot take over the chain. A miner far stronger than the network on two or three algos can still outweigh it (see [WHITEPAPER.md](WHITEPAPER.md) §5). At most 6 consecutive blocks of one algo. |
| Auto-balancing rewards | An algo that produced fewer than its fair share (1/N with N enabled algos) of the last 360 blocks pays up to 2x the base reward. An over-represented algo pays down to 0.5x. Expected emission does not change. |
| Multi-hardware finality | A block becomes final (never reorganized by the node) once 10 blocks are on top of it, with at least 2 blocks from each of 2 hardware families (ASIC and GPU). **On mainnet, no block is final before height 1,440 (about the first day).** |
| Parent-chain registry | Every merged-mined block records which parent block carried it. Nodes detect parent-chain reorgs (a possible 51 % attack on a small parent chain) and expose alerts over RPC. |
| Fair launch | 10 VNM base reward, halving every 1,051,200 blocks (about 2 years), hard cap 21,024,000 VNM. 3 % development fund taken from each subsidy (0.3 VNM of a 10 VNM block), inside the cap. |

## Launch fairness, in numbers

These are consensus rules in this repository, not promises:

- **No early mining.** Every mainnet block after genesis must be timestamped at or after 2027-01-02 17:00 UTC
  (`LaunchTime` 1798909200), and block 1 must contain the header of a Bitcoin block stamped at or after that time
  (`CheckLaunchAnchor`), which nobody can know in advance: no part of the chain can be computed before the launch,
  by the developers or by anyone else. Mining starts with the first Bitcoin block after 17:00 UTC, on average
  about ten minutes later. Limits: a Bitcoin miner may stamp its block up to two hours ahead, and forging such a
  header costs about half a Bitcoin block of work (WHITEPAPER, fair launch).
- **No premine, no presale, no ICO.** The genesis coinbase is unspendable; every coin comes from block rewards.
- **Launch emission envelope.** Total issuance can never exceed 200 VNM plus 12.5 VNM per minute since launch
  (`BaseSubsidy × (20 + ⌊t × 5 / 240⌋)`, t in seconds). That is at most 950 VNM after the first hour and about
  18,200 VNM after the first day (0.0045 % and 0.09 % of the cap). A large miner who arrives first earns nothing
  beyond the envelope.
- **No single algorithm can run the chain.** Five algorithms with their own difficulty, rewards balanced over the
  last 360 blocks, at most 6 consecutive blocks of one algorithm, and the best chain chosen by geometric work across
  all algorithms.
- **The development fund is visible.** 3 % of each subsidy goes to one fixed address published before launch; a block
  that does not pay it is invalid. Miners keep 97 % of the subsidy and 100 % of the fees.

## Security status

- Every hash function is checked against official test vectors; the repository has 100+ test files, fuzz tests, and
  CI on Linux and Windows with the race detector, an integration test and a reproducible-build check (macOS is
  built on every push; its tests are started by hand before a release).
- Releases are reproducible and their `SHA256SUMS` is signed with the Ed25519 release key (see
  [Verify a download](#verify-a-download)).
- New algorithms run on the public testnet first and activate on mainnet only at a height announced in advance.
- No independent security review has been done. The mainnet launches with the internal review and the reports of
  outside researchers only ([docs/security-review-2026-12.md](docs/security-review-2026-12.md)); the known limits are
  listed in [WHITEPAPER.md](WHITEPAPER.md) §5. Independent reviews are welcome. Report vulnerabilities privately: see
  [SECURITY.md](SECURITY.md).

## Build

Requirements: Go 1.27.5 or newer. No cgo. Two Go modules are used, both pinned in `go.sum`: `decred/dcrd/dcrec/secp256k1` (signatures) and `golang.org/x/crypto` (scrypt, RIPEMD-160).

Windows (PowerShell):

```powershell
git clone <repo-url> vein-core
cd vein-core
go build -o bin\veiniumd.exe .\cmd\veiniumd
go build -o bin\veinium-cli.exe .\cmd\veinium-cli
go build -o bin\vein-mergesim.exe .\cmd\vein-mergesim
go build -o bin\vein-loadtest.exe .\cmd\vein-loadtest
```

Linux / macOS:

```sh
git clone <repo-url> vein-core
cd vein-core
go build -o bin/veiniumd ./cmd/veiniumd
go build -o bin/veinium-cli ./cmd/veinium-cli
go build -o bin/vein-mergesim ./cmd/vein-mergesim
go build -o bin/vein-loadtest ./cmd/vein-loadtest
```

Tests:

```sh
go test -p 1 ./...                                                  # unit tests
go test -tags integration -timeout 30m ./tools/integration/         # 3-node regtest integration test
```

Reproducible release builds (all six platforms: Windows, Linux and macOS on amd64 and arm64):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Version 1.0.0 -VerifyReproducible   # Windows
```

```sh
VERIFY=1 scripts/release.sh 1.0.0                                                               # Linux / macOS
```

The sources come from `git archive` of the commit, so the same commit built with the same Go version gives the
same SHA-256 values on any machine. Compare your `SHA256SUMS` with the published one.

## Verify a download

Every release ships `SHA256SUMS` and `SHA256SUMS.sig`, an Ed25519 signature made with the Veinium release key.
The public key is [RELEASE-SIGNING-KEY.pub](RELEASE-SIGNING-KEY.pub) (also on veinium.org/dl/):

```
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAsEFaTc22LKYk+Sd252p3rQe3itNSY8Zq3M8T0GyG5n0=
-----END PUBLIC KEY-----
```

Fingerprint (SHA-256 of the DER public key):
`68D9 EB62 17F8 62AF A67F F2F6 1517 55E2 87B1 A5CC 6E60 B26A D72C 70A1 C979 6C3A`

With OpenSSL 3 (Linux, macOS, Git Bash on Windows), in the directory holding the downloads:

```sh
openssl pkey -pubin -in RELEASE-SIGNING-KEY.pub -outform DER | sha256sum     # must print the fingerprint above
openssl pkeyutl -verify -pubin -inkey RELEASE-SIGNING-KEY.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum --ignore-missing -c SHA256SUMS                                     # macOS: shasum -a 256 --ignore-missing -c
```

With Go, from a clone of this repository (checks the signature and the files listed in `SHA256SUMS`):

```sh
go run ./tools/sign verify -pub RELEASE-SIGNING-KEY.pub -in /path/to/SHA256SUMS -checkfiles
```

Windows PowerShell, hash of one file: `Get-FileHash .\veinium-<version>-windows-amd64.zip -Algorithm SHA256`.
Only trust the key whose fingerprint matches the one above (README, website and BitcoinTalk announcement).
macOS binaries are not notarized: after verifying, run `xattr -d com.apple.quarantine veiniumd veinium-cli` once.

## Run a node

```sh
bin/veiniumd -testnet -datadir ./data/testnet           # testnet: P2P 17740, RPC 17741 (127.0.0.1)
bin/veiniumd -regtest -datadir ./data/regtest           # local regtest: P2P 27740, RPC 27741
bin/veinium-cli -testnet -datadir ./data/testnet getblockchaininfo
```

| network | P2P port | RPC port | address prefix | magic |
|---|---|---|---|---|
| mainnet (launch 2027-01-02) | 7740 | 7741 | `V…` (version 0x46) | `f7 56 4e 4d` |
| testnet | 17740 | 17741 | `t…` (version 0x7f) | `f7 76 6e 33` |
| regtest | 27740 | 27741 | `t…` (version 0x7f) | `f7 72 6e 6d` |

Useful flags (`veiniumd -h` lists all of them): `-datadir`, `-port`, `-rpcport`, `-rpcuser`/`-rpcpassword`
(without them the node writes a cookie file `<datadir>/.cookie` that `veinium-cli` reads), `-addnode`,
`-connect`, `-listen=false`, `-nowallet`, `-gbtalgo`.

RPC listens on 127.0.0.1 by default. Do not expose it to the internet.

### Minimum release for each rule change

A node older than the release in the table refuses valid blocks from the height shown and stops following the
network. Upgrade before the height; if a node was left behind, upgrade it and run `veinium-cli clearbanned`.

| Network | From height | What starts | Minimum release |
|---------|-------------|-------------|-----------------|
| Public testnet | 3000 | Algorithms 8 to 12 and the 3 % development fund | 1.0.0-testnet6 |
| Public testnet | 3300 | Several KawPoW coins can merge-mine at once | 1.0.0-testnet9 |
| Public testnet | 5000 | Five rules of the December security review | 1.0.0-testnet13 |
| Public testnet | 12000 | Equihash proofs carry their commitment in a coinbase output | 1.0.0-testnet16 |
| Mainnet | genesis | All rules above apply from the first block | the mainnet release |

The current release is always the one to install: it also carries fixes that have no activation height.

## Desktop wallet (Veinium Wallet)

`veinium-wallet` serves its user interface (English / French) on 127.0.0.1 (random port, single-use launch link,
session token checked on every request, strict CSP, no external resource) and opens it in the system browser.
It drives `veiniumd` over JSON-RPC with the node's cookie, and can start `veiniumd` itself ("Run a node for me")
when it finds it next to its own executable.

```powershell
go build -ldflags "-s -w -H windowsgui" -o bin\veinium-wallet.exe .\cmd\veinium-wallet   # no console window
bin\veinium-wallet.exe -testnet            # -regtest, -datadir, -rpcport, -runnode, -walletdir, -nobrowser
```

Pages: overview (balances, sync, peers, per-algo difficulty/reward/hash rate), send (address validation, fee
estimate, confirmation step), receive (labelled addresses, QR code, payment link), transactions (paging, filters,
details), security (encrypt, unlock with timeout, lock, change passphrase, backup to a chosen path) and mining
(`getmininginfo`; "mine 1 block" on testnet/regtest). Tests: `go test ./walletui/` (handlers against a fake node)
and `go test -tags integration ./walletui/` (real regtest node, ports 27950/27951; `VEIN_WALLET_SHOTS=<dir>`
also takes headless Chrome/Edge screenshots).

The logo is generated from the official artwork by `go run ./tools/walletlogo -in <logo> -out walletui/web/static
-syso cmd/veinium-wallet/rsrc_windows_amd64.syso` (Windows icon included); replace the input to swap it.

## Web wallet (phone and browser, no install)

`cmd/veinium-webwallet` serves an installable web app (PWA) for people who will not run a node or a terminal:
create a wallet (12-word recovery phrase, backup check, password), restore from 12/24 words, receive (QR code),
send (address check, fee preview, review), history and settings. Keys are generated and kept on the device,
encrypted (AES-GCM, PBKDF2 600k); transactions are built and signed in the browser by the Go code in
`webwallet/walletcore` compiled to WebAssembly. The server only serves the app and relays public chain data and
signed transactions to the explorer (`/api/address/{a}/utxo`, `/api/wallet/sync`, `/api/fee`, `/api/tx/broadcast`).

```powershell
go run ./webwallet/build                                             # wallet.wasm + wasm_exec.js
go build -o bin\veinium-webwallet.exe .\cmd\veinium-webwallet
bin\veinium-webwallet.exe -testnet http://127.0.0.1:18090            # explorer URL; open http://127.0.0.1:8095
```

BIP39/BIP32/BIP44, path `m/44'/5656141'/0'` (coin type provisional, SPEC.md §13). Security and threat model,
self-hosting and store apps: [webwallet/README.md](webwallet/README.md).

## Quick 3-node local testnet

The scripts build the binaries, start 3 regtest nodes on 127.0.0.1, connect them, merge-mine every algo with
the simulator, run the load tests, write a markdown report and then stop **only** the processes they started.

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File scripts\testnet-local.ps1 -Minutes 3 -Fresh `
  -DataRoot .\data -ReportDir .\reports
```

```sh
# Linux / Git Bash
NETWORK=regtest MINUTES=3 FRESH=1 DATA_ROOT=./data REPORT_DIR=./reports scripts/testnet-local.sh
```

Each node is capped with `GOMEMLIMIT=400MiB` and `GOMAXPROCS=2` by default.

## RPC overview

JSON-RPC 1.0 and 2.0 over HTTP POST with basic auth. Method names follow Bitcoin Core where one exists.
The full reference is in [node/rpc/README.md](node/rpc/README.md).

| area | methods |
|---|---|
| chain | `getblockchaininfo`, `getblockcount`, `getbestblockhash`, `getblockhash`, `getblock`, `getblockheader`, `getdifficulty [algo]` |
| mining | `getmininginfo` (per-algo difficulty and next reward), `createauxblock`, `submitauxblock`, `getauxblock`, `getblocktemplate`, `submitblock` |
| wallet | `getnewaddress`, `getbalance`, `sendtoaddress`, `validateaddress`, `listunspent`, `getwalletinfo` |
| tx / mempool | `getrawtransaction`, `sendrawtransaction`, `getmempoolinfo`, `getrawmempool` |
| Veinium-specific | `getfinality [hash]`, `getparentregistry [tag]`, `getparentalerts` |
| network | `getnetworkinfo`, `getpeerinfo`, `getconnectioncount`, `addnode`, `stop` |

## Mining via merged mining (pool operators)

Veinium uses the same AuxPoW flow as Namecoin. If your pool software already merge-mines Namecoin or Dogecoin,
adding Veinium is a configuration change.

1. Run `veiniumd` with a wallet or a payout address and RPC credentials.
2. For each parent job, call `createauxblock <payout-address> <algo>` with `algo` = `sha256d`, `scrypt`,
   `kawpow`, `x11` or `groestl` (and the later algos once active, `getmininginfo` lists them). You get `hash`, `chainid` (0x564E = 22094), `target`, `bits`, `height`, `coinbasevalue` (what your
   address receives) and `devfund` (the 3 % development fund output the node already put in the coinbase).
3. Put the merged-mining commitment in the parent coinbase scriptSig:
   `fa be 6d 6d` ‖ aux merkle root (with Veinium alone: the `hash` as returned) ‖ merkleSize (u32 LE) ‖
   merkleNonce (u32 LE). With several aux chains, Veinium's slot is Namecoin's `getExpectedIndex` with chain id
   0x564E.
4. When a parent share's PoW hash is at or below the Veinium `target`, call
   `submitauxblock <hash> <auxpow-hex>`. Both the Veinium AuxPoW layout (with an 8-byte parent-chain tag) and the
   classic Namecoin `CAuxPow` layout are accepted. Pass the parent tag (for example `LTC`) as a third parameter
   with the Namecoin layout so the parent-chain registry knows which chain carried the block.

| algo | parent chains | parent header |
|---|---|---|
| sha256d | Bitcoin-family SHA256d chains | 80 bytes |
| scrypt | Litecoin-family scrypt(1024,1,1,32) chains | 80 bytes |
| kawpow | Ravencoin-family KawPow chains | 80-byte header ‖ nHeight ‖ nNonce64 ‖ mixHash (124 bytes) |
| x11 | Dash-family X11 chains | 80 bytes |
| groestl | Groestlcoin | 80 bytes |

Direct (solo, non-merged) mining is possible for sha256d, scrypt, x11 and groestl via `getblocktemplate` / `submitblock`. For groestl the miner must build the merkle root with sha256d (cpuminer-opt `-a dmd-gr`, not `-a groestl`): see docs/mining.md. Your
coinbase must include the template's `devfund` output (`script`, `amount`) out of `coinbasevalue`; blocks without
it are rejected with `bad-cb-devfund` (see [docs/mining.md](docs/mining.md)).
KawPow is merged-mining only in v1.

You can test your integration against a local regtest node with the simulator:

```sh
bin/vein-mergesim -rpc http://127.0.0.1:27741 -rpcuser u -rpcpass p -algos sha256d,scrypt,kawpow,x11,groestl -duration 2m
```

## Repository layout

| path | content |
|---|---|
| `pow/` | the 13 proof-of-work algorithms in pure Go (official test vectors and real parent-chain blocks) |
| `core/types` | headers, AuxPoW, transactions, blocks, serialization, merkle trees |
| `consensus/` | parameters, LWMA, rewards, chain weight, finality, AuxPoW validation, parent registry |
| `node/` | storage, UTXO set, mempool, P2P, JSON-RPC, wallet, mining |
| `cmd/` | `veiniumd`, `veinium-cli`, `veinium-wallet`, `vein-mergesim`, `vein-loadtest` |
| `walletui/` | Veinium Wallet: local UI server, JSON API over veiniumd's wallet RPC, embedded web app |
| `hd/` | BIP39 recovery phrases, BIP32 keys, BIP44 accounts |
| `webwallet/` | web wallet (PWA): wasm signing engine, static app, server; `cmd/veinium-webwallet` |
| `tools/` | merged-mining simulator, load tester, local cluster helpers, integration tests |
| `scripts/` | local 3-node testnet, reproducible release builds, Docker entry point (PowerShell and bash) |
| `docs/` | guides (node, mining) and the generated RPC / command-line references |

## Community and official links

| Channel | Link |
|---|---|
| Announcements (Telegram) | https://t.me/veinium_vnm |
| Chat (Telegram) | https://t.me/veinium_chat |
| X | https://x.com/veinium_vnm |
| Website | https://veinium.org |
| Official links (check here before trusting any account) | https://veinium.org/official-links/ |
| Contact | contact@veinium.org |

The team never sends the first direct message, never asks for funds or a "validation fee", and never asks for a
recovery phrase or private keys. VNM is its own blockchain, not a token on another chain.

## License

MIT. See [LICENSE](LICENSE).
