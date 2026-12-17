# Veinium explorer

`veinium-explorer` is the block explorer for Veinium (VNM). It is one Go binary and uses only the standard
library. It follows a `veiniumd` node over JSON-RPC, keeps its own small index (address balances and
history, tx locations) and serves server-rendered pages plus a JSON API.

```
go build -o bin/veinium-explorer.exe ./cmd/veinium-explorer

veinium-explorer -rpc http://127.0.0.1:7741/ -rpccookie %APPDATA%\Veinium\mainnet\.cookie -listen 127.0.0.1:8090
veinium-explorer -rpc http://127.0.0.1:27741/ -rpcuser u -rpcpassword p -datadir explorer-regtest
```

| flag | default | |
|---|---|---|
| `-rpc` | `http://127.0.0.1:7741/` | node JSON-RPC URL (testnet 17741, regtest 27741) |
| `-rpcuser` / `-rpcpassword` | – | RPC credentials |
| `-rpccookie` | – | cookie file `<datadir>/.cookie`, used when `-rpcuser` is empty and re-read after a 401 (node restart) |
| `-rpctimeout` | `10s` | timeout of one RPC call |
| `-listen` | `127.0.0.1:8090` | HTTP address. Put a reverse proxy (TLS) in front for public use. |
| `-datadir` | `%APPDATA%\Veinium\explorer` | index directory (`~/.veinium/explorer` on Linux) |
| `-poll` | `2s` | tip polling interval |
| `-apirate` / `-apiburst` | `5` / `20` | API token bucket per client IP |
| `-trustproxy` | false | rate-limit on `X-Forwarded-For` (only behind a trusted proxy) |

## What it shows

Each page brings out something specific to Veinium:

* **Home**: the latest blocks, each with an **algo badge** (sha256d amber, scrypt silver-blue, kawpow violet)
  and the **parent-chain tag** of merged-mined blocks. A red tag means that parent chain has a reorg alert.
  For each algo the home page shows:
  * its own **difficulty**
  * its estimated hashrate
  * its **next reward from auto-balancing**, with the multiplier against the base subsidy
  * its **share of the last 360 blocks** against the 33.3 % target

  The page also has an algo-rotation ribbon, the **multi-hardware finality** height, circulating supply against
  the 21,024,000 VNM cap, mempool and peers.
* **Block**: the algo and hardware family, and direct or AuxPoW mining (parent tag, parent block, parent height,
  merkle branches). It also shows the final / not-final status and the reward split (subsidy, fees,
  auto-balancing multiplier), and lists the transactions with their inputs resolved.
* **Tx**: inputs (address and value resolved from the index), outputs, fee and confirmations. Works for
  mempool transactions too.
* **Address**: balance, received/sent, UTXO count, paginated history and a QR code. The QR code is a pure-Go
  encoder: byte mode, level M, versions 1 to 10. It is served as SVG at `/qr/<address>`.
* **Parent chains**: the merged-mining registry per parent tag, and the alerts from `getparentalerts`. An alert
  of depth 3 or more is deep and is flagged everywhere.
* **Network**: peers, mempool, explorer index state, top addresses.
* **Search** (`/search?q=`): height, block hash, txid or address.

## JSON API

The API is read-only. Responses are JSON with `Access-Control-Allow-Origin: *` and are rate-limited per IP
(HTTP 429 with `Retry-After`). Errors look like `{"error": "..."}` with status 400, 404, 429 or 502 (node
unavailable).

Amounts come twice: as exact decimal strings in VNM with 8 decimals (`"reward": "10.00000000"`) and as
integer satoshis in fields ending in `sat` (`"rewardsat": 1000000000`).

| endpoint | result |
|---|---|
| `GET /api/` | list of endpoints |
| `GET /api/status` | `chain`, `height`, `bestblockhash`, `sync` (`nodeheight`, `indexheight`, `synced`, `reorgs`), and per-algo `algos` (`difficulty`, `hashrate_est`, `reward`, `rewardsat`, `multiplier`, `blocks_window`, `share_pct`, `family`, `direct`). Also `finality` (`lastfinal{hash,height}`, `depth`, `perfamily`, `families`), `supply` (with `devfund`), `mempool`, `connections`, `alerts{total,deep}`, `index` counters |
| `GET /api/supply` | `circulating`, `circulatingsat`, `total`, `max` = `21024000.00000000`, `maxsat`, `height`, `devfund` / `devfundsat` = cumulative 3 % development fund (part of the circulating supply) |
| `GET /api/supply/circulating` | plain text, e.g. `1234.50000000` (CoinGecko/CMC style) |
| `GET /api/supply/max` | plain text `21024000.00000000` |
| `GET /api/blocks?limit=20&from=<height>` | block summaries, newest first (`limit` ≤ 100): height, hash, time, algo, auxpow, parentchaintag, ntx, size, difficulty, reward, devfund, miner |
| `GET /api/block/<height or hash>` | full block: header fields, `algo`, `family`, `auxpow`, `parent{parentchaintag,parenthash,parentprevhash,parentheight,...}`, `parentalert`, `final`, `confirmations`, `rewardsat`, `subsidysat`, `feessat`, `devfund`/`devfundsat` (3 % development fund output), `basesubsidysat`, `rewardmultiplier`, `miner` (first non-fund coinbase address), `tx[]` |
| `GET /api/tx/<txid>` | `txid`, `coinbase`, `mempool`, `blockhash`, `blockheight`, `confirmations`, `time`, `fee`/`feesat`, `total`/`totalsat`, `vin[]{address,value,valuesat,txid,n}`, `vout[]{address,value,valuesat,n,type,devfund}` (`devfund: true` on the coinbase output paying the development fund, shown as "Development fund 3 %") |
| `GET /api/address/<address>?page=1` | `balance`, `received`, `sent` (each also in `…sat`), `utxos`, `txcount`, `page`, `pages`, `history[]{txid,height,time,delta,deltasat}` (50 per page, newest first) |
| `GET /api/algos` | the per-algo rows of `/api/status` as an array (sha256d, scrypt, kawpow) |
| `GET /api/parents` | `chains[]{tag,entries,alerts,deep,recent[]}`, `alerts[]{tag,parentheight,depth,deep,old,new}`, `deepalerts` |
| `GET /api/network` | `connections`, `in`, `out`, `subversion`, `peers[]`, `mempool{size,bytes,txs[]}`, `richlist[]`, `sync` |
| `GET /api/search?q=` | `{type: block or tx or address, id, url}` |

`circulating` is the total value of the UTXO set: every coin mined so far, minus OP_RETURN burns. The genesis
coinbase is excluded because it cannot be spent. Immature coinbase outputs are included.

`hashrate_est` is `difficulty × 2^32 / 180 s`: the hashrate implied by the algo's difficulty at its target
spacing. Each algo targets one block every 180 s.

## Index

* The index is one file, `blocks.dat`, made of append-only frames: `len u32 | crc32 u32 | JSON record`. There
  is one record per main-chain block.
* Each record stores every input with the address and value it spends, so a block can be applied and also
  undone exactly.
* RAM holds only per-block metadata, the UTXO set, `txid → height` and address histories. Full records are
  read back from disk when needed.
* **Reorgs**: each poll checks that the indexed tip is still the node's block at that height. If not, it rolls
  back block by block to the fork point and truncates the file there, then follows the new branch.
* A divergence deeper than 2000 blocks, or a different genesis (another chain behind the same URL), resets the
  index.
* **Restart**: the file is replayed. A torn or corrupt tail, from a crash mid-write, is truncated.

## Security

* All HTML goes through `html/template`. Algo CSS classes come from a fixed whitelist.
* The CSP is strict: `default-src 'none'`, scripts, styles and images from `'self'` only. There are no inline
  styles or scripts, no CDN and no external fonts.
* Headers set: `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`.
* Every route goes through a per-IP token bucket. Pages and the API have separate budgets.
* Node calls have per-request time budgets.
* The HTTP server has read, write and header timeouts. Long URLs get 414.
* Panics are recovered and return 500. Bad ids and addresses return 400 or 404.
* Node error details are not echoed to clients.

## Tests

```
GOMAXPROCS=4 GOMEMLIMIT=1500MiB GOFLAGS=-p=1 go test ./explorer/                      # unit (fake node)
GOMAXPROCS=4 GOMEMLIMIT=1500MiB GOFLAGS=-p=1 go test -tags integration -v ./explorer/  # end to end
```

The unit tests run against an in-memory fake node (`mock_test.go`). They cover:

* balances and history checked against an independent recomputation
* restart replay
* reorg rollback, including the case where the node rewinds to a shorter chain
* torn-tail recovery
* a chain swap
* node down
* every page and API endpoint, hostile input and escaping, rate limiting
* the RPC client: cookie re-read, errors, timeout
* QR: Reed-Solomon and format-info vectors and structure checks. The output was also decoded with OpenCV for
  versions 1 to 10.

The end-to-end test does the following:

1. Builds `cmd/veiniumd`, or `cmd/veind` before the rename, and `cmd/veinium-explorer`.
2. Starts one regtest node on 127.0.0.1 with `GOMEMLIMIT=300MiB`.
3. Mines about 120 blocks with `generatetoaddress`: sha256d/scrypt rotation, merged-mined kawpow and scrypt
   with parent tag `REGT`.
4. Sends a payment.
5. Runs the explorer and checks pages and API: algo badges, parent tag, finality, auto-balancing multiplier of
   the under-mined kawpow, supply equal to the wallet total, address balance, tx and QR.
6. Restarts the explorer and checks the index is reloaded from disk.

It stops only the processes it started.
