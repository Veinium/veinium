# veiniumd JSON-RPC

HTTP POST to `http://127.0.0.1:<rpcport>/` (mainnet 7741, testnet 17741, regtest 27741), HTTP basic auth.

* Credentials: `-rpcuser`/`-rpcpassword`, or (when they are not set) the cookie file `<datadir>/.cookie`
  containing `__cookie__:<64 hex>` (mode 0600, recreated at each start, deleted on shutdown). `veinium-cli` reads it.
* JSON-RPC 1.0 (Bitcoin Core style): `{"result":...,"error":null,"id":...}`. Errors: `{"result":null,
  "error":{"code":N,"message":"..."},"id":...}` with HTTP 500 (404 for `-32601` method not found, 400 for
  `-32600` invalid request). Wrong credentials: HTTP 401 with an empty body.
* JSON-RPC 2.0 (`"jsonrpc":"2.0"`): HTTP 200, `result` XOR `error`.
* Batches (a JSON array of requests) return an array of responses, HTTP 200.
* Error codes are Bitcoin Core's: -1 misc, -3 type, -5 invalid address / not found, -6 insufficient funds,
  -8 invalid parameter, -9 not connected, -22 deserialization, -25 verify (missing inputs), -26 rejected,
  -27 already in chain, -32601 method not found, -32700 parse error.
* Amounts are JSON numbers in VNM with 8 decimals (1 VNM = 1e8 sat); `coinbasevalue` and fees are satoshis.

## Methods

| method | params | result |
|---|---|---|
| getblockchaininfo | – | chain, blocks, headers, bestblockhash, difficulty, difficulties{algo}, mediantime, chainwork, initialblockdownload, lastfinal{hash,height}, pruned, pruneheight (when pruning), size_on_disk, txindex |
| getblockcount | – | height |
| getbestblockhash | – | hash |
| getblockhash | height | hash |
| getblock | hash [verbosity 0/1/2/3 or false/true] | hex / object (+ `auxpowdata` for merged-mined blocks, `final`, `subsidy`, `devfund` = 3 % development fund of the block, `rewardmultiplier` = subsidy / base subsidy; the coinbase fund output carries `"devfund": true`); verbosity 3 adds `prevout` {generated, height, value, scriptPubKey} to every input and `fee` to every tx (from undo data) |
| getblockstats | hash_or_height [stats] | Bitcoin-style block statistics (fees, feerates, sizes, ins/outs, subsidy, utxo_increase, algo) |
| gettxoutsetinfo | – | height, bestblock, txouts, transactions, bogosize, total_amount |
| getblockheader | hash [verbose=true] | object / 80-byte hex |
| getdifficulty | [algo] | tip difficulty, or next difficulty of algo (diff1 = 0x1d00ffff) |
| getmininginfo | – | blocks, difficulties, `algos{name:{difficulty,bits,target,reward,rewardsat,family,direct,networkhashps}}`, chainid |
| getnetworkhashps | [nblocks=120] [height=-1 \| algo] [algo] | work / time of the last nblocks blocks of algo (no algo: sum of the per-algo values) |
| estimatesmartfee | conf_target [mode] | {feerate (VNM/kB), blocks}: min relay fee while the mempool fits in conf_target blocks, else the feerate needed to be in them |
| getnetworkinfo / getpeerinfo / getconnectioncount | – | Bitcoin-like |
| addnode | host:port | null (one-shot connect) |
| setban / listbanned / clearbanned | ip add\|remove [bantime] [absolute] | persistent bans (`banlist.json`); 127.0.0.1 / ::1 are never banned unless the node runs with BanLoopback |
| createauxblock | address [algo=sha256d] | see below |
| submitauxblock | hash auxpowhex [parenttag] | `true` or a reason string, see below |
| getauxblock | – / hash auxpowhex | Namecoin legacy: create (wallet address) / submit |
| getblocktemplate | [{"algo":"sha256d"\|"scrypt", ...}] | BIP22 template (+ `algo`, `chainid`, `devfund`, `founder`); default algo = `-gbtalgo` |
| submitblock | hex | null (accepted on main chain) or BIP22 string: duplicate, duplicate-invalid, inconclusive, rejected: … |
| generatetoaddress | n address [algo] [aux] | regtest/testnet only: CPU-mines n blocks (default rotates sha256d/scrypt; kawpow is always aux) |
| getrawtransaction | txid [verbose] | hex / object (mempool + main chain via the persistent tx index `txindex.dat`; mempool txs carry `fee`) |
| sendrawtransaction | hex | txid |
| getmempoolinfo / getrawmempool | – / [verbose] | getmempoolinfo also reports `orphans` (orphan transaction pool) |
| getnewaddress | [label] | P2PKH address (mainnet 'V…', version 0x46; testnet/regtest version 0x7f) |
| getbalance | ["*"] [minconf=1] | spendable confirmed balance (VNM) |
| sendtoaddress | address amount | txid (fee 2000 sat/kB; spends trusted unconfirmed change, which survives restarts); -13 when the wallet is locked |
| validateaddress | address | isvalid, scriptPubKey, ismine, pubkey, ischange, label |
| listunspent | [minconf=1] [maxconf] [addresses] | wallet UTXOs |
| getwalletinfo | – | balance, unconfirmed_balance, immature_balance, txcount, keypoolsize, encrypted, unlocked_until (encrypted wallets) |
| listtransactions | ["label"\|"*"] [count=10] [skip=0] | Bitcoin-style entries (send/receive/generate/immature/orphan), oldest first |
| gettransaction | txid | amount, fee, confirmations, blockhash, details[], hex (-5 for non-wallet txs) |
| setlabel / listlabels / getaddressesbylabel | | address labels (stored in wallet.dat) |
| encryptwallet | passphrase | seed sealed with AES-256-GCM under scrypt(N=32768,r=8,p=1); the wallet locks; a 100-key pool keeps addresses available while locked |
| walletpassphrase / walletlock / walletpassphrasechange | passphrase timeout / – / old new | unlock for timeout s (relocks by itself), -14 wrong passphrase, -15 wrong encryption state |
| keypoolrefill | [size=100] | refill the key pool (unlocked wallet) |
| backupwallet | destination | copy of wallet.dat (file or directory) |
| getfinality | [hash] | lastfinal, parameters; with hash: final, depth, inmainchain |
| getparentregistry | [tag] [count=100] | no tag: {tag: entries}; tag: [{tag,parenthash,parentprev,parentheight,veinheight,veinhash}] |
| getparentalerts | – | [{tag,parentheight,depth,deep,old,new,detectedtime,detectedheight}] (detectedtime = header time of the Veinium block that revealed the reorg) |
| getparentregistrysummary | – | {tag: {entries, minparentheight, maxparentheight, lastveinheight, lastveinhash, lastseen, alerts, deepalerts}} |
| help / uptime / stop | [command] | help lists every method with its synopsis; `help <method>` shows one |

## Merged mining (createauxblock / submitauxblock)

`createauxblock <address> [algo]` (algo name `sha256d`/`scrypt`/`kawpow` or id 0/1/2) returns:

```json
{
  "hash": "<Veinium block hash, display hex (byte-reversed), 64 chars>",
  "chainid": 22094,
  "previousblockhash": "<display hex>",
  "coinbasevalue": 970000000,
  "devfund": {"script": "76a914…88ac", "address": "t…", "amount": 30000000, "percent": 3},
  "bits": "207fffff",
  "height": 123,
  "target": "<target, big-endian hex, 64 chars (getblocktemplate style)>",
  "_target": "<same target, little-endian hex, 64 chars (Namecoin style)>",
  "algo": "scrypt",
  "algoid": 1
}
```

The node builds the coinbase: output 0 pays `coinbasevalue` (reward + fees - development fund) to the address,
output 1 pays `devfund.amount` to `devfund.script` (SPEC §6.1; no fund output while the amount is 0).

The template for a given (address, algo) is reused while the tip is unchanged and it is less than 30 s old, so
pools polling createauxblock get a stable hash. The last 256 templates stay submittable.

The pool commits the **hash** in its parent coinbase scriptSig exactly as for Namecoin:
`fa be 6d 6d` || hash in display order (byte-reversed internal hash, i.e. the hex string as returned) ||
merkleSize u32 LE || merkleNonce u32 LE. With a single aux chain: merkleSize = 1, merkleNonce = 0,
ChainBranch empty, ChainIndex 0. With several aux chains the slot is Namecoin's getExpectedIndex with
chain id 0x564E.

A parent share is a Veinium block when its PoW hash is <= `target` (sha256d/scrypt over the 80-byte parent
header; kawpow: final KawPow hash of the 124-byte layout below).

### submitauxblock auxpow hex: Veinium layout (SPEC §3, preferred)

`submitauxblock <hash> <auxpowhex>`, auxpow = `types.AuxPow.Serialize()`:

| field | encoding |
|---|---|
| ParentCoinbase | CompactSize length + raw parent coinbase tx bytes (legacy, non-witness serialization) |
| CoinbaseBranch | CompactSize count + count × 32-byte hashes (internal order), branch coinbase → parent merkle root |
| CoinbaseIndex | u32 LE, must be 0 |
| ChainBranch | CompactSize count (≤ 30) + count × 32-byte hashes, branch Veinium hash → aux chain merkle root |
| ChainIndex | u32 LE |
| ParentHeader | CompactSize length + bytes: 80-byte parent header (sha256d/scrypt), or for kawpow 124 bytes = 80-byte Ravencoin header ‖ nHeight u32 LE ‖ nNonce64 u64 LE ‖ mixHash 32 bytes |
| ParentChainTag | 8 bytes, ASCII tag NUL-padded (e.g. `LTC\0\0\0\0\0`), used by the parent registry |

### submitauxblock auxpow hex: Namecoin layout (accepted for compatibility)

If the hex does not parse exactly as the Veinium layout, the classic Namecoin `CAuxPow` serialization is tried:
parent coinbase tx (raw) ‖ hashBlock (32 bytes, ignored) ‖ CompactSize n ‖ n × 32 coinbase branch ‖ i32
index ‖ CompactSize m ‖ m × 32 chain branch ‖ i32 chain index ‖ parent header (80 bytes, or 124 for kawpow).
This layout has no tag: pass it as the optional third parameter (`submitauxblock <hash> <hex> LTC`),
otherwise the tag is empty.

### submitauxblock result

`true` when the block was accepted and is the new main-chain tip. Otherwise a BIP22-style reason string:

| result | meaning |
|---|---|
| `duplicate` | block already known |
| `duplicate-invalid` | block already known to be invalid |
| `inconclusive` | valid but not on the main chain (stale template / side branch) |
| `high-hash` | parent PoW above the Veinium target |
| `bad-auxpow: <detail>` | proof structure invalid (merkle branches, magic, chain index, header length, …) or undecodable |
| `bad-prevblk` | the template's parent is no longer valid |
| `bad-cb-devfund` | the coinbase lacks the development fund output (SPEC §6.1); also a `submitblock` result |
| `rejected: <reason>` | any other consensus failure |

Malformed parameters (unknown hash, invalid hex) are JSON-RPC errors (-8, -22).

### getblocktemplate (direct sha256d / scrypt mining)

Standard BIP22 fields. `version` already contains the algo bits (`version & 0x0F00 >> 8`), do not change it.
The coinbase scriptSig must start with the BIP34 height push (`CScript() << height`). kawpow has no direct
mining in v1.
`coinbasevalue` is the total of the coinbase outputs (reward + fees) and includes the development fund:
`devfund` = {`script`, `address`, `amount`, `percent`} is a mandatory output of at least `amount` satoshis to
exactly `script` (when `amount` > 0). The same output is also given as `founder` = {`payee`, `script`, `amount`}
with `founder_payments_started` = true, the shape pool software already pays out of `coinbasevalue`.
