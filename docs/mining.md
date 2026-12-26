# Mining Veinium

Veinium blocks are secured by several proof-of-work algorithms at once. Each algorithm has its own difficulty
(LWMA, target 60 s × the number of enabled algos: 300 s per algo with the five launch algos) and its own reward multiplier (auto-balancing between 0.5x and 2x), so every
algorithm finds its share of blocks. There are two ways to produce a block:

- **direct (solo) mining** through `getblocktemplate` / `submitblock`, for the algorithms with an 80-byte
  Bitcoin-style header: sha256d, scrypt, x11 and groestl;
- **merged mining** (AuxPoW, Namecoin-style): a pool that mines a parent coin (Bitcoin, Litecoin, Dash,
  Groestlcoin, Ravencoin, ...) commits to a Veinium block in its parent coinbase, and every parent share that also
  meets the Veinium target is a Veinium block. This is the main way to mine Veinium: no extra hashing cost.

Exact rules: [SPEC.md](../SPEC.md) §1–§3. RPC reference: [rpc.md](rpc.md).

## Algorithms

| id | algo | hardware | direct (getblocktemplate) | merged-mining parents | mainnet |
|---|---|---|---|---|---|
| 0 | sha256d | ASIC | yes | Bitcoin-family SHA-256d chains | from launch |
| 1 | scrypt | ASIC | yes | Litecoin / Dogecoin family | from launch |
| 2 | kawpow | GPU | no (merged only) | Ravencoin-family KawPow chains | from launch |
| 3 | x11 | ASIC | yes | Dash-family X11 chains | from launch |
| 4 | groestl | GPU | yes | Groestlcoin | from launch |
| 5 | equihash200 | ASIC | no | Zcash, Equihash(200,9) | later (activation height) |
| 6 | equihash144 | GPU | no | BitcoinZ / Gemlink / LitecoinZ, Equihash(144,5) | later |
| 7 | randomx | CPU | no | Monero (P2Pool merge-mining tag) | later |
| 8 | sha512256d | ASIC | yes | Radiant (SHA-512/256 x2) | later |
| 9 | skein | ASIC | yes | DigiByte / Myriadcoin Skein | later |
| 10 | qubit | ASIC | yes | DigiByte / Myriadcoin Qubit | later |
| 11 | odocrypt | GPU | yes | DigiByte Odocrypt (parent nTime within 2 h of the block) | later |
| 12 | firopow | GPU | no | Firo (FiroPoW; parent epoch within 2 of the previous one) | later |

Regtest enables all thirteen. Testnet enables ids 0..7 from genesis and ids 8..12 from height 3000. `veinium-cli getmininginfo` lists the enabled algorithms with their current
difficulty, next reward (`reward`, `rewardsat`), hardware family, `direct` flag and estimated network hash rate.
No mainnet block is valid before **2027-01-02 17:00 UTC** (fair-launch gate).

## Solo mining with getblocktemplate (sha256d, scrypt, x11, groestl)

Groestl note: Veinium builds its merkle root with sha256d, as Bitcoin does. A miner in Groestlcoin mode (`groestl`) hashes the coinbase with a single SHA-256 and all its shares are rejected; use the mode with the sha256d merkle root, for example `-a dmd-gr` in cpuminer-opt (checked on testnet, 2026-12-26). Merged mining with a Groestlcoin parent is not affected.

### 1. Node

```ini
# veinium.conf of a mining node
rpcuser=miner
rpcpassword=<long random password>
# default algo when a getblocktemplate request names none
gbtalgo=scrypt
```

Wait until the node is synced (`getblockchaininfo`: `initialblockdownload` false). On mainnet,
`getblocktemplate` refuses to work without peers.

### 2. Template

```sh
veinium-cli -testnet getblocktemplate '{"algo":"scrypt"}'
```

The result is a BIP22 template with extra fields `algo`, `chainid` and `devfund` (plus `founder` once the
development fund is active):

| field | use |
|---|---|
| `version` | header version, **already carrying the algo id** in bits 8..11: use it unchanged |
| `previousblockhash`, `curtime`, `mintime`, `bits`, `target`, `height` | as in Bitcoin |
| `coinbasevalue` | maximum total of the coinbase outputs in satoshis (reward of this algo + fees), **development fund included** |
| `devfund` | the **mandatory** development fund output: `script` (scriptPubKey hex), `address`, `amount` (satoshis, 3 % of the reward, fees excluded; 0 before activation), `percent` |
| `founder`, `founder_payments_started` | the same output in the `{payee, script, amount}` shape that pool software already pays (present when `devfund.amount` > 0) |
| `transactions` | `data` (raw hex), `txid`, `fee`, `depends` |
| `noncerange`, `mutable` | 32-bit nonce; time, transactions and prevblock may change |

There is no SegWit and no witness commitment.

### 3. Coinbase and header

1. Coinbase transaction (version 1): one input with a null prevout (`00…00`, index `0xffffffff`) whose scriptSig
   starts with the **BIP34 height** (minimal push of `height`) followed by your extra nonce / tag; one or more
   P2PKH outputs (`OP_DUP OP_HASH160 <20-byte hash> OP_EQUALVERIFY OP_CHECKSIG`) worth at most `coinbasevalue`
   in total. When `devfund.amount` > 0, one of them **must** pay at least `devfund.amount` to exactly
   `devfund.script`; your own outputs share the rest (`coinbasevalue - devfund.amount`). A block without it is
   rejected with `bad-cb-devfund` (SPEC.md §6.1).
   Addresses are Base58Check with version 0x46 (`V…`, mainnet) or 0x7f (`t…`, testnet / regtest);
   `validateaddress` returns the `scriptPubKey`.
2. Merkle root: sha256d tree of the coinbase txid followed by the template's txids (Bitcoin rules).
3. Header (80 bytes, little-endian like Bitcoin): `version | previousblockhash | merkleroot | time | bits | nonce`.
4. Proof of work: the algo hash of the 80-byte header (sha256d, scrypt(1024,1,1,32), X11 or Groestl) must be at or
   below `target`. The block hash (its identity) is always sha256d of the header.
5. Block = header ‖ varint(tx count) ‖ coinbase ‖ template transactions; send it with
   `veinium-cli submitblock <hex>`. `null` means accepted; otherwise a BIP22 reason (`duplicate`,
   `inconclusive`, `bad-cb-devfund`, `rejected: …`).

Coinbase outputs mature after 100 blocks.

### 4. Hardware

ASICs and GPU miners speak stratum, not getblocktemplate: run a stratum server in front of the node (for example
Miningcore in solo mode, see the pool section below) and point the miners at it. To try the flow without
hardware, use the testnet or regtest CPU miner built into the node:

```sh
veinium-cli -testnet generatetoaddress 1 <your t-address> scrypt     # also sha256d, x11, groestl
veinium-cli -regtest generatetoaddress 10 <your t-address> randomx   # merged algos: synthetic parent (regtest/testnet)
```

## Development fund (pool operators)

Since the 2026-12-16 consensus change (SPEC.md §6.1), every block pays 3 % of its subsidy to the network's
development fund script; miners keep 97 % of the subsidy and 100 % of the fees. Active on mainnet from the first
block, on testnet3 from height 3000, on regtest from height 1.

- **Merged mining (`createauxblock`)**: nothing to change. The node-built coinbase already pays the fund;
  `coinbasevalue` is the miner share. Miningcore's Veinium AuxPoW module uses this path.
- **Direct mining (`getblocktemplate`)**: your coinbase builder must add the `devfund` output (`script`,
  `amount`) and pay your own outputs from `coinbasevalue - devfund.amount`. Software that already handles
  Dash-style `founder` payees (Miningcore `HasFounderFee`) can use the `founder` field instead. A pool that
  ignores it produces blocks rejected with `bad-cb-devfund`.
- Before activation (testnet3 below 3000), `devfund.amount` is 0 and no fund output is needed.

## Merged mining

Merged mining follows the Namecoin AuxPoW flow; a pool that already merge-mines Namecoin or Dogecoin needs a
configuration change, not new hashing.

1. For each parent job, the pool calls `createauxblock <payout address> <algo>` and gets `hash`, `chainid`
   (0x564E = 22094), `target`, `bits`, `height`, `coinbasevalue` and `devfund`. The node builds the Veinium
   coinbase itself, development fund output included, so nothing changes in the pool's merged-mining code:
   `coinbasevalue` is what the payout address receives (reward + fees - 3 % fund) and is the right figure for
   block accounting; `devfund.amount` is the fund output already in the block.
2. It puts the commitment in the parent coinbase scriptSig: `fa be 6d 6d` ‖ aux merkle root (Veinium alone: the
   `hash` hex exactly as returned, which is Namecoin's byte order) ‖ merkle size (u32 LE) ‖ merkle nonce (u32 LE).
   Monero parents use the P2Pool merge-mining tag instead (SPEC.md §3.3). With several aux chains,
   Veinium's slot is Namecoin's `getExpectedIndex` for chain id 0x564E.
3. When a parent share's PoW hash meets the Veinium `target`, the pool calls
   `submitauxblock <hash> <auxpow hex> [parent tag]`. Both the Veinium AuxPoW layout (with an 8-byte parent-chain
   tag) and the classic Namecoin `CAuxPow` layout are accepted; with the Namecoin layout pass the parent tag (for
   example `LTC`) so the parent-chain registry knows which chain carried the block.

| parent format | algos | parent header in the AuxPoW |
|---|---|---|
| bitcoin80 | sha256d, scrypt, x11, groestl, sha512256d, skein, qubit, odocrypt | 80-byte header |
| kawpow | kawpow, firopow | 80-byte header ‖ nHeight ‖ nNonce64 ‖ mixHash (Firo: its 120-byte header with a zero nNonce32 at offset 76) |
| zcash | equihash200, equihash144 | full Zcash header with the Equihash solution (allowlisted parents: ZEC, BTCZ, GLINK, LTZ) |
| monero | randomx | Monero block header, miner tx and tree-hash branch |

Every merged-mined block records its parent block in the **parent-chain registry**; `getparentregistry`,
`getparentregistrysummary` and `getparentalerts` expose it, and parent reorganizations (possible 51 % attacks on a
small parent chain) raise alerts.

Test an integration against a local regtest node with the simulator:

```sh
vein-mergesim -rpc http://127.0.0.1:27741 -rpcuser u -rpcpass p -algos sha256d,scrypt,kawpow,x11,groestl -duration 2m
```

### For miners

Mine at a pool that merge-mines Veinium and give it your Veinium address. With the Veinium Miningcore module the
address goes in the stratum password: `x;vnm=<your V… address>` (for example user `Lxxxx.rig1`, password
`x;vnm=Vyyyy` for a Litecoin miner). You keep mining your parent coin and earn VNM on top.

### For pool operators (Miningcore)

The Veinium merged-mining module for Miningcore (`miningcore-veinium`, branch `veinium-auxpow`; to be published
in the Veinium GitHub organization) adds aux jobs, `submitauxblock`, aux block accounting and payouts and the
KawPoW family. Read its documentation:

- `OPERATOR.md`: requirements, node settings, pool `config.json`, deployment, monitoring, payouts, the
  `vnm=` address mapping and the test suites;
- `DESIGN.md`: where the commitment goes in the coinbase, aux job refresh, share-to-`submitauxblock`, several aux
  chains in one commitment, KawPoW parents and the accounting model.

Run the pool's Veinium node with fixed RPC credentials, no public RPC, and without pruning (see
[running-a-node.md](running-a-node.md)).
