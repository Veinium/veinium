# Adding Veinium (VNM) merged mining to a pool

Veinium uses the Namecoin AuxPoW flow. A pool that already merge-mines Namecoin or Dogecoin needs a node and a
configuration change, not new hashing. Your miners keep mining your parent coin and earn VNM on top, which makes
your pool more attractive at no cost to them.

- Chain ID: **0x564E (22094)**; mainnet RPC port 7741, P2P 7740 (testnet 17741 / 17740).
- Algorithms at the mainnet launch: **sha256d, scrypt, kawpow, x11, groestl** (ids 0–4); more activate at
  announced heights (`getmininginfo` lists the enabled ones).
- Coinbase maturity: 100 blocks. Finality: 10 blocks with work from 2 hardware families. On mainnet nothing is
  final before height 1,440 (about the first day): `getfinality` returns `finalitystarted: false` until then.
  Exchanges should credit a deposit only once `getfinality <blockhash>` says `final: true`, and not open deposits
  before finality has started. 10 confirmations alone are not enough.
- 3 % development fund: the node builds the Veinium coinbase itself in `createauxblock`, fund output included, so
  merged-mining code needs no change (`coinbasevalue` = what your payout address receives).

## 1. Run a Veinium node

```sh
veiniumd -datadir /data/veinium -rpcuser vnm -rpcpassword '<long random password>'
```

RPC stays on 127.0.0.1. Do not prune. Keep the node's clock synced (NTP). Full guide:
[running-a-node.md](running-a-node.md).

## 2. The AuxPoW flow (any pool software)

1. For each parent job: `createauxblock <payout address> <algo>` → `hash`, `chainid`, `target`, `bits`,
   `height`, `coinbasevalue`, `devfund`.
2. Commitment in the parent coinbase scriptSig: `fa be 6d 6d` ‖ aux merkle root (Veinium alone: `hash` as returned)
   ‖ merkle size (u32 LE) ‖ merkle nonce (u32 LE). With several aux chains, Veinium's slot is Namecoin's
   `getExpectedIndex` for chain id 0x564E.
3. A parent share whose PoW hash is ≤ the Veinium `target` is a Veinium block:
   `submitauxblock <hash> <auxpow hex> [parent tag]`. The classic Namecoin `CAuxPow` layout is accepted (pass the
   parent tag, e.g. `LTC`, as 3rd parameter), as well as the Veinium layout with an 8-byte tag.
4. Results follow BIP22: `null`/`true` accepted, `duplicate`, `inconclusive` (valid but another block won the
   race at that height: not an error), or a rejection reason.
5. Before the mainnet launch (2027-01-02 17:00:00 UTC) `createauxblock`, `getauxblock` and `getblocktemplate`
   return error code -10, "mining has not started: mainnet mining starts at 2027-01-02 17:00:00 UTC (in …)".
   Keep the stratum connections open and ask again: work is handed out from the launch second on the node's own
   clock (run NTP), and a block dated before the launch is invalid.
6. An algo that mined the previous 6 blocks is "resting": `createauxblock` returns an error for it until another
   algo extends the tip. Keep mining the parent normally; the next template comes as soon as it is valid again.

Byte-level details for every parent family (80-byte headers, KawPow/FiroPoW, Equihash, Monero):
[mining.md](mining.md) and [SPEC.md](../SPEC.md) §3.

## 3. Miningcore (ready-made module)

The **pool operator kit** (`veinium-pool-operator-kit.zip`, https://veinium.org/dl/mining/) contains:

| file | content |
|---|---|
| `miningcore-veinium-auxpow.diff` | the AuxPoW module for upstream Miningcore (aux jobs, commitment, `submitauxblock`, aux accounting and payouts, KawPow parents) |
| `UPSTREAM.txt` | the upstream commit to apply it on |
| `OPERATOR.md` | requirements, node settings, `config.json`, deployment, monitoring, payouts |
| `DESIGN.md` | how the commitment, refresh, multi-chain merkle tree and accounting work |
| `coins-veinium.json` | coin templates `veinium-sha256d`, `veinium-scrypt`, `veinium-kawpow` |
| `config.example.json` | a Litecoin parent pool with Veinium as an aux chain |

Minimal parent pool entry (see OPERATOR.md §3 for every field):

```json
"auxChains": [
  {
    "coin": "veinium-scrypt",
    "address": "<pool VNM payout address>",
    "daemons": [ { "host": "127.0.0.1", "port": 7741, "user": "vnm", "password": "..." } ],
    "chainId": 22094,
    "paymentProcessing": { "enabled": true, "minimumPayment": 1, "minimumConfirmations": 100 }
  }
]
```

Miners put their VNM address in the stratum password: `x;vnm=V…`. The pool keeps paying the parent coin as
before and pays VNM from the aux pool's balance with the parent's payout scheme (PPLNS or SOLO).

## 4. Other pool software (NOMP, YIIMP, custom)

Any software that merge-mines Namecoin can add Veinium: use the same calls with chain id 22094, keep the
coinbase scriptSig ≤ 100 bytes, and map each miner's VNM address (for example from the password field) for the
aux payouts.

## 5. Test before going live

- Regtest simulator: `vein-mergesim -rpc http://127.0.0.1:27741 -rpcuser u -rpcpass p -algos sha256d,scrypt,kawpow,x11,groestl -duration 2m`
- Public testnet: run `veiniumd -testnet` and point your aux chain at port 17741. The testnet explorer
  (https://testnet-explorer.veinium.org) shows every merged-mined block with its parent chain and parent block.

Questions or a listing of your pool on veinium.org: contact@veinium.org.
