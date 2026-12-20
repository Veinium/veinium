# pow/randomx: RandomX v1 light-mode verifier + Monero parent parsing (Veinium algo 7)

Pure Go: no cgo, no assembly, no JIT. It builds with `CGO_ENABLED=0` for windows/amd64, linux/amd64 and
linux/arm64. It needs no module beyond go.mod: BLAKE2b and Keccak are local because
`golang.org/x/crypto/{blake2b,sha3}` import `golang.org/x/sys`, which is not in go.mod. The 2 GiB dataset
does not exist anywhere in this package; light mode is the only mode.

## API

RandomX (`randomx.go`):

| symbol | purpose |
|---|---|
| `Hash(key, input []byte) [32]byte` | RandomX v1 (Monero parameters), light mode. Safe for concurrent use. |
| `CacheBuilds() int64` | Number of 256 MiB caches built by this process (monitoring). |
| `HasCache(key []byte) bool` | Is the key's cache resident? Use it to apply the DoS policy before `Hash`. |
| `MaxCaches = 2` | LRU size, keyed by key bytes. |

- Caches are kept in an LRU guarded by a mutex.
- Builds are serialised by a second mutex, so only one 256 MiB cache is built at a time. Before a build, the
  LRU entry is evicted first and `runtime.GC()` runs, so the old 256 MiB is returned before the new one is
  allocated.
- VM states (2 MiB scratchpad each) come from a mutex-protected free list. A semaphore limits concurrency to
  `min(GOMAXPROCS, 8)`.

Monero parent (`moneroparent.go`):

| symbol | purpose |
|---|---|
| `ParseMoneroBlock(blob)` | Strict parse: header, miner tx and tx hash list. Every byte must be consumed. |
| `ParseMoneroHeader`, `ParseMinerTx` | The pieces. Varints must be canonical. The miner tx must be v1 or v2 with exactly one `txin_gen` input and `txout_to_key`/`txout_to_tagged_key` outputs. In v2, RCT type must be 0. |
| `(*MinerTx).Hash()` | Tx hash. v1: `H(blob)`. v2: `H(H(prefix) ‖ H(rct base = 0x00) ‖ null_hash)`. |
| `TreeHash`, `TreeBranch`, `RootFromBranch`, `VerifyTreeBranch`, `VerifyTreePath` | Monero `tree_hash`. Branch build/verify follows p2pool `merkle.cpp`. |
| `(*MoneroBlock).CoinbaseBranch()` | Branch for the miner tx (index 0; its path is always 0). |
| `(*MoneroBlock).HashingBlob()`, `BuildHashingBlob` | `header ‖ tree root ‖ varint(tx count)`. This is the RandomX input. |
| `(*MoneroBlock).ID()`, `BlockIDFromHashingBlob` | `cn_fast_hash(varint(len) ‖ hashing blob)`. `ID()` also applies the block 202612 exception. |
| `ParentHashingBlob(header, minerTx, branch, txCount)` | Rebuilds the hashing blob from the compact AuxPoW proof (see below). |
| `ParseTxExtra`, `FindMergeMiningTag` | Strict tx_extra walk. There must be exactly one `TX_EXTRA_MERGE_MINING_TAG` (0x03) field, and its payload must be exactly `varint depth ‖ 32-byte root`. |
| `(MergeMiningTag).MergeMiningParams`, `EncodeMergeMiningParams`, `AuxSlot`, `VerifyAuxProof` | P2Pool merge-mining parameters: `n_aux_chains`, nonce, slot `SHA256(id ‖ nonce ‖ 'm') mod n`, and the aux proof. |
| `SeedHeight(h)` | Monero `rx_seedheight` (epoch 2048, lag 64). |
| `MeetsDifficulty(hash, diff)`, `MeetsTarget(hash, target)` | Monero `check_hash` (hash read little-endian × diff < 2^256), and `hash ≤ target`. |
| `Keccak256` | `cn_fast_hash` (original Keccak, pad 0x01). |

## Light-mode cost (measured)

Measured on the project PC (Ryzen 9 9950X, Go 1.27 windows/amd64, `GOMAXPROCS=4`, `GOMEMLIMIT=1500MiB`):

| item | value |
|---|---|
| One hash with a warm cache (`BenchmarkHashLight`, 20 runs) | **263 ms** per hash, one core, 0 allocations. Single test vectors took 243–277 ms. |
| Cache build (Argon2d over 256 MiB × 3 passes + 8 SuperscalarHash programs) | **0.45–0.53 s** |
| First hash for a new key (build + hash) | 0.65–0.82 s |
| Memory | 256 MiB per resident cache (at most 2), plus 2 MiB per concurrent VM (at most 8). The 2 GiB dataset is never allocated. |

In light mode each hash recomputes 8 × 2048 = 16,384 dataset items, and each item takes 8 SuperscalarHash
programs. Nearly all of the 263 ms goes there. tevador's own light-mode interpreter is in the same range; the
fast path in miners is full mode plus JIT. A verifier pays this once per RandomX aux block.

At Veinium's 480 s per-algo spacing that is about 180 blocks/day, or about 47 s of CPU per day. Initial
block download costs about 0.26 s per randomx block: a year of chain (≈65k blocks) is ≈4.7 CPU-hours, or ≈35
min on 8 cores, because hashes run in parallel up to the VM pool size. Consensus should let assume-valid /
checkpoints skip deep RandomX checks.

## DoS: bounding seed keys (recommendation)

> **Status, 2026-12-20: rule A below is retired** (consensus only below `RandomXFreeKeyHeight` on the public
> testnet; never on mainnet). Its "one epoch forward, the first header fixes the key" step let a block with a
> synthetic parent claim the next Monero epoch before its seed block existed, with a made-up key: the real Monero
> parents of that epoch were then refused, and one block per epoch repeated it. The bootstrap anchor (A.4) was
> never implemented, so the first randomx block could also pin the lane to any low epoch. Consensus now keeps
> only the ±2 h parent time window; rule B (node policy) is what bounds cache builds.

The problem: the RandomX key comes with the parent (for Monero, it is the id of the block at
`SeedHeight(parent height)`). A Veinium node cannot check that the key is a real Monero block id, because it
does not follow Monero. Every new key costs a 256 MiB cache build (≈0.5 s of CPU). The PoW cannot be checked
before that build, so a peer can send headers with junk keys for free.

Recommended rule. A is consensus: cheap, contextual, and it runs before any RandomX work, exactly like the
kawpow epoch window in `CheckAuxContextual`. B is node policy.

**A. Consensus (contextual, per chain branch)**

1. Parent epoch: `E = SeedHeight(H)`, where `H` is the `txin_gen` height in the parent coinbase. On the
   branch, record `(E, key)` on each randomx aux block's index (as `ParentHeight` is recorded for kawpow).
2. Let `(E₁, K₁)` be the last recorded randomx parent on `prev`'s branch, and `(E₀, K₀)` the last one with
   `E₀ < E₁`. Accept a new randomx aux header only if one of these holds:
   - `E == E₁ && key == K₁`: same epoch, same key;
   - `E == E₀ && E₀ == E₁ - 2048 && key == K₀`: a stale template from just before the switch;
   - `E == E₁ + 2048`: one epoch forward. The key is free, and the first header seen on the branch fixes it.

   Anything else is invalid. The peer gets a full ban score, and no RandomX work is done.
3. Epochs are bounded by time, so a branch cannot fast-forward to mint keys:
   `E ≤ E_anchor + 2048·(⌊(MTP − T_anchor) / (2048·120 s)⌋ + 2)`. The parent timestamp must be within
   ±2 h of the Veinium header time.
4. Bootstrap: chain params carry an anchor `(E_anchor, K_anchor, T_anchor)` taken from Monero mainnet at
   launch. The first randomx block must use the anchor epoch or an epoch allowed by rule 3. Two keys, the
   current and the previous epoch, are the whole working set. That is why `MaxCaches = 2`.

Result: one honest key change every ≈68 h per branch, and at most one new key per epoch step per branch.

**B. Node policy (not consensus)**

1. Call `HasCache(key)` before verifying. On a hit, verify immediately.
2. On a miss, build only if the header extends the best header chain (or the active tip) and passes A. That
   is the legitimate ≈1 build / 68 h.
3. Side-branch headers with an unknown key go into a pending set: no RandomX work, no relay, no work credit.
   Build only when such a branch would become best by claimed work. Use a global token bucket for these
   builds: 1 per 10 min, burst 2. Worst case, about 0.1 % of one core.
4. Bans:
   - A header failing rule A: misbehaviour 100.
   - A header whose RandomX PoW fails after a build: misbehaviour 100 (24 h ban), like any invalid PoW.
   - A peer offering more than one unknown key per hour: +50, and its unknown-key headers are ignored for 1 h.
5. Monitoring: alert when `CacheBuilds()` grows by more than 3 per hour. The normal rate is about 1 per
   68 h plus restarts.

Status: rule B is implemented in `node/chain/randomx_policy.go` (classification, token bucket, deferred queue,
ban after a failed build, `getmininginfo` → `randomx` counters) and `node/p2p` (`admitRandomXKey`: +50 and a 1 h
mute for a second unknown key; best-chain blocks during initial download are exempt). Consensus runs every cheap
header rule (bits, time, seed epochs, AuxPoW structure and commitment) before the RandomX hash. Tests use a fake
backend (`consensus.SetRandomXBackendForTesting`) so they never allocate the 256 MiB caches.

## AuxPoW proof for a Monero parent (what it must contain)

It is a compact proof that does not carry the whole Monero block:

| field | content | bound |
|---|---|---|
| `ParentHeader` | Monero header bytes: varint major, minor, timestamp, 32-byte prev_id, u32 nonce. They must parse exactly, with canonical varints. `major_version ≥ 12` (RandomX era). | ≤ 76 B |
| `SeedKey` | 32-byte RandomX key (Monero: block id at `SeedHeight(H)`) | 32 B |
| `ParentCoinbase` | Full miner tx bytes (v1, or v2 with RCT type 0). Its `txin_gen` height is `H`. | cap 64 KiB (P2Pool coinbases have hundreds of outputs) |
| `CoinbaseBranch` | Tree-hash siblings of the miner tx (index 0), leaf level first | ≤ 32 hashes |
| `TxCount` | Total tree leaves (miner tx + txs). It is in the hashing blob and fixes the branch shape. `RootFromBranch` demands the exact length. | 1..2^20 |
| `AuxBranch` | Aux merkle proof of the Veinium header hash in the tag's tree | ≤ 8 hashes (n ≤ 256) |

There is no chain index field. The slot is derived as `AuxSlot(VeiniumChainID, nonce, n)` from the tag
parameters. If a client sends a path, it is ignored. This stops one parent from carrying two Veinium
blocks: P2Pool's "unique_id" rule.

Verification order:

1. `hb, tx := ParentHashingBlob(ParentHeader, ParentCoinbase, CoinbaseBranch, TxCount)`. This parses
   everything strictly and recomputes the tree root.
2. `tag := FindMergeMiningTag(tx.Extra)`. There must be exactly one 0x03 field.
3. `VerifyAuxProof(tag, VeiniumChainID, veiniumHeaderHash, AuxBranch)`.
   - A legacy `depth = 0` tag (Tari style, as in Monero block 3829316) decodes as one chain, so the root
     must equal the Veinium hash.
   - `VeiniumChainID` is the 32-byte P2Pool `unique_id`. We recommend the mainnet genesis hash; testnet uses
     its own genesis hash.
   - The aux hash is the Veinium header hash in internal byte order. RPC hex is those bytes as they are,
     not reversed Namecoin-style.
4. DoS/epoch rule A (cheap; it must come before step 5).
5. `pow := Hash(SeedKey, hb)` and `MeetsTarget(pow, veiniumTarget)`, reading the hash little-endian as
   Monero does.
6. Registry values:
   - parent hash: `BlockIDFromHashingBlob(hb)`, the real Monero block id for any RandomX-era block (the
     202612 exception is pre-RandomX);
   - parent prev: `PrevID`;
   - parent height: `H`.

This matches P2Pool's `merge_mining_submit_solution`, which supplies the Monero `blob`, `merkle_proof`,
`path` and `seed_hash`. The pool converts the full blob into the compact fields with `ParseMoneroBlock` and
`CoinbaseBranch`.

Malleability is closed off in several ways:

- Varints must be canonical.
- Lengths must be exact, and there must be no trailing bytes.
- tx_extra must parse strictly: padding only at the end, nonce at most 255 bytes, no unknown tags, one MM tag.
- Every coinbase byte is bound to the hashing blob through the tx hash and the tree root.

Scope: other "Monero-family" coins whose miner tx format differs need their own parser before they can be
parents. Salvium protocol txs and Zephyr/Wownero formats are examples. So do coins using a RandomX variant
(RandomWOW, RandomARQ…); this package is RandomX v1 with Monero parameters only.

## Correctness notes

- **Rounding modes.** The VM's CFROUND modes 1–3 are emulated: compute in round-to-nearest, take the exact
  residue (TwoSum for add/sub, FMA for mul/div/sqrt), and step one ulp when needed.
  - No FPU control word changes, no thread locking.
  - Results go through `float64(...)` conversions so the Go compiler cannot fuse them into FMAs (arm64,
    GOAMD64=v3).
- **AES.** Soft AES is table-based in the x86 AESENC/AESDEC semantics. Key words are stored low lane first;
  tevador lists them high first in `rx_set_int_vec_i128`. A test derives every key from its Blake2b
  definition.
- **Block id exception.** The block 202612 exception is keyed on the hash of the whole blob, as in
  `calculate_block_hash`. Test: plain id `426d16cf…`, consensus id `bbd604d2…`.

## Tests and sources

- `TestOfficialVectors`: tevador/RandomX `src/tests/tests.cpp`, hash tests 1a–1f (keys "test key 000",
  "test key 001" and the 31-byte key of 1f). **6/6 match.**
- `TestCacheAndDatasetItems`: tevador "Cache initialization" (cache words 0, 1568413, 33554431) and "Dataset
  initialization" (items 0, 10M, 20M, 30M). All match.
- AES tests: tevador "AesGenerator1R", go-randomx `internal/aes` vectors, key derivation. `reciprocal` uses
  tevador's values.
- `testdata/monero_blocks.json` holds Monero mainnet blocks 3000000, 3829316 and 202612. They were fetched
  2026-12-16 from public RPC `node.sethforprivacy.com:18089` (`get_block`, `get_block_header_by_height` for
  the seed block id), and can be cross-checked on any explorer.
  - Parsing, miner tx hash, block id, the compact proof and every leaf's branch match the node's values.
  - `TestMoneroRandomXPoW`: RandomX(seed, hashing blob) meets the block's difficulty.
    - 3000000: seed 3c512c1a… @2998272; pow …ec0100000000 meets 308739704685.
    - 3829316: seed e8033915… @3827712; pow …c13c0000000000 meets 761140484167.
    - A tampered nonce fails.
  - Block 3829316 carries a real 0x03 tag (depth 0).
- RAM: tests never run in parallel. `TestLRU` runs with one cache, and the other RandomX tests drop their
  caches when they finish.

## Licences and attribution

- RandomX interpreter, SuperscalarHash generator and soft AES: ported from
  git.gammaspectra.live/P2Pool/go-randomx (commit 7c1e2106, BSD-3-Clause, © 2019 DERO Foundation, © 2025
  WeebDataHoarder). See `LICENSE.go-randomx`.
- Algorithm, constants and test vectors: tevador/RandomX (BSD-3-Clause, © 2018-2019 tevador, © 2014-2019
  The Monero Project). Checked against the copy vendored in randomx-rs. See `LICENSE.tevador-RandomX`.
- Argon2d fill and the BLAKE2b compression function: golang.org/x/crypto (BSD-3-Clause, © The Go Authors).
  See `LICENSE.golang`.
- Merge-mining format and helpers: monero-project/monero `tx_extra.h` (BSD-3-Clause), and
  SChernykh/p2pool `docs/MERGE_MINING.MD`, `merkle.cpp`, `pool_block.h` (GPL-3.0). From p2pool, only the
  documented wire format and algorithms were reimplemented; no code was copied.
