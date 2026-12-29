# Veinium (VNM) — technical specification v1 (testnet)

"Mine what you want, earn VNM too — and protect small chains against 51 % attacks."

Veinium (ticker VNM; code name during development: VEIN) is an original proof-of-work chain secured by several algorithms at once. Blocks are produced either
DIRECTLY (a miner hashes a Veinium header) or by MERGED MINING (AuxPoW: a pool mining a parent chain commits the
Veinium block hash in the parent coinbase; a parent share that also meets the Veinium target is a Veinium block).
No premine, no token sale: every coin comes from block rewards. 3 % of every block subsidy goes to a protocol
development fund, written in the consensus rules and visible on-chain (§6.1).

Language: Go (module `github.com/Veinium/veinium`). Binaries: `veiniumd` (full node), `veinium-cli` (RPC client),
`vein-mergesim` (merged-mining simulator), `vein-loadtest` (load tester). Pure Go, no cgo. Windows + Linux.

## 1. Algorithms and hardware families

The algo registry (`core/types/algos.go`) fixes id, name, family and parent PoW format of every algo:

| id | name        | family | parent format | direct mining        | merged mining parents                         |
|----|-------------|--------|---------------|----------------------|-----------------------------------------------|
| 0  | sha256d     | ASIC   | bitcoin80     | yes (80-byte header) | Bitcoin-family SHA256d chains                 |
| 1  | scrypt      | ASIC   | bitcoin80     | yes (80-byte header) | Litecoin-family scrypt(1024,1,1,32)           |
| 2  | kawpow      | GPU    | kawpow        | no (aux only)        | Ravencoin-family KawPow chains                |
| 3  | x11         | ASIC   | bitcoin80     | yes (80-byte header) | Dash-family X11 chains                        |
| 4  | groestl     | GPU    | bitcoin80     | yes (80-byte header) | Groestlcoin (Groestl-512 x2, truncated)       |
| 5  | equihash200 | ASIC   | zcash         | no (aux only)        | Zcash, Equihash(200,9)                        |
| 6  | equihash144 | GPU    | zcash         | no (aux only)        | BitcoinZ / Gemlink / LitecoinZ, Equihash(144,5) |
| 7  | randomx     | CPU    | monero        | no (aux only)        | Monero (RandomX, P2Pool merge-mining tag)     |
| 8  | sha512256d  | ASIC   | bitcoin80     | yes (80-byte header) | Radiant (SHA-512/256 x2)                      |
| 9  | skein       | ASIC   | bitcoin80     | yes (80-byte header) | DigiByte / Myriad Skein (SHA256(Skein-512))   |
| 10 | qubit       | ASIC   | bitcoin80     | yes (80-byte header) | DigiByte / Myriad Qubit                       |
| 11 | odocrypt    | GPU    | bitcoin80     | yes (80-byte header) | DigiByte Odocrypt (FPGA in practice)          |
| 12 | firopow     | GPU    | kawpow        | no (aux only)        | Firo (FiroPoW, ProgPoW 0.9.4 variant)         |

Families: ASIC = {0,1,3,5,8,9,10}, GPU = {2,4,6,11,12}, CPU = {7}. `NumAlgos = 13` (ids up to 15 fit the version
field). Families of ids 8..12 are conservative: an algo with ASICs on its parent network is ASIC (sha512256d,
skein, qubit); odocrypt (FPGA, still GPU-mineable) and firopow are GPU.
Each network enables a subset with a per-algo activation height (`AlgoActivation`, -1 = never); the enabled set
only grows (an upgrade never applies retroactively). A block whose algo is not enabled at its height is invalid,
and every rule that iterates over algos (Ta, LWMA, weight, balancing, MaxConsecutive, finality) uses only the
algos enabled at the relevant height. Launch sets:

| network | enabled from genesis                                  |
|---------|-------------------------------------------------------|
| mainnet | sha256d, scrypt, kawpow, x11, groestl                 |
| testnet | ids 0..7 from genesis; ids 8..12 from height 3000 (`TestNetNewAlgosHeight`) |
| regtest | all thirteen                                          |

equihash200/144, randomx and ids 8..12 join mainnet later through an activation height (see §3.2, §3.3, §3.4).
Pow limits (compact) per id 0..12: mainnet 1e0fffff, 1e0fffff, 1e00ffff, 1e0fffff, 1e0fffff, 1f07ffff, 1f07ffff,
1f00ffff, 1e0fffff x4, 1e00ffff; testnet 1f00ffff x5, 2007ffff, 2007ffff, 1f00ffff, 1f00ffff x5; regtest 207fffff
for all.
The algo of a block is stored in header version bits 8..11 (`version & 0x0F00 >> 8`).
Bit 0x00010000 of the version (`VersionAuxPow`) marks an AuxPoW block.

## 2. Block header (80 bytes, little-endian like Bitcoin)

version int32 | prevBlock [32] | merkleRoot [32] | time uint32 | bits uint32 | nonce uint32

Block hash (identity) = sha256d(header80), displayed byte-reversed (Bitcoin convention).
PoW hash for a direct block = algo hash of header80 (sha256d, scrypt, x11 or groestl). Must be <= target(bits).
Only bitcoin80 algos can be mined directly (`getblocktemplate`); the others are merged-mined only.

## 3. AuxPoW (merged mining) — Namecoin-compatible layout

AuxPow {
  ParentCoinbase   Tx bytes (raw serialized parent coinbase transaction)
  CoinbaseBranch   []hash  (merkle branch coinbase -> parent merkle root), CoinbaseIndex must be 0
  ChainBranch      []hash  (branch Veinium block hash -> aux chain merkle root), ChainIndex uint32
  ParentHeader     []byte  (bitcoin80: 80 bytes; kawpow: 80-byte Ravencoin header followed by
                            nHeight uint32 | nNonce64 uint64 | mixHash [32] = 124 bytes; zcash and monero: §3.2, §3.3)
  ParentChainTag   [8]byte (self-declared parent chain identifier, e.g. "LTC\0\0\0\0\0"; used by the registry)
}

The wire format is the same for every algo; what the fields contain depends on the algo's parent format. Each
format has one verifier (`consensus.ParentVerifier`: CheckLink, CheckPow, Info). Common rules: CoinbaseIndex == 0,
len(ChainBranch) <= 30, then the format's link/commitment/slot checks, and the parent PoW LAST (it is the
expensive check; Equihash ~0.2 ms, RandomX ~0.26 s).

### 3.1 bitcoin80 and kawpow parents

Validation of an AuxPoW block B (algo a):
1. ParentCoinbase merkle-hashed with CoinbaseBranch (index 0) == merkle root inside ParentHeader. The leaf is the
   parent txid: sha256d(ParentCoinbase), except Groestlcoin parents (algo groestl), whose txids are single
   SHA-256 (internal merkle nodes stay sha256d). Dash DIP2 coinbases (version 3, type 5, extra payload after
   the locktime) are accepted.
2. ChainBranch applied to hash(B) with ChainIndex == chain merkle root R.
3. ParentCoinbase input script contains, exactly once, the magic `fa be 6d 6d` followed by R (byte-reversed as in
   Namecoin) || merkleSize uint32 LE || merkleNonce uint32 LE. merkleSize == 2^len(ChainBranch).
   ChainIndex == expected slot: `rand = merkleNonce; rand = rand*1103515245+12345; rand += VEINIUM_CHAIN_ID;
   rand = rand*1103515245+12345; slot = rand % merkleSize` (Namecoin getExpectedIndex). VEINIUM_CHAIN_ID = 0x564E ("VN", 22094).
4. PoW: algo hash of ParentHeader (sha256d/scrypt/x11/groestl over the 80 bytes; kawpow: header-hash of the
   first 80 bytes, nonce64, mixHash, epoch from nHeight) <= Veinium target(bits of B).
5. The Veinium header nonce must be 0 for AuxPoW blocks (the work is in the parent).
6. kawpow parent epoch (contextual, checked before any light-cache work): epoch = parent nHeight / 7500, at most
   `pow.KawPowMaxEpoch` = 1200. That is the whole rule: any KawPoW coin can be the parent, at its own height
   (Ravencoin epoch ~623, Neoxa/Satox/Neurai/Clore far lower). No rule may depend on data recorded from an earlier
   block's AuxPoW: the block hash does not cover the AuxPoW, so one block can have two valid proofs, and two nodes
   that stored different ones would disagree on later blocks. Nodes keep up to 8 KAWPOW light caches (LRU, at most
   512 MiB). Mainnet and regtest apply this from genesis, the public testnet from height 5000
   (`KawPowFreeEpochHeight`). Public testnet history only: from height 3300 a parent had to be within ±2 epochs of
   an epoch among the last 120 kawpow aux blocks, or fewer than 8 distinct epochs had to be in use; below 3300,
   within ±2 of the last recorded kawpow parent.

These byte formats are unchanged from the 3-algo version (Miningcore vectors regenerate byte-identical).

**A Veinium block is never a parent.** The coinbase input script of a Veinium block must not contain the
merged-mining magic `fabe6d6d` (public testnet: from height 5000; mainnet: from genesis). A direct Veinium block has
the shape of a bitcoin80 parent (80-byte header, coinbase first): with a commitment in its coinbase, one proof of work
would validate both that block and the aux block it commits to. Pools must not place these four bytes in the Veinium
coinbase (an extranonce that happens to contain them makes the block invalid; the odds are about 1 in a billion).

### 3.2 zcash parents (equihash200, equihash144)

- ParentHeader = the complete Zcash-family header: 140 bytes (version, prev, merkle root, block commitments,
  time, bits, nNonce[32]) || CompactSize || Equihash solution (1344 bytes for 200,9; 100 bytes for 144,5).
- ParentCoinbase = the raw parent coinbase (tx v1..v6). Its txid follows the parent's rules (v1-v4 sha256d,
  v5 ZIP 244, v6 ZIP 229 digests) and is linked by CoinbaseBranch (sha256d nodes, index 0) to the header root.
- Commitment, from the activation height `ZcashOutputCommitHeight` (mainnet and regtest: genesis; public testnet:
  an announced height, because its block 3276 was mined with the old form): the fabe6d6d commitment of §3.1 step 3
  (same slot rule) is read in a coinbase OUTPUT, never in the input script. Below that height only the
  input-script form is valid, as before the rule (same verdict as older nodes on every block). Exactly one output script may contain the magic; that output must have value 0 and a script
  starting with OP_RETURN (0x6a), and the magic must appear once in it. Reason: since NU5 the txid of a v5/v6
  transaction (ZIP 244, ZIP 229) does not cover input scripts, so the coinbase merkle branch does not bind the
  input script to the header; output scripts and values are covered by the txid of every version.
- Parent time, from the same height: |parent nTime - Veinium header time| <= 7200 s. There is no "parent already used" rule: the block
  hash does not cover the AuxPoW, so a rule reading the parent recorded from an earlier proof could give two
  nodes two verdicts.
- ParentChainTag selects the Equihash personalization from a consensus allowlist (adding a coin is a
  consensus change):

  | algo        | (n,k)  | tag   | personalization |
  |-------------|--------|-------|-----------------|
  | equihash200 | 200,9  | ZEC   | `ZcashPoW`      |
  | equihash144 | 144,5  | BTCZ  | `BitcoinZ`      |
  | equihash144 | 144,5  | GLINK | `sngemPoW`      |
  | equihash144 | 144,5  | LTZ   | `ZcashPoW`      |

  Horizen is not listed (its mainchain no longer has PoW). The BLAKE2b personalization is
  personal(8) || le32(n) || le32(k).
- PoW: first sha256d(full header) <= Veinium target (cheap), then the Equihash(n,k) solution over
  header[0:108] || nNonce with the allowlisted personalization.
- Registry: parent hash = sha256d(full header), prev = header prev, height = BIP34 height of the coinbase.
- Status: verified on real ZEC, GLINK, LTZ and BTCZ blocks; no merged-mined Veinium block has been produced end
  to end (no CPU Equihash solver), so mainnet activation waits for a pool integration test.

### 3.3 monero parents (randomx)

A compact proof (pow/randomx/DESIGN.md) mapped onto the AuxPow fields:

- ParentHeader = seedKey [32] || txCount uint32 LE || Monero block header (major, minor, timestamp varints,
  prev_id [32], nonce uint32), canonical varints, at most 76 bytes, major_version >= 12 (RandomX era).
- ParentCoinbase = the Monero miner tx (v1, or v2 with RCT type 0), at most 64 KiB, strictly parsed.
- CoinbaseBranch = the Monero tree-hash branch of the miner tx (index 0; length fixed by txCount, <= 32).
- The miner tx extra must contain exactly one merge-mining tag (0x03): varint(P2Pool params: number of aux
  chains n and nonce) || aux merkle root. Aux slot = AuxSlot(chain id, nonce, n), where the 32-byte chain id is
  the network's genesis hash (internal byte order). ChainIndex must equal that slot (derived, never chosen by the
  prover) and ChainBranch (<= 8 hashes) must take the Veinium block hash (internal order) to the tag's root.
- PoW (last): RandomX(seedKey, hashing blob = header || tree root || varint(txCount)), read little-endian,
  <= Veinium target.
- Registry: parent hash = Monero block id (Keccak of the hashing blob), prev = prev_id, height = txin_gen height.
- Contextual rule (cheap, BEFORE any RandomX work): the Monero timestamp must be within 2 h of the Veinium
  header time. From `RandomXFreeKeyHeight` (mainnet: genesis; public testnet: 5000) that is the whole rule: the
  seed key and its epoch are free, because a key cannot be checked against Monero and any rule that lets a block
  reserve a key lets a made-up key lock real parents out. Junk keys are bounded by node policy (below).
- Retired seed-key rule, consensus only below `RandomXFreeKeyHeight` on the public testnet:
  with (E1, K1) the epoch (SeedHeight of the parent height: epochs of 2048, lag 64) and key of the last recorded
  randomx block on the branch and (E0, K0) the last one with an older epoch, a randomx block must have
  E == E1 and key K1, or E == E1-2048 == E0 and key K0 (stale template right after a switch), or E == E1+2048
  (any key: the first block of an epoch fixes it). The first randomx block of a branch is free.
  E may not exceed the Monero height reachable at the Veinium header time (anchor block 3829316 at 1797441100,
  120 s blocks, +720 blocks slack). The Monero timestamp must be within 2 h of the Veinium header time.
- Node policy (not consensus, node/chain/randomx_policy.go): unknown keys on blocks extending the best chain are
  built at once; unknown keys on side branches use a token bucket (1 build per 10 min, burst 2) and are queued
  (at most 8 blocks, 1 h) without RandomX work when it is empty; a peer whose block fails PoW after a cache build
  is banned for 24 h; a peer offering more than one unknown key per hour gets +50 and its unknown-key blocks are
  ignored for an hour. Cheap contextual checks (bits, time, seed-epoch rule, AuxPoW structure) run before any
  RandomX work. getmininginfo "randomx" exposes the cache-build counters.
- Status: verified on real Monero block 3829316 (real merge-mining tag) through the full path with the real
  RandomX hash; regtest mines randomx blocks end to end from synthetic Monero parents.

### 3.4 Algos 8..12 (sha512256d, skein, qubit, odocrypt, firopow)

Same Namecoin AuxPoW layout and rules 1-3, 5 as §3.1 (txids sha256d); only the parent PoW hash (rule 4) and the
parent identity differ. The four bitcoin80 algos are also mined directly on the 80-byte Veinium header.

| algo       | PoW hash of the parent / direct header                                     | parent block hash (registry) |
|------------|----------------------------------------------------------------------------|------------------------------|
| sha512256d | SHA-512/256(SHA-512/256(header80))                                          | the PoW hash (Radiant)       |
| skein      | SHA-256(Skein-512-512(header80))                                            | sha256d(header80)            |
| qubit      | Luffa-512 → CubeHash-512 → SHAvite-512 → SIMD-512 → ECHO-512, first 32 bytes | sha256d(header80)            |
| odocrypt   | OdoCrypt(key) over header80‖0x01 (first 80 bytes encrypted), then KeccakP-800 rounds 10..21 of the 100-byte state, first 32 bytes; key = nTime − nTime mod 864000 | sha256d(header80) |
| firopow    | FiroPoW over the 124-byte kawpow-format parent (120-byte Firo header with a zero nNonce32 at offset 76) | sha256d(120-byte Firo header) |

FiroPoW = ProgPoW 0.9.4 with Firo's parameters: epoch length 1300, period 1, full dataset 1.5 GiB initial (+8 MiB
per epoch), KAWPOW light cache sizes, standard keccak-f800 padding (seed word 10 = 1, word 18 = 0x80008081; final
word 17 = 1, word 24 = 0x80008081), header hash = sha256d(version‖prev‖merkle‖time‖bits‖nHeight) byte-reversed;
the mix hash is verified. Firo main-net clamp: epochs above 926 (heights ≥ 1,205,100) use epoch 650.

Context rules, checked before the PoW:
- odocrypt: |parent nTime − block nTime| ≤ 7200 s (`MaxOdocryptParentDrift`), so the cipher key cannot be chosen
  freely (otherwise `aux-parent-time`).
- firopow: the parent must declare a Firo height >= 1,205,100, where Firo uses its terminal epoch (650) for every
  block (mainnet: from genesis; public testnet: from height 5000). A node therefore builds one FiroPoW light cache,
  and nobody can pin the algo to another epoch. Regtest, and the public testnet below height 5000, use the older
  rule: within ±2 epochs (`MaxFiroPowEpochDelta`) of the last firopow parent on the branch, the first one free.

Verified against Firo's firopow_test_vectors (55 vectors, epochs 0-419), the FIPS SHA-512/256 vectors and real
parent blocks (`pow/testdata/new_algo_blocks.json`): DigiByte skein 24748142/45/47, qubit 24748138/41/51,
odocrypt 24748137/39/48 and 24199988/96, 24200000 (two cipher keys), Firo 1430558-1430560 (epoch 650 clamp),
Radiant 400000 and 490000. Regtest mines all five (direct and merged; firopow merged) end to end.

## 4. Difficulty: LWMA per algorithm

Each algo has its own difficulty. Target spacing overall T = 60 s; per algo Ta = T * n, where n = number of algos
enabled at the candidate height (mainnet launch: 5 -> 300 s; eight: 480 s; all thirteen: 780 s). A disabled algo has no difficulty
(NextBits returns its pow limit and its blocks are invalid).
LWMA-1 (zawy12) over the last N = 45 blocks OF THAT ALGO (timestamps of those blocks, solvetime clamped to
[-6*Ta, 6*Ta]). Until an algo has N+1 blocks, use its powLimit (genesis difficulty, testnet: easy).
Mainnet fast start (FastStartLWMA): once an algo has at least 4 blocks, LWMA runs on the n = count-1 solvetimes
available instead of returning powLimit.
Difficulty is computed from the chain tip for the algo of the candidate block.
Timestamp rules: time > median of last 11 blocks; time <= now + 2 min (now = the node's local clock).

## 5. Anti-domination rules

- MaxConsecutive = 6: a block is invalid if the 6 previous blocks all use its algo (only while at least two
  algos are enabled).
- Chain weight ("geometric work"): weight(block) = floor((prod over the n algos enabled at that height of work_a)
  ^(1/n)), where the block's own algo uses the block's work and the others use their next difficulty
  (Myriadcoin-v2 idea), computed with an exact integer n-th root (deterministic). Algos not yet mined count at
  their pow limit, so a single active algo is damped by the n-th root and cannot dominate the early chain.
  Chain selection = most accumulated weight. Work(bits) = 2^256 / (target+1).

## 6. Rewards, emission, auto-balancing

- Units: 1 VNM = 1e8 sat. Base subsidy 10 VNM, halving every 1,051,200 blocks (~2 years).
  Hard cap = 21,024,000 VNM (sum of the series; enforce total <= cap).
- Auto-balancing: over the window W = 360 previous blocks, obs_a = share of algo a (with Laplace smoothing:
  (count_a + 1) / (W + n)), t_a = 1/n over the n algos enabled at the candidate height (disabled algos are
  excluded and earn 0). m_a = clamp(t_a / obs_a, 0.5, 2.0), computed with exact rationals.
  reward_a = base * m_a / sum_b(obs_b * m_b), rounded down to sat. (Emission is preserved in expectation.)
- Mainnet launch gate: every block after genesis must have time >= LaunchTime = 1798909200 (2027-01-02 17:00 UTC).
- Mainnet launch anchor (block 1 only). The launch gate constrains the time a miner writes in its own header, so
  on its own it would let blocks stamped after the launch be computed before it. Block 1 must therefore carry the
  header of a Bitcoin block that did not exist before the launch: exactly one coinbase output whose scriptPubKey
  is `6a 4c 54 "VNM" 01 <80-byte Bitcoin header>` (OP_RETURN, one push of 84 bytes), with value 0. Any other
  output starting with `6a 4c 54 "VNM" 01` makes the block invalid. The header H must satisfy: time(H) >=
  LaunchTime; bits(H) decode to a valid target T (not negative, zero or overflowing) with T <= 2 * target(0x170238da)
  (0x170238da is Bitcoin's nBits at block 982,144, 2026-12-29: at least half of that difficulty); and
  sha256d(H), read as a little-endian integer, <= T. Nothing else of Bitcoin is checked. Bitcoin lets a miner
  stamp its block up to two hours ahead, so H can exist shortly before LaunchTime on the wall clock; block 1 itself
  is still bound by the launch gate and by the future-time limit (time <= now + 120 s). Nodes hand out no work
  while the chain is at height 0 (`getblocktemplate`, `createauxblock`, `getauxblock`: error -10); block 1 is made
  by `launchblock <bitcoin header hex> <address>`, on any node, by anyone: a direct sha256d block at the starting
  difficulty. Regtest takes the same rules with `-launchtime` (launch rehearsals).
- Mainnet launch emission envelope: reward = min(reward, E(prev.time) - prev.supply), floored at 0, where
  E(t) = BaseSubsidy * (20 + max(0, t - LaunchTime) * 5 / (TargetSpacing * 4)) (integer division), capped at
  MaxMoney. prev.supply is the cumulative BlockReward up to prev. Testnet and regtest have no envelope.
- Coinbase maturity 100 blocks. Coinbase value <= reward + fees (the development fund output of §6.1 counts in it).
- No premine. Genesis coinbase is unspendable. Genesis (all networks): time 1797379200 (2026-12-16 00:00 UTC),
  algo sha256d direct, coinbase message "Veinium 2026-12-16 - mine what you want, protect small chains".
  Hashes: mainnet `000005be73c73cba9d724e76e78aaf0c69c2e5ad3da9841bbd0f93e2eb3b9ece` (bits 1e0fffff, nonce 854673),
  regtest `48eedf93acb4404b2fe61604ea88827169382d978880019a4c80b3160b476b7a` (bits 207fffff, nonce 0).
  Testnet3 (eight algos, 2026-12-16) uses its own coinbase message "Veinium testnet3 2026-12-16 - eight
  algorithms, one chain": `000002623f8042f052785dfad0ce922e4b049109fbd64f26c26133e6651ee1cd` (bits 1f00ffff,
  nonce 57680). The first testnet (`00004a02...f1d1`, magic "vnm") is retired.

### 6.1 Development fund (3 %)

Owner decision of 2026-12-16; it replaces the former "no developer fee" rule. Code: `consensus/devfund.go`.

- **Amount.** F = floor(S × 3 / 100) satoshis per block, where S is the block's final subsidy (`BlockReward`:
  after halving, the auto-balancing multiplier and, on mainnet, the launch emission envelope clamp). Fees are
  excluded: miners keep 100 % of the fees. If S = 0 then F = 0.
- **Coinbase rule.** When F > 0, the coinbase must contain at least one output whose scriptPubKey equals the
  network's fund script exactly (byte for byte) and whose value is >= F. A block that violates this is invalid
  (reject reason `bad-cb-devfund`, `consensus.ErrDevFund`; checked in `CheckContextual`, before any UTXO work).
  Several smaller outputs to the fund script do not add up: one output must carry at least F. The miner's own
  outputs may be anything else, with the coinbase total <= S + fees as before (§6).
- **Supply.** The fund is part of the subsidy, not on top of it: emission schedule, launch envelope and the
  21,024,000 VNM cap are unchanged. Miners receive 97 % of the subsidy plus all fees. At the base reward of 10 VNM,
  F = 0.3 VNM and the miner share is 9.7 VNM; per day on schedule 432 VNM to the fund and 13,968 VNM to miners; in
  the first year 157,680 VNM and 5,098,320 VNM; over all eras about 630,720 VNM (3 % of the cap, minus rounding).
- **Fund script** (consensus parameter `DevFundScript`, P2PKH, §9):

  | network  | address                                   | scriptPubKey                                          |
  |----------|-------------------------------------------|-------------------------------------------------------|
  | mainnet  | `VKWf4q6CvJe9mmDtmP3gyppigVP6dKJ7mF`      | `76a914611a60324eb8f7a370655dbcc84eca9d2be046b688ac`  |
  | testnet3 | `tUn77gwVyCzeTWNZCkFhL7Z7HpKRXKNsrP`      | `76a914efb749a4b641a72c035aeef9ad42eb3d70c19a3188ac`  |
  | regtest  | `tHBaqBBSjdVN1rSnBFdJ5J4BVjoRuABoRC`      | `76a91470867b1f3fcd794d790a75d254d8011985ed795888ac`  |

  The mainnet address was generated offline on the owner's machine (tools/fundkey, BIP39 24 words, BIP44 path
  m/44'/5656141'/0'/0/0); the key never touched a server. A build without it fails `TestMainnetDevFundAddressSet`,
  `veiniumd` refuses to start on mainnet and no mainnet block above genesis can be validated (`ErrDevFundUnset`).
- **Activation** (`DevFundHeight`): mainnet from height 1 (the first block after genesis, i.e. the launch);
  testnet3 from height 3000 (`TestNetNewAlgosHeight`, the algos 8..12 upgrade: blocks below 3000 are unaffected);
  regtest from height 1.
- **Templates.** Every coinbase the node builds pays output 0 = S + fees - F to the miner and output 1 = F to the
  fund script (`CreateCoinbaseWithDevFund`; no fund output while F = 0).
  - `getblocktemplate` (the pool builds the coinbase): `coinbasevalue` stays the total S + fees (Bitcoin / Dash
    convention, F included); `devfund` = {`script`, `address`, `amount` = F, `percent` = 3} is the mandatory
    output. When F > 0 the template also carries `founder` = {`payee`, `script`, `amount`} and
    `founder_payments_started` = true, the shape pool software already pays out of `coinbasevalue`.
  - `createauxblock` (the node builds the coinbase): `coinbasevalue` = S + fees - F, the value paid to the
    requested address; `devfund` = {`script`, `address`, `amount`, `percent`} describes the fund output already in
    the block. `submitauxblock` and `generatetoaddress` need nothing more.
- **Visibility.** `getblock` reports `devfund` (F of the block); transaction JSON flags the fund output of a
  coinbase with `"devfund": true`; `getblockchaininfo` and `getmininginfo` describe the rule (`devfund`:
  percent, address, script, activationheight, active; per algo `devfundsat`). The explorer labels the output
  "Development fund 3 %" and reports the cumulative total (API field `devfund`).

## 7. Multi-hardware finality

A block at depth >= FinalityDepth (10) is FINAL when the blocks built on top of it contain at least
FinalityPerFamily (2) blocks from each of at least FinalityFamilies (2) distinct hardware families (§1:
ASIC, GPU, CPU; only algos enabled at the tip count).
A node never reorganizes away a final block (local, checkpoint-like). Exposed by RPC `getfinality`.
No block is final while the tip is below `FinalityStartHeight` (mainnet: 1440, about one day; testnet and regtest:
0) or its cumulative weight is below `FinalityMinWeight` when a release sets one.
A node counts a block as final only once every block of its active chain up to the tip has passed all of its
checks, including the UTXO checks: a block connected but not yet validated never makes anything final.

Finality is local to each node. It protects a synced node against a deep reorg, but it is not agreement between
nodes: if someone published a heavier branch that forks below blocks the synced nodes hold as final, they would
refuse it while a node syncing for the first time would follow the heavier branch. Producing such a branch needs
more accumulated weight than the honest chain over the whole fork (§5). One algorithm alone cannot provide it, but two or
three can (WHITEPAPER §5).

## 8. Parent-chain registry (anti-51 % observation mode)

Every AuxPoW block records (ParentChainTag, parent header hash, parent prevhash, parent height if known
(kawpow carries nHeight; for bitcoin-family use BIP34 height in the coinbase when present), Veinium height).
Parent header hash: sha256d of the header, except X11 / Groestl parents (their block hash is the PoW hash),
Zcash parents (sha256d of the full header with solution) and Monero parents (block id, §3.3).
The registry detects:
- CONFLICT: two different parent headers recorded with the same (tag, parent height) — evidence of a parent reorg;
  the depth = how many recorded parent blocks were replaced. Alerts with depth >= 3 are "deep".
RPC `getparentregistry tag` and `getparentalerts`. v1 = observation only (no effect on Veinium consensus).

## 9. Transactions

Bitcoin-style UTXO transactions (version, inputs, outputs, locktime), Bitcoin serialization.
v1 scripts: P2PKH only (`OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG`; no P2SH, no multisig), secp256k1 ECDSA,
SIGHASH_ALL legacy sighash. Addresses: Base58Check, version byte 0x46 (mainnet, starts with 'V'),
0x7f (testnet and regtest, starts with 't'). Coinbase: input prevout null, scriptSig = BIP34 height + extra.

A non-coinbase transaction larger than 100,000 bytes (`MaxTxSize`) makes its block invalid (public testnet: from
height 5000; mainnet: from genesis): legacy signature hashing is quadratic in the transaction size.

## 10. Network

Magic mainnet `0xf7 0x56 0x4e 0x4d` (0xf7 "VNM"), testnet3 `0xf7 0x76 0x6e 0x33` (0xf7 "vn3"; default data
directory `testnet3`),
regtest `0xf7 0x72 0x6e 0x6d` (0xf7 "rnm"); regtest ports 27740 / 27741. P2P port 7740 / testnet 17740,
RPC port 7741 / testnet 17741 (127.0.0.1 only by default, user/password).
P2P messages: version, verack, ping, pong, getheaders, headers, getblocks, inv, getdata, block, tx, addr.
Framing: magic(4) | command(12, NUL padded) | length uint32 | checksum(4 = sha256d(payload)[:4]) | payload.

## 11. JSON-RPC (Bitcoin-compatible names where they exist)

getblockchaininfo, getblockcount, getbestblockhash, getblockhash h, getblock hash [verbose], getdifficulty,
getmininginfo (per enabled algo: id, difficulty, next reward, family, parentformat, direct), getnetworkinfo,
getpeerinfo, createauxblock address algo -> {hash, chainid, previousblockhash, coinbasevalue, devfund, bits, height,
target, algo} (any enabled algo, registry names), submitauxblock hash auxpowhex -> bool, getblocktemplate {algo}
(direct mining: sha256d, scrypt, x11, groestl; carries the mandatory `devfund` output, §6.1), submitblock hex, launchblock bitcoinheaderhex address (block 1 of mainnet, §6), generatetoaddress (regtest/testnet: x11/groestl direct,
randomx merged from a synthetic Monero parent; equihash is not CPU-mineable),
getnewaddress, getbalance, sendtoaddress addr amount, validateaddress, listunspent, getrawtransaction,
sendrawtransaction, getmempoolinfo, getfinality [hash], getparentregistry tag, getparentalerts, stop.

## 12. Layout

- `pow/`        sha256d, scrypt, kawpow (+ official test vectors, benchmarks)
- `core/types`  header, auxpow, tx, block, serialization, merkle, hashes (shared contract)
- `consensus/`  params, difficulty, rewards, finality, weight, validation, chainstate interface
- `node/`       storage, utxo, mempool, chain manager, p2p, rpc, wallet, registry, cmd `veiniumd`
- `tools/`      merged-mining simulator (fake parent chains per algo), load tester, testnet scripts
- Data dir: chosen by the node (`-datadir` overrides). Backups: E:\VEIN-backup.

Every package ships unit tests (`go test ./...` must pass). Load tests: tools/loadtest.

## 13. HD wallets (user wallets)

Light wallets (the web/installable wallet in `webwallet/`) use the Bitcoin standards, implemented in `hd/`:

- BIP39 recovery phrases: 12 words (128-bit entropy) by default, 24 accepted; official English wordlist
  (SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`); seed =
  PBKDF2-HMAC-SHA512(NFKD phrase, "mnemonic" + NFKD passphrase, 2048, 64 bytes).
- BIP32 on secp256k1; extended keys serialized with Bitcoin's version bytes (`xprv`/`xpub` on mainnet,
  `tprv`/`tpub` on testnet and regtest).
- BIP44 path `m/44'/coin'/0'/change/i`, change 0 = receive, 1 = change; gap limit 20 on both chains.
- Coin type: **5656141** (`0x564E4D`, "VNM" in ASCII) on mainnet — **provisional** until registered in
  SLIP-0044 (one constant, `hd.CoinType`); **1** on testnet and regtest (SLIP-0044 "testnet, all coins").
- Addresses: P2PKH of the compressed public key (§9). Test vector (phrase "abandon ×11 about", no passphrase):
  mainnet `m/44'/5656141'/0'/0/0` = `VSz5Nd5ywAFwENU5m9JW3cUsb7vm9tNrh5`, testnet `m/44'/1'/0'/0/0` =
  `tCEDTHevFvG9CF6SCw3c4E7yxi9Tmnvr2x`.
- Wallet policy (matches the node's relay policy): fee rate in sat per 1000 bytes, at least 1000; size estimate
  10 + 149·inputs + 34·outputs bytes; change below 546 sat (dust) is added to the fee; at most 100 000 bytes per
  transaction; coinbase outputs spendable after 100 confirmations.
