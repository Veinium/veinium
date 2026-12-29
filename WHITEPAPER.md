# Veinium (VNM) whitepaper

**Mine what you want, earn VNM too, and help protect small chains against 51 % attacks.**

Version 1 (testnet), 2026-12-16. Every number in this document comes from `consensus/params.go` and the
consensus code. [SPEC.md](SPEC.md) gives the exact byte-level rules.

## 1. Problem

**Small proof-of-work chains get 51 %-attacked.** A coin that shares its algorithm with a much larger coin can be
attacked with rented or borrowed hashrate. Hashrate marketplaces rent more than the whole network hashrate of
most small coins for a few hours, at a cost far below what a double-spend can earn. Small SHA256d, scrypt, Ethash
and KawPow chains have been reorganized many times this way.

**Miners must choose one coin.** A miner points their hardware at one chain at a time. Every new coin competes
with every existing coin for the same hashrate. As a result, new chains start with almost no security and stay
easy to attack.

Merged mining (AuxPoW, introduced by Namecoin) partly solves the second problem: one unit of work can secure
several chains at once. However, a chain that is merged-mined on **one** algorithm is only as safe as the pools
of that one parent family. Those pools can also attack it at zero marginal cost.

## 2. Design

Veinium is a UTXO chain (Bitcoin-style transactions, P2PKH, secp256k1). Its consensus combines six ideas.

### 2.1 Multi-algo AuxPoW

The protocol defines thirteen algorithms in three hardware families. Mainnet launches with the five that are
verified end to end; the others run on testnet (ids 8..12 from testnet height 3000) and join mainnet through an
announced activation height.

| id | algo | family | direct mining | merged-mining parents | mainnet |
|---|---|---|---|---|---|
| 0 | sha256d | ASIC | yes | Bitcoin-family chains | launch |
| 1 | scrypt (1024,1,1,32) | ASIC | yes | Litecoin-family chains | launch |
| 2 | KawPow | GPU | no (aux only) | Ravencoin-family chains | launch |
| 3 | X11 | ASIC | yes | Dash-family chains | launch |
| 4 | Groestl | GPU | yes | Groestlcoin | launch |
| 5 | Equihash (200,9) | ASIC | no (aux only) | Zcash | later |
| 6 | Equihash (144,5) | GPU | no (aux only) | BitcoinZ, Gemlink, LitecoinZ | later |
| 7 | RandomX | CPU | no (aux only) | Monero (P2Pool merge-mining tag) | later |
| 8 | SHA-512/256d | ASIC | yes | Radiant | later |
| 9 | Skein | ASIC | yes | DigiByte, Myriadcoin | later |
| 10 | Qubit | ASIC | yes | DigiByte, Myriadcoin | later |
| 11 | Odocrypt | GPU | yes | DigiByte | later |
| 12 | FiroPoW | GPU | no (aux only) | Firo | later |

Each new algo is checked against its official test vectors and real parent-chain blocks before it is enabled.
Odocrypt changes its cipher every 10 days, so a merged-mined Odocrypt parent must be within 2 hours of the
Veinium block. A FiroPoW parent must be at Firo's final epoch, so a node builds a single cache for it.

Every rule below counts only the algos enabled at the height concerned (n = 5 at the mainnet launch).

A block is either **direct** (the miner hashes the 80-byte Veinium header) or **merged-mined**. A merged-mined
block uses Namecoin-compatible AuxPoW: a pool mining a parent chain commits the Veinium block hash in its parent
coinbase (`fa be 6d 6d` ‖ aux merkle root ‖ size ‖ nonce). Any parent share whose PoW hash meets the Veinium
target becomes a Veinium block. The merged-mining chain id is **0x564E** ("VN", 22094). It does not collide with
the chain ids of known merged-mined chains (Namecoin 0x0001, Myriadcoin 0x005A, Dogecoin 0x0062, ...), so
Veinium can sit next to them in the same aux merkle tree.

Miners do not need to change the coin they mine. A Litecoin+Dogecoin pool can add Veinium as one more aux chain
and pay its miners in VNM on top.

### 2.2 LWMA per algorithm

Each algo has its own difficulty. The overall target spacing is **T = 60 s**. Each algo targets
**Ta = T × n** (300 s with the five launch algos, 480 s with eight, 780 s with all thirteen), so with every
enabled algo active the chain produces one block every 60 seconds on average.

Difficulty uses LWMA-1 (zawy12) over the last **N = 45 blocks of that algo**, with solve times clamped to
[−6·Ta, +6·Ta], i.e. ±1800 s with the five launch algos (Ta = 5 × 60 s). Until an algo has N+1 = 46 blocks, and whenever LWMA would give an easier
target, the algo's floor (powLimit) applies. Timestamps must be above the median of the last 11 blocks and at
most 120 s in the future.

Because difficulties are separate, hashrate arriving on or leaving one algo does not change the others.

### 2.3 Geometric chain weight and anti-domination

Nodes do not pick the chain with the most raw work, because raw work is not comparable across algorithms.
Each block gets a **geometric weight** (an idea from Myriadcoin v2):

```
weight(B) = floor( ( Π_{a ∈ enabled algos} W_a )^(1/n) )     (exact integer n-th root)
W_a = Work(bits of B)                 if a is B's algo
W_a = Work(next difficulty of algo a) otherwise
Work(bits) = 2^256 / (target + 1)
```

The best chain is the one with the highest sum of block weights. A block that is cheap on one algo cannot
outweigh the difficulty in force on the others. A miner far stronger than the network on two or three algos can
still outweigh the honest chain without work on the others (§5). Algos with no blocks
yet count at their floor, so one active algo alone is damped by the n-th root.

**MaxConsecutive = 6**: a block is invalid if the 6 blocks before it all use its algo. One algo alone can never
produce more than 6 blocks in a row. A single-algo attacker must also win blocks on another algo.

### 2.4 Auto-balancing rewards

To keep the enabled algos evenly used, the reward of a block depends on how often its algo appeared in the last
**W = 360 blocks**:

```
obs_a = (count_a + 1) / (W + n)                     (Laplace-smoothed share of algo a)
t_a   = 1/n                                          (target share)
m_a   = clamp(t_a / obs_a, 0.5, 2.0)
reward_a = floor( base × m_a / Σ_b (obs_b × m_b) )   (in satoshis, exact rational arithmetic)
```

The algo that is under-represented pays more and the over-represented one pays less. This pulls hashrate
towards the weakest algo, which is the one an attacker would target. The denominator normalizes the rewards: if
the next blocks follow the observed mix, the expected reward per block is exactly `base`, so the emission
schedule is unchanged in expectation. Whatever happens, the cumulative subsidy is clamped to the hard cap.

Examples with the five launch algos enabled, base = 10 VNM (first era), counts over the last 360 blocks:

| sha256d / scrypt / kawpow / x11 / groestl blocks | sha256d | scrypt | kawpow | x11 | groestl |
|---|---|---|---|---|---|
| 72 / 72 / 72 / 72 / 72 (balanced) | 10.0000 | 10.0000 | 10.0000 | 10.0000 | 10.0000 |
| 144 / 108 / 72 / 36 / 0 | 6.2503 | 8.3146 | 12.4150 | 24.4944 | 24.8299 |
| 180 / 90 / 90 / 0 / 0 | 7.5884 | 12.1747 | 12.1747 | 30.3534 | 30.3534 |

With five algos, the reward of one block in the first era ranges from about 4.56 VNM to about 39.04 VNM (for
example, after 360 blocks of a single algo a block of a missing algo pays 38.73 VNM and one more block of the
dominant algo pays 9.68 VNM).

### 2.5 Multi-hardware finality

A block is **final** when at least **10 blocks** have been built on top of it **and** those blocks include at
least **2 blocks from each of at least 2 hardware families** (ASIC: sha256d, scrypt, X11, Equihash 200,9,
SHA-512/256d, Skein, Qubit; GPU: KawPow, Groestl, Equihash 144,5, Odocrypt, FiroPoW; CPU: RandomX). A node never reorganizes away a final block. This works like an
automatic checkpoint. RPC `getfinality` reports it.

**On mainnet, no block is final before height 1,440 (about the first day).** Until then competing branches are
settled by weight alone, whatever their depth.

A synced node never drops a final block, whatever branch it is shown. To make its own branch final on other nodes, an
attacker needs blocks from ASIC **and** GPU hardware; one algo of each family is enough.

### 2.6 Parent-chain registry

Every merged-mined block records (parent chain tag, parent header hash, parent previous hash, parent height,
Veinium height). The parent height comes from the KawPow header's nHeight, or from the BIP34 height in a
Bitcoin-family coinbase when it is present. If two different parent headers are recorded for the same
(tag, parent height), the parent chain was reorganized. The registry reports the depth of the replaced
section, and alerts with depth ≥ 3 are flagged as **deep**. Pools and small parent chains can watch
`getparentalerts` and `getparentregistry` to spot a 51 % attack on a parent chain in real time.

In v1 the registry only observes and has no effect on Veinium consensus.

## 3. Emission

| parameter | value |
|---|---|
| unit | 1 VNM = 100,000,000 sat |
| base reward | 10 VNM per block (before auto-balancing) |
| block time | 60 s effective (T × n per algo, n enabled algos) |
| blocks per day / year | 1,440 / 525,600 |
| halving interval | 1,051,200 blocks (2 years at 60 s) |
| hard cap | 21,024,000 VNM (= 2 × 10 VNM × 1,051,200, enforced on the cumulative subsidy) |
| coinbase maturity | 100 blocks |
| max block size | 2,000,000 bytes |
| development fund | 3 % of each block subsidy (fees excluded), part of the cap |

Base emission is 14,400 VNM per day in the first era. Half of the supply (10,512,000 VNM) is issued in the first
2 years, 75 % after 4 years, 87.5 % after 6 years. Rewards are computed by integer right shifts in satoshis, so
the subsidy reaches zero after 30 halvings (block 31,536,000, about 60 years). The sum of all subsidies is
21,023,999.86 VNM, just under the cap. Transaction fees go to the miner on top of the subsidy.

**Development fund.** Every block pays `floor(subsidy × 3 / 100)` to the protocol development fund; the miner
keeps the remaining 97 % of the subsidy and 100 % of the fees. The fund is part of the subsidy, so the emission
schedule and the 21,024,000 VNM cap do not change. At the base reward of 10 VNM a block pays 0.3 VNM to the fund
and 9.7 VNM to the miner; at the auto-balancing extremes of the five launch algos, a 5.00 VNM block pays
0.15 / 4.85 VNM and a 38.73 VNM block 1.16 / 37.56 VNM. On schedule that is 432 VNM per day to the fund and
13,968 VNM to miners; 157,680 VNM and 5,098,320 VNM in the first year; about 630,720 VNM to the fund over all
eras. A block without the fund output is invalid ([SPEC §6.1](SPEC.md)).

## 4. Fair launch

- **No premine.** The genesis coinbase pays 0 VNM to an unspendable `OP_RETURN` output. Nodes never add it to
  the UTXO set.
- **No presale, no ICO, no token sale, no investor allocation.**
- **3 % development fund, written in the protocol and visible on-chain.** Every block must pay floor(3 % of its
  subsidy) to the network's fund script; the miner receives the other 97 % and 100 % of the transaction fees. The
  fund accrues block by block (about 630,720 VNM over the chain's life, inside the 21,024,000 VNM cap), never in
  advance, and the explorer labels every fund output and shows the running total.
- The genesis coinbase message is `Veinium 2026-12-16 - mine what you want, protect small chains`. The mainnet
  genesis hash is `000005be73c73cba9d724e76e78aaf0c69c2e5ad3da9841bbd0f93e2eb3b9ece` (sha256d, bits 0x1e0fffff,
  nonce 854673, time 2026-12-16 00:00 UTC).
- Mainnet difficulty floors: 0x1e0fffff for sha256d, scrypt, X11 and Groestl (about 2^20 hashes, the Litecoin
  floor) and 0x1e00ffff for KawPow (about 2^24 hashes, the Ravencoin floor).
- **Announced launch time.** Mainnet blocks dated before **2027-01-02 17:00 UTC** are invalid.
- **Block 1 is tied to Bitcoin.** A date written in a block is chosen by its miner, so the launch time alone would
  not stop someone from computing blocks in advance and releasing them in the launch second. Block 1 must contain
  the header of a real Bitcoin block whose own timestamp is at or after the launch time, with Bitcoin-grade proof
  of work. That header cannot be known before a Bitcoin miner finds the block, and every Veinium block builds on
  block 1, so no part of the chain can be prepared ahead, by us or by anyone else. In practice mining starts with
  the first Bitcoin block after 17:00 UTC, on average about ten minutes later. Two limits, stated plainly. Bitcoin
  lets a miner stamp its block up to two hours ahead of the real time, so a Bitcoin miner could make such a header
  appear before 17:00 UTC, by two hours at most. And someone with a large share of Bitcoin's hashrate could spend
  about half a Bitcoin block of work to forge one. Both need a Bitcoin miner; neither gives the days of
  preparation that the launch time alone would allow.
- **Launch emission envelope.** At launch, difficulty starts at those floors while large merged-mining pools
  bring their full hashrate at once, so the first blocks come much faster than one per minute. The total supply
  is therefore capped by wall-clock time: the cumulative subsidy may not exceed
  `10 VNM × (20 + 1.25 × minutes since launch)`. Rewards past that line are 0 until the clock catches up. In our
  launch simulation with the three original algos (1 EH/s sha256d, 1 PH/s scrypt, 10 GH/s KawPow arriving at
  once), about 770 blocks are found in the first 10 minutes but they pay only 320 VNM in total, and day one pays
  14,801 VNM against 14,400 on schedule. With the five launch algos (adding 1 PH/s X11 and 1 TH/s Groestl), day
  one pays about 15,200 to 15,500 VNM depending on the random draw: about 14,700 to 15,050 VNM to miners (97 %)
  and 455 to 466 VNM to the development fund (3 %). At normal pace the envelope never binds: it has a 25 % margin
  plus 20 blocks. Run it yourself with `go run ./tools/launchsim` (it reports the fund share).
- **Fast-start difficulty.** On mainnet, LWMA starts working after 4 blocks of an algo, using the blocks
  available, instead of waiting for its full 45-block window.

## 5. Security analysis and limits

**What the design protects against**

- *Single-algo rented hashrate.* Renting more than the whole network on one algo is no longer enough. The
  attacker is limited to 6 consecutive blocks, one algo moves the geometric weight only by its n-th root, and
  finality requires blocks from two hardware families.
- *Difficulty manipulation on one algo.* LWMA per algo with clamped solve times, median-time-past and a 120 s
  future limit bound timestamp games. A hashrate spike on one algo only moves that algo's difficulty.
- *Hashrate imbalance.* Auto-balancing rewards make the least-mined algo the most profitable one, so honest
  hashrate flows to the attack surface.
- *Deep reorganizations.* Multi-hardware finality makes reorganizations beyond the final block impossible for
  an honest node.

**Limits (stated honestly)**

- *Two or three algos can be enough for a reorganization.* The difficulty of an algo that a private branch leaves
  unmined stays where it was, so that branch keeps its weight. In simulations with the consensus code and the five
  launch algos, an attacker with 10 times the network's hashrate on X11 and Groestl, or 2 times on Scrypt, X11 and
  Groestl, and nothing elsewhere, outweighed the honest branch in most runs, over one hour and over 24 hours. One
  algo alone never did. A rule that eases the difficulty of a stalled algo, which would make such branches lose
  after a few hours, is under review and is not in this release. Synced nodes are protected by finality once it has
  started (§2.5); during the first day, and for a node syncing for the first time, they are not. Do not credit
  large deposits before finality has started, and prefer to wait for the first week.

- *Merged mining cuts both ways.* The largest pools of a parent family can produce Veinium blocks at zero
  marginal cost. If they collude on several algos, they can attack. Multi-algo weight and finality raise the bar
  (two families are required), but they do not remove the risk. Security grows with the number of independent
  pools that merge-mine Veinium.
- *Finality is local.* Like a checkpoint, it is decided by each node from the chain it has seen. Two nodes
  that saw different competing chains during a partition could finalize different blocks and need manual
  intervention. Finality also depends on liveness: if one hardware family stops producing blocks (for example,
  no KawPow miners), the chain keeps working but no new block becomes final until that family returns.
- *The registry is observation only.* Parent chain tags are self-declared by pools and can be wrong. Parent
  height is only known when the parent provides it (KawPow nHeight, BIP34). Alerts are signals, not proofs.
- *Hardware diversity at launch is two families.* The CPU family (RandomX) runs on testnet and joins mainnet
  later. KawPow has no direct mining, so its blocks need a merged-mining parent; Groestl GPU blocks can be mined
  directly.
- *An enabled algo nobody mines is cheap.* Every valid block weighs the same, so an enabled algo without honest
  hashrate lets anyone mine it near its floor. Auto-balancing raises its reward to pull honest miners in, but
  until they come, attacking takes less work than the total hashrate suggests. Algos are therefore enabled on
  mainnet only when pools are ready to mine them.
- *Reward variance.* A block can pay between about 0.46× and 3.9× the base reward. Pools that switch algos
  often will see larger payout variance. This is the incentive that rebalances hashrate.
- *Young code.* The implementation is new and has not been audited yet. Do not treat testnet coins as having
  value.

## 6. Roadmap

1. **Testnet** (now): public testnet, pool integrations (Miningcore), block explorer, merged-mining trials with
   parent chains of every algo, load and reorg testing.
2. **Security review**: internal review of consensus, AuxPoW validation, P2P and wallet code, with free automated
   checks on every change (see docs/security-review-2026-12.md). Consensus constants are frozen before mainnet. No
   independent security review has been done: the mainnet launches with the internal review and the reports of
   outside researchers only. Independent reviews are welcome.
3. **Mainnet**: fair launch at a pre-announced time with source code and binaries published beforehand. No
   premine, no presale; a 3 % development fund written in the protocol.
4. **Activations**: Equihash (200,9), Equihash (144,5), RandomX, SHA-512/256d, Skein, Qubit, Odocrypt and
   FiroPoW on mainnet at announced heights, once pools have merged-mined them end to end on testnet (and, for
   RandomX, once seed-cache rate limiting ships).
5. **v2 research**: direct KawPow mining and possible consensus use of the parent-chain registry.

## License

MIT. See [LICENSE](LICENSE).
