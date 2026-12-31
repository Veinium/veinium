# Changelog

All notable changes to Veinium (vein-core). Versions follow [Semantic Versioning](https://semver.org/); testnet
builds are pre-releases of 1.0.0. The 1.0.0-testnet1 to -testnet3 entries were reconstructed from the git history
(those builds were not tagged).

## [Unreleased]

## [1.0.0] - 2026-12-31

The mainnet release. Every mainnet node must run it.

- **consensus (mainnet block 1): launch anchor.** Block 1 must carry, in a zero-value coinbase output, the header
  of a Bitcoin block whose own timestamp is at or after the launch time, with valid proof of work at no less than
  half of Bitcoin's difficulty of 2026-12-29. The launch time rule only constrained the time a miner writes in
  its own block, so blocks could have been computed before the launch and released in its first second; with the
  anchor, nothing of the chain can exist before that Bitcoin block does. Mining starts with the first Bitcoin
  block after 2027-01-02 17:00 UTC. Blocks from height 2 on, testnet and plain regtest are unchanged.
- RPC: `launchblock <bitcoin header hex> <address>` makes block 1 on any node (a sha256d block at the starting
  difficulty, solved on the CPU). Until block 1 exists, `getblocktemplate`, `createauxblock` and `getauxblock`
  answer -10, "mining has not started: waiting for the launch block"; pool software needs no change. In that state
  the `warnings` field of `getblockchaininfo`, `getmininginfo` and `getnetworkinfo` says that the chain is waiting
  for block 1. When the launch block joins the chain, every node writes one log line with its hash and the hash
  and time of the Bitcoin block it is anchored to.
- p2p: protocol version 2. Mainnet nodes refuse peers that announce version 1: such builds do not enforce the
  launch anchor. The wire format is unchanged; testnet and regtest accept both versions.
- veiniumd: `-launchtime <unix time>` (regtest only) gives a private chain the mainnet launch rules, to rehearse a
  launch.
- web wallet: a mainnet wallet can be created or restored before the launch. It shows its mainnet addresses, to
  give to a pool or a miner, and says when mining starts; it reads no balance and refuses to sign until the launch
  time (2027-01-02 17:00 UTC), and the server still refuses mainnet requests until then. When the server has a
  mainnet explorer configured, mainnet is the network selected on first use. The BIP44 path of mainnet addresses
  is `m/44'/5656141'/0'/…`, as before.
- web wallet, fix: on mainnet before the launch, the Receive screen showed no address and no QR code after the
  wallet had been locked and unlocked in the same page (Lock button, inactivity lock or a network switch); a
  reload brought it back. The keys and the addresses themselves were never affected. The Receive screen now
  derives its address from the keys in every case, and a network read still running when the wallet is locked
  is dropped instead of being reused by the next session.
- web wallet: on mainnet before the launch the Send screen says when sending opens and its fields and Review
  button are disabled (it looked usable, although nothing could be signed).
- veinium-cli: the passphrase of `encryptwallet`, `walletpassphrase` and `walletpassphrasechange` is always sent
  as text; a passphrase made of digits only was sent as a number and refused by the node.
- warnings: when the last 6 blocks all come from one algorithm and the last one is more than 5 minutes old,
  `getblockchaininfo`, `getmininginfo` and `getnetworkinfo` say that the chain is waiting for a block from another
  algorithm (the rest rule), where a waiting chain used to look like a network fault.
- mining RPC: before the announced mainnet launch the node hands out no work. `getblocktemplate`,
  `createauxblock` and `getauxblock` return error -10, "mining has not started: mainnet mining starts at
  2027-01-02 17:00:00 UTC (in …)", where they used to return a template dated now, which could only produce
  invalid blocks. From the launch second the template's time and minimum time are never before the launch. Pools
  can therefore connect their node and their miners days ahead. No consensus rule changes.
- testnet/regtest: `generatetoaddress` starts again on a new template when another block takes the height it was
  searching, where it used to finish its search on the old parent and produce a side-branch block. On 2026-12-28
  this left the public testnet without a new block for 18 minutes. It also stops when its caller goes away: the
  node used to keep one CPU core busy until the search ended, even after the client had given up; and a running
  search no longer delays the node's shutdown. All of this applies to the direct algorithms. The command does not exist on mainnet.
- changelog: the version links at the bottom pointed to a repository that does not exist; they now point to the
  releases published on GitHub (testnet7 to testnet17).
- p2p: a second DNS seed, `seed2.veinium.org`, on a machine in another datacenter, so a new node can still find
  peers when the first seed is down. A seed name that does not resolve is skipped.
- **mempool: one peer could make the orphan pool use far more memory and CPU than its limits suggest** (reported
  privately by cezo484, 2026-12-27). The pool held at most 100 transactions of 100,000 bytes, but an orphan was
  indexed by the parent of every input, with no limit on inputs: 100 orphans of about 2,400 inputs each cost a node
  about 120 MiB of memory and several seconds of CPU for 9.4 MiB sent, could be repeated, and pushed other peers'
  orphans out. Now an orphan has at most 100 inputs (a larger transaction is not kept until its parents are known)
  and one peer holds at most 25 orphans, its own oldest making room for a new one. Node policy only. Regression test:
  `TestOrphanPoolLimits`.
- **node rule, mainnet only: finality starts at height 1,440 (about one day) instead of 10,080 (one week).** Not a
  block-validity rule; it changes from which height a node refuses to reorganize final blocks. Reason: a miner far
  stronger than the network on two or three algorithms can outweigh the honest chain (WHITEPAPER §5), and finality
  is what protects synced nodes. Cost: a network split lasting past that height locks each side on its blocks.
- rpc: `getfinality` reports `finalitystartheight` and `finalitystarted`.
- docs: the claim that an attacker needs work on every algorithm was wrong and is corrected; two or three algorithms
  can be enough for a reorganization (WHITEPAPER §5, with simulation figures). The documents now say that no mainnet block is final
  before finality starts, list the testnet rule of block 12,000 and the two Go modules, and describe the current FiroPoW
  parent rule.
- docs: the documents no longer say that an independent security review is planned before v1.0.0. None has been done;
  the mainnet launches with the internal review and the reports of outside researchers only.
- ci: the macOS tests run in their own workflow, started by hand before a release: GitHub repeatedly had no hosted
  macOS runner to give, and the unacquired job showed as a failure with no test run. Every push still builds macOS.
- build: the Go module path is now `github.com/Veinium/veinium`, the path of the public repository (it was `vein`). Every internal import and the `-X …/internal/version.Version` linker flag follow. No behaviour, consensus rule or file format changes.
- docs: README and CONTRIBUTING state the Go version that `go.mod` requires (Go 1.27.5 or newer; they said 1.27). A test now fails when the module path differs from the repository path or when a document states another Go version than `go.mod`.

## [1.0.0-testnet17] - 2026-12-25

Security release, recommended for every node and wallet. No consensus rule changes: a node on 1.0.0-testnet16
stays on the same chain, without the protections below.

### Security
- **node: a node kept from verifying one valid block could make a minority branch final** (reported privately by
  a security researcher, 2026-12-24). KawPoW and FiroPoW blocks whose parent epoch is not cached need a light-cache
  build, which the node rations; blocks over the ration wait unverified in a small queue. A peer could spend the
  ration with fake blocks so that one valid block was set aside, let the node build on a competing block, and
  keep the valid block out until the node's own branch was 10 blocks deep. The node then held that branch as
  final and refused the heavier chain built on the block it never verified, even after the attack had stopped.
  Now finality does not advance while a block is waiting unverified in the light-cache or RandomX queue, nor for
  one hour after the last block was deferred or dropped unverified; the hold survives a restart (file
  `finality-hold` in the data directory). During a hold the node follows the heaviest valid chain, so it rejoins
  the majority as soon as it can verify the block, and finality resumes afterwards. Still true: while its build
  ration is kept spent, a node can be delayed on a minority branch, and its finality does not advance. Node
  policy only.
- **wallet: public keys stored in wallet.dat were not checked against the seed** (reported privately by cezo484,
  2026-12-25). An encrypted wallet keeps the public keys of its key pool in clear so that it can hand out
  addresses while locked. Someone able to write the file, without the passphrase, could replace those keys with
  his own: unlocking checked the first key only, and the next payment sent its change to him. Unlocking and
  changing the passphrase now check every stored key against the seed. On a mismatch the pool is rebuilt from the
  seed and saved, the wallet stays locked and an error says so; the next unlock works. Still true: a locked
  wallet has no secret to check its file with, so an address handed out while locked from a modified file can
  be foreign; the next unlock reports it. Labels and counters in the file are not authenticated yet.
- **node: after a disk error, the next good block was marked invalid and its sender banned** (reported privately
  by hypothesis-next, 2026-12-24; follow-up on the disk-error handling of 1.0.0-testnet16). When writing a
  block's undo data failed (full disk, I/O error), the node's applied chain stayed one block behind its block
  index. The next block could then not extend the applied chain, and the node blamed the block: it marked it
  invalid for good and banned the peer. The node now catches up with its block index first; while that fails it
  reports its own state (`ErrOutOfSync`), keeps the block and invalidates nothing.
- **node: finality lagged after an invalid block ended a branch connected in one step** (reported privately by
  Mehmet, 2026-12-23). After the invalid last block was dropped, the node's last final block stayed at the old
  fork height, so it could accept a fork below a block that its peers held as final. Finality now settles on the
  applied tip whenever a chain update ends well.

### Changed
- explorer: index records are limited to 64 MiB on write as well as on read, and a request for recent blocks is
  capped at 1,000 entries; record frames in the explorer index and the wallet history are built without size
  arithmetic.
- walletui: the mined-block log line quotes its values, and the algorithm name it logs comes from a fixed list.
- build: the Docker base images are pinned by digest, and the GitHub Actions used by CI are updated (still
  pinned by commit).

## [1.0.0-testnet16] - 2026-12-23

Public testnet: upgrade before block 12,000, where the Equihash commitment rule below activates. A node still on
an older release may follow a different chain from that height.

### Security
- **wallet: the passphrase key derivation was light for an offline attack** (found in an internal review,
  2026-12-23). wallet.dat seals the seed with scrypt; at N = 2^15 (32 MiB, about 0.04 s per guess) a stolen
  wallet.dat with a short passphrase could be guessed quickly on GPUs. New encryptions and passphrase changes now
  use N = 2^18 (256 MiB, about 0.4 s per unlock). Unlocking then needs about 256 MiB of free memory for a
  moment (one derivation at a time; the buffer is returned to the system right after): check this on a very
  small server before changing its passphrase. Existing wallets keep opening with the parameters stored in
  them; change the passphrase once to move to the new cost. The web wallet (PBKDF2-SHA256, 600,000 rounds) is
  unchanged.
- **node: blocks dated too far in the future could fill the node's disk with log lines** (reported privately by a
  security researcher; fixed 2026-12-23). The future-time rule runs before any PoW check, and such a block carries
  no peer penalty (a wrong clock is not proof of bad intent), so a peer could send them without end, each one
  writing a line to debug.log, which had no size limit. Now blocks rejected without a penalty (time too far in the
  future, fork below the final block) are logged at most four times per peer in 10 minutes, a peer sending more
  than 64 of them in 10 minutes is disconnected (not banned), and debug.log is rotated at 64 MiB into
  debug.log.1. Node policy only: no consensus change.
- **node: a RandomX block with a fake proof held the chain lock for a full RandomX hash** (found in an internal
  review, 2026-12-23). With its seed key already cached, a block with a junk parent proof cost the node one
  light-mode RandomX hash (about 0.26 s) while holding the chain lock, and only then was its sender banned. A ban
  covers one IPv4 address or one IPv6 /64, so a holder of an IPv6 /48 could keep stalling block processing. Now
  that hash is computed before the lock (at most two at a time, never building a seed cache, after the same cheap
  checks as before), and past four failed RandomX proofs in 10 minutes from inbound peers of one IPv4 /24 or
  IPv6 /48, randomx blocks from inbound peers of that network are dropped unverified for one hour (outbound peers,
  the node's sync path, are never muted). Node policy only: no consensus change, the same
  blocks are accepted and refused.
- **node: a refused transaction could still cost the node its full signature checks, under the pool lock** (found in
  an internal review, 2026-12-23). The pool verified the signature of each input before it knew whether the
  transaction conflicted, missed an input or paid too little, and it held its lock while doing so. The signature
  hash is quadratic in the transaction size (about 200 ms for a 100 kB transaction with 675 inputs), and those
  refusals carry no peer penalty. Now every check that needs no signature runs first, signatures are verified
  outside the lock, and the inputs are resolved again before the transaction enters the pool. No consensus change.
- **consensus: an Equihash (Zcash-family) merged-mining proof could be made without mining** (reported by Mehmet,
  2026-12-23). The commitment to the Veinium block was read in the parent coinbase input script. Since NU5 the
  txid of a v5/v6 Zcash transaction does not cover input scripts, so a real Zcash block kept a valid merkle root,
  header hash and Equihash solution after that script was rewritten to point at any Veinium block. The commitment
  is now read only in a zero-value OP_RETURN coinbase output (covered by the txid of every transaction version),
  exactly one output may carry it, and the parent timestamp must be within 2 h of the block time. Consensus change
  for equihash200 and equihash144 (neither is enabled on mainnet at launch). Mainnet and regtest apply it from
  genesis; the public testnet from `ZcashOutputCommitHeight` (block 12,000), because its equihash144 block 3276
  was mined with the old form.
- **node: unknown RandomX seed keys on the best chain built caches with no global limit, and the ban list had no
  cap** (reported by Mehmet, 2026-12-22). A forged block that extends the best chain with a new seed key costs its
  sender no work, and each one made the node build a 256 MiB cache. The one-key-per-hour budget was kept per
  connection, so it started again at every reconnect. Now a global bucket bounds these builds (4 at once, then one
  per minute; one per 2 s while the node is catching up) and a block over the budget is deferred, not built; the
  key budget is counted per source network (an IPv4 address or an IPv6 /64); the ban list drops expired entries at
  each ban and holds at most 10,000 entries. No consensus change. `getmininginfo` shows `bestchaintokens`.
- **consensus: the FiroPoW parent-epoch rule below public testnet height 5000 read a value that two nodes could
  hold differently** (private report by senastor, 2026-12-22, GHSA-6v9g-vm28-hgqf). The rule compared a parent's epoch
  with the parent height recorded for the last FiroPoW block. That height comes from the AuxPoW, which the block hash
  does not cover. Two blocks could shut honest Firo parents out until height 5000, and one block with two valid
  proofs could split two nodes. The epoch is now free below `FiroPowMinParentFrom`; from that height the
  terminal-epoch rule applies as before. Public testnet (heights 3000 to 4999) and regtest only: mainnet applies the
  terminal-epoch rule from genesis and does not enable FiroPoW at launch.
- **node: a light chain could become final** (private report, 2026-12-17). Finality counts blocks, not work, so a
  node still syncing, or any node in the first hours of a network, could make a cheap branch final and then refuse
  the real chain. No block is final now while the tip is below `FinalityStartHeight` (mainnet: 10080, about one
  week) or the chain is lighter than `FinalityMinWeight` (set by each release; none yet). Node rule, not a block
  validity rule. Regression test: `TestFinalityFloor`.

### Fixed
- **wallet (Windows): "Browse…" on the backup page closed the wallet.** The "Save as" dialog's file filter was
  built with syscall.StringToUTF16, which panics on the NUL separators the filter needs, and the panic ran in the
  dialog goroutine. The filter is now built unit by unit, and a default file name holding a NUL gives an empty
  name instead of a crash.
- **node: a node one release behind a rule change banned its peers, looked healthy, and stayed stuck after the
  upgrade** (reported in GitHub issue 16). Three changes:
  - `banlist.json` records the release that wrote it. Bans written by another release are dropped at start,
    with a log line, so an upgrade is enough to reconnect. Bans set by hand with `setban` are dropped too.
  - `warnings` in `getblockchaininfo`, `getmininginfo` and `getnetworkinfo` now reports a node with no peers, a
    tip older than two hours, and bans that may come from an out-of-date node. `verificationprogress` follows
    the age of the tip instead of always being 1.
  - `veiniumd` no longer stops when the default `veinium.conf` in the home directory cannot be read (a systemd
    unit with its own `-datadir`): it logs the fact and continues. An explicit `-conf` must still be readable.
  Tests: `TestBansOfAnotherReleaseAreDropped`, `TestWarningsShowAStalledNode`,
  `TestParseArgsUnreadableDefaultConf`.

- **wallet: a passphrase change whose save failed reported success** (private report, 2026-12-17). The old
  passphrase stayed in force while the user was told the new one was active. The save error is now returned.
  Regression test: `TestChangePassphraseReportsAFailedSave`.
- **wallet: restoring an older backup could hide coins** (same report). An unencrypted wallet now watches 100 keys
  past the last one recorded in the file. Regression test: `TestRestoredBackupWatchesLaterKeys`.
- **node: a disk error while applying a block marked the block invalid** (same report). A failed block read or undo
  write now returns `ErrStorage`; the block is never marked invalid.
- **rpc: `encryptwallet` said "a new seed sealed"** (same report). The seed is not replaced: the message now says
  so and tells the user to delete earlier unencrypted copies or move the coins to a new wallet.

### Changed
- README: table of the minimum release for each rule change on the public testnet.

## [1.0.0-testnet15] - 2026-12-21

### Security
- **node: a block could become final before it was fully checked, which stopped the node** (reported by Mehmet,
  2026-12-21). Finality was computed from the chain of connected headers, before the node had validated the
  newly connected blocks against its UTXO set. An attacker could send ten blocks of a side branch, the first of
  which paid its miner too much, and then an eleventh that made the branch the heaviest. The node switched to
  the branch in one step, the first block became final at depth ten, and only then did the node find it
  invalid. A final block cannot be invalidated, so the node stayed at the fork point and refused every honest
  block until it was restarted. Nodes that had seen the bad block one at a time rejected it normally, so
  running nodes could disagree. No invalid coin was ever applied to the UTXO set. Now finality only advances
  once every block of the chosen branch has passed all checks. This is node behaviour, not a consensus rule:
  there is no activation height, and every node should upgrade. Regression test:
  `TestFinalityWaitsForUTXOValidation`.

### Changed
- consensus: the best-chain selection never dereferences a missing fork point (hardening, cannot happen today).
- tests: an adversarial multi-node test (reorg storm with invalid and damaged blocks from a hostile peer), chain
  sync queries, and a property test of the difficulty adjustment.

## [1.0.0-testnet14] - 2026-12-21

### Security
- build: releases are now built with Go 1.27.5. Every earlier release was built with Go 1.27.0, whose standard
  library has 19 known vulnerabilities that our code can reach (found with govulncheck, mostly in the HTTP and
  template code used by the explorer, the web wallet and the wallet servers). `go.mod` requires Go 1.27.5 and
  the release script refuses an older Go. No consensus change.

### Changed
- wallet: a payment that would need more inputs than fit in one transaction (100,000 bytes) is refused with a
  clear message asking to send it in several transactions, instead of "transaction rejected: tx-size".

## [1.0.0-testnet13] - 2026-12-21

### Security
- **consensus: two valid merged-mining proofs for one KawPoW block could split the chain** (internal review,
  2026-12-21). The block hash does not cover the AuxPoW. A miner who found two parent blocks for the same Veinium
  block, at two different parent heights, could give one proof to some nodes and the other to the rest. Both
  groups accepted the block, but they recorded different parent epochs, and the KawPoW epoch rule read those
  records: a later block was then valid for one group and invalid for the other. The cost was one extra block of
  work. Now the KawPoW parent epoch is free up to the maximum (1200), so no consensus rule reads data recorded
  from a proof. This replaces the far-epoch door of 1.0.0-testnet12, which never became active, and it also
  closes the lock-out reported by Mehmet for good. From block 5000 on the public testnet and from the first block
  on mainnet (`KawPowFreeEpochHeight`). Regression test: `TestAuxPowTwoProofsSameVerdict`.
- **node: almost-free fake KawPoW blocks froze a node** (internal review, 2026-12-21). The first stage of the
  KawPoW check uses a value the header supplies, so a made-up block passed it for about a thousandth of the real
  work and then forced the node to build an epoch cache (11 s or more) while it held the chain lock. Fakes also
  pushed out the caches the main chain uses. Now a cache is built outside the lock, one at a time and at a
  limited rate (four at once, then one per minute for blocks extending the best chain; two, then one per ten
  minutes elsewhere); blocks over the limit wait in a small queue; the epochs of the last 120 KawPoW and FiroPoW
  blocks of the main chain stay in memory; and a block whose work fails after a build bans its sender for 24 h.
  `getmininginfo` reports the counters under `lightcache`. Tests: `TestLightCacheFakeBlocks`,
  `TestLightPinnedEpochsSurvive`.
- **node: a bad second proof could make a node reject a valid block for good** (internal review, 2026-12-21).
  A node that already knew a block's header did not look at the merged-mining proof of a later copy before the
  full block checks. If that copy carried a proof with valid work but a parent timestamp outside the allowed
  window (Odocrypt, RandomX), the node marked the block itself invalid, while the rest of the network accepted
  it with the good proof: the node left the chain until an operator stepped in. Now such a copy is refused, the
  sender is banned, and the block stays acceptable. Regression test: `TestBadSecondProofDoesNotInvalidateBlock`.
- **mempool: after a reorg, blocks built from the pool could be invalid** (internal review, 2026-12-21). When a
  block left the main chain, its transactions went back to the pool, but a pool transaction spending one of them
  was not linked to it again, so a template could place the child before its parent. If the parent could not
  return (for example a zero-fee transaction a miner had confirmed), the child stayed and spent an output that
  no longer existed. In both cases miners got invalid blocks until the transaction expired. Now the pool
  re-checks its transactions after each disconnected block. Regression test: `TestReorgKeepsTemplatesValid`.
- p2p: a ban now covers the whole /64 of an IPv6 address (one subscriber owns a /64, so a ban on a single
  address cost an attacker nothing and let the ban list grow without limit). IPv4 bans are unchanged.
- pow: the KawPoW light caches kept in memory are limited to 512 MiB in total (eight caches at the maximum epoch
  would have held 1.3 GB).

## [1.0.0-testnet12] - 2026-12-21

Security release. **Every public testnet node must upgrade before block 5000**, including nodes already on
1.0.0-testnet10 or 1.0.0-testnet11: the KawPoW change below starts at that height, with the four earlier rules. A
node left on an older release can split from the network there.

### Security
- **consensus: eight blocks could shut real Ravencoin miners out of KawPoW merged mining for good** (reported by
  Mehmet, 2026-12-21). A KawPoW parent is accepted if its epoch is within 2 of an epoch used by the last 120
  KawPoW merged-mined blocks, or while fewer than 8 distinct epochs are in use. Nothing ties those epochs to a
  real chain. A miner could find eight KawPoW blocks with made-up parent heights at eight epochs far from every
  real coin. Real parents (Ravencoin is at epoch 623) were then refused, and they stayed refused, because only
  blocks near the made-up epochs could extend the KawPoW history. Now, when eight epochs are in use, a parent at a
  far epoch is still accepted if no KawPoW block in the last 120 heights brought in a far epoch. A far epoch
  can therefore enter at least once every two hours. To keep real miners out, an attacker would have to find the
  first KawPoW block of every such opening before they do; once a real coin's epoch is recorded, its miners keep
  it valid by finding blocks. Nodes build at most one extra light cache per 120 heights. New rule from block 5000
  on the public testnet and from the first block on mainnet (`KawPowEpochDoorHeight`). No existing block is
  affected: the change only accepts more parents than before, and only from that height.
- The same report covered FiroPoW and RandomX parents. Both were already closed: FiroPoW parents must sit at
  Firo's terminal epoch (1.0.0-testnet10) and the RandomX seed key is free (1.0.0-testnet11).

## [1.0.0-testnet11] - 2026-12-20

Security release. **Every public testnet node must upgrade before block 5000**, including nodes already on
1.0.0-testnet10: the RandomX change below starts at that height, with the three testnet10 rules. A node left on an
older release can split from the network there.

### Security
- **consensus: one block could shut real Monero miners out of RandomX merged mining** (internal review,
  2026-12-20). A RandomX parent names its seed key, and a node cannot check that key against Monero. The rule
  allowed one key per Monero seed epoch, fixed by the first block that used the epoch. About a day before each
  Monero seed block existed, a block with a synthetic parent could claim the next epoch with a made-up key; the
  real Monero parents of that epoch (about 68 hours) were then refused, and one block per epoch repeated it for
  ever. The first RandomX block of the chain could also claim epoch 0, which left real parents 1,869 one-epoch
  steps away. Now the seed key and its epoch are free: a RandomX parent only has to carry a timestamp within two
  hours of the Veinium block time, as before. Junk keys are bounded by the node policy that already exists (a
  cache is built at once only for a block extending the best chain, a failed proof of work after a build is a
  24-hour ban, one unknown key per peer per hour, a token bucket for side branches). New rule from block 5000 on
  the public testnet and from the first block on mainnet (`RandomXFreeKeyHeight`). No RandomX block exists on the
  public testnet yet, so no block is affected.

## [1.0.0-testnet10] - 2026-12-20

Security release. **Every public testnet node must upgrade before block 5000**: three new consensus rules start at
that height (no merged-mining magic in a Veinium coinbase, FiroPoW parents at Firo's terminal epoch, non-coinbase
transactions of at most 100,000 bytes). A node left on an older release can split from the network there. All the
other fixes apply as soon as the node is upgraded.

### Security
- **p2p: the connection manager could be made to dial thousands of addresses chosen by a peer** (reported by
  Mehmet, 2026-12-20). With fewer than 8 outbound peers, one pass dialed every address of the address book (up to
  2000), one after the other, with no limit re-check; gossiped loopback, private and link-local addresses on any
  port were stored and dialed. A peer could use a node to open connections into the node's own machine and LAN,
  take its peer slots with outbound connections, and block peer maintenance (pings, timeouts) for hours with dead
  addresses. Now: a pass dials at most the outbound deficit (never above 8) and the limits are checked again
  before and after each dial; dials run in parallel, so a pass lasts one dial timeout at most; on mainnet and
  testnet only routable addresses on ports 1024 and above are stored or dialed, and `peers.dat` is cleaned on
  load; one host can hold 4 entries of the address book and one network group (IPv4 /16, IPv6 /32) 64; outbound
  peers from the book are one per host and two per network group at most. `-connect` and `-addnode` peers are not
  affected. Regtest keeps accepting local addresses.
- **p2p: a peer that stopped reading could make the node queue hundreds of megabytes of replies** (reported by
  Mehmet, 2026-12-20). Only getdata answers were bound by the 8 MiB send budget: repeated getheaders (162 KB per
  reply) or mempool requests filled the 2048-message queue first (332 MB per peer, more with a large mempool).
  Now every reply handler (getheaders, getblocks, mempool, getaddr, getdata) waits for the peer to drain below
  8 MiB and disconnects it after 60 s; any peer above 16 MiB of queued data is disconnected at once, whatever the
  message; the mempool is sent to a peer at most once per 30 s.

- **p2p: any peer could make a node close its connection to an honest node** (internal review after the two
  reports above). Two connections with the same version nonce were treated as one node and one was closed, but a
  node sends its nonce to every peer: a peer connecting from elsewhere with the nonce of node B made the node drop
  its own link to B, stop dialing B for 10 minutes and forget B's address, or refuse B later. Connections are now
  merged only when the nonce and the remote IP are both the same.
- **p2p: a peer could get honest peers banned on a syncing node** (internal review). Header heights of all peers
  lived in one table that was emptied when full, and headers of merged-mined blocks cost nothing to announce: a
  peer could empty it at will, honest peers then failed the lookup of their own previous header, were charged for
  "unconnected headers" each time and were banned for 24 h. Header heights are now kept per peer (the last 4000).
- **consensus: one proof of work could validate two blocks** (internal review). A direct Veinium block has the shape
  of a bitcoin80 AuxPoW parent. A miner could build an aux block B, then a direct block A on top of it whose
  coinbase commits to B, and mine A once: A was valid by its own hash and B was valid with A as its parent, for
  two rewards and twice the chain work. A Veinium coinbase input script must no longer contain the merged-mining
  magic `fabe6d6d` (public testnet: from height 5000; mainnet: from genesis). No block of the public testnet
  used this. **Every node must upgrade before height 5000.**
- **consensus: the first firopow block could shut real Firo miners out** (internal review). The first firopow
  parent of a chain chose its epoch freely and later parents had to stay within 2 epochs of it, so one block with
  a made-up parent at epoch 0 excluded real Firo blocks (epoch 650). A firopow parent must now declare a Firo
  height >= 1,205,100, Firo's terminal epoch (public testnet: from height 5000; mainnet: from genesis).
- **mempool: one transaction could stop mining for everyone** (internal review). The pool accepted transactions
  whose lock time was not reached, and block templates took pooled transactions as they were: every block built
  from a template (getblocktemplate, createauxblock, generatetoaddress) was then invalid until the transaction
  expired, 72 hours later. Non-final transactions are now refused by the pool (`non-final`) and left out of
  templates. Confirmed on the old code: the pool accepted the transaction and the next mined block was rejected.
- **chain: old cheap blocks could fill a node's disk** (internal review). A block on a branch leaving the active
  chain below the last final block can never become active, yet its proof of work was verified and the block was
  stored. Forking from an old block, where the difficulty was low, let anyone make nodes store 2 MB blocks without
  limit. Such headers are now refused before any proof-of-work check and nothing is stored (no ban: a node
  returning from a stale fork sends them in good faith).
- **explorer: the per-client rate limits could be escaped** (internal review). Behind a reverse proxy the explorer
  took the first address of `X-Forwarded-For`, which the client itself sends. A made-up header gave every request
  a fresh allowance (measured on the public testnet explorer: 109 of 150 parallel requests limited without the
  header, 0 of 150 with it). The explorer now uses the address appended by the proxy, and counts an IPv6 /64 as
  one client.
- **consensus: a miner could stall every node with one giant transaction** (internal review). Signature hashing is
  quadratic in the transaction size: a single 2 MB transaction with 13,600 inputs costs about 30 s of hashing on a
  fast desktop CPU (measured), at every block that contains one. A non-coinbase transaction larger than 100,000
  bytes now makes its block invalid (public testnet: from height 5000; mainnet: from genesis). 100,000 bytes has
  been the relay limit since the first release, so no wallet builds a larger one.
- p2p: the inbound limit per source (4) counts an IPv6 /64 as one source, like one IPv4 address; one IPv6 host
  could otherwise take every inbound slot of a node.
- mining: the random bytes of the node's own coinbase never contain the merged-mining magic.
- p2p: a node no longer advertises the address of a peer it would not accept itself (non-routable, system port).

## [1.0.0-testnet9] - 2026-12-19

### Changed
- **Consensus (testnet3 from height 3300, mainnet from genesis): several KawPow coins can merge-mine at once.**
  The kawpow parent epoch had to stay within ±2 of the last recorded kawpow parent, so only one KawPow coin could
  be a parent: found by the VeinPool merged-mining beta, where a real Ravencoin parent (epoch 623) was refused after
  the testnet heartbeat's epoch-1 parents. Now a parent is valid within ±2 of any epoch among the last 120 kawpow
  aux blocks, or as a new parent coin while fewer than 8 distinct recent epochs exist (SPEC §3.1 rule 6). Nodes
  keep 8 KAWPOW light caches instead of 2. The cheap final-hash check still runs before any cache is built.
  **Testnet nodes must upgrade before block 3300.**

### Fixed
- p2p: track peer height from getheaders/getblocks locators and served getdata (c6dd2a3).

## [1.0.0-testnet8] - 2026-12-17

### Added
- Mainnet development fund address set: `VKWf4q6CvJe9mmDtmP3gyppigVP6dKJ7mF` (P2PKH, generated offline on the
  owner's PC). Mainnet builds no longer refuse to start for a missing fund address.

### Fixed
- A fresh install found no peers: the DNS seed list was empty, so a new node (or a double-clicked wallet starting its
  own node) waited forever at height 0. Mainnet and testnet now ask `seed.veinium.org` when the address book is empty;
  a new testnet node is connected and syncing within seconds. `-dnsseed=0` still turns it off; regtest never seeds.

## [1.0.0-testnet7] - 2026-12-17

### Added
- **Windows installer** `Veinium-Setup-<version>-windows-amd64.exe` (`cmd/veinium-setup`): per-user install without
  administrator rights in `%LOCALAPPDATA%\Programs\Veinium`, Start menu and desktop shortcuts, an "Installed apps"
  entry and an uninstaller that keeps the wallet data. `-quiet` / `/S` for scripted installs. Listed in SHA256SUMS.
- The desktop wallet opens in its own application window (Edge, Chrome or Brave `--app`, separate profile), the
  default browser being the fallback.
- Windows resources on every executable (`tools/winres`): icon, version information (publisher "The Veinium
  developers", product, description, version) and an application manifest (asInvoker, DPI aware, UTF-8).
- `docs/merge-mining.md` (miners), `docs/pool-integration.md` (pool operators) and `contrib/mining/build_kit.py`
  (ready-made Windows/Linux/macOS mining scripts, ASIC settings, Miningcore operator kit).

### Changed
- Templates: `getblocktemplate`, `createauxblock` and `generatetoaddress` refuse an algo that mined the previous
  MaxConsecutive blocks (`algo resting`), instead of handing out work that consensus would reject.
- Explorer and wallet UI use the veinium.org palette and fonts (served locally) and the original logo.
- Release scripts refuse a mainnet version while the dev fund address is a placeholder.

## [1.0.0-testnet6] - 2026-12-16

### Added
- Five algorithms (ids 8..12): sha512256d (Radiant), skein and qubit (DigiByte / Myriadcoin), odocrypt (DigiByte)
  and firopow (Firo, merged only). They are checked against official vectors and real parent blocks. Enabled
  on regtest, and on testnet3 from height **3000**. Testnet3 nodes must upgrade before height 3000; older nodes
  reject blocks of the new algos and fork off. Mainnet is unchanged: the launch set is still ids 0..4, and the
  new algos join later through an announced activation height. See SPEC §3.4.

### Changed (consensus)
- **3 % protocol development fund** (SPEC §6.1), replacing the former "no developer fee" rule. Every block with a
  subsidy S pays F = floor(S × 3 / 100) to the network's fund script (S after halving, auto-balancing and the
  mainnet launch envelope; fees excluded, miners keep all of them). A coinbase without an output of at least F to
  exactly that script is invalid (`bad-cb-devfund`). The fund is part of the subsidy: emission and the
  21,024,000 VNM cap are unchanged; at 10 VNM a block pays 0.3 VNM to the fund and 9.7 VNM to the miner.
  Activation: mainnet from the first block after genesis, **testnet3 from height 3000** (same height as algos
  8..12: testnet3 nodes must upgrade before it), regtest from height 1. Testnet fund address
  `tUn77gwVyCzeTWNZCkFhL7Z7HpKRXKNsrP`; the mainnet address is still a placeholder
  (`consensus.MainNetDevFundAddress`, `TestMainnetDevFundAddressSet` fails and `veiniumd` refuses mainnet until
  it is set).
- `getblocktemplate` adds `devfund` {script, address, amount, percent} and, when the amount is non-zero, the
  Dash-style `founder` {payee, script, amount} + `founder_payments_started`; `coinbasevalue` is still the total.
  Pools that build their own coinbase must pay that output.
- `createauxblock` coinbases (built by the node) include the fund output; `coinbasevalue` is now the value paid to
  the requested address (reward + fees - fund), with `devfund` describing the fund output. `generatetoaddress`,
  the regtest solver and every tool use the same builder (`consensus.CreateCoinbaseWithDevFund`).
- RPC: `getblock` `devfund`, `"devfund": true` on the fund output of a coinbase, `devfund` in
  `getblockchaininfo` / `getmininginfo` (per algo `devfundsat`). Explorer: "Development fund 3 %" label on the
  output, fund line in block view, cumulative total on the home page and in `/api/supply` and `/api/status`
  (`devfund`). `vein-launchsim` reports the fund share; `vein-loadtest` and the integration test check the fund
  output of every block.

## [1.0.0-testnet4] - 2026-12-16

Same network as testnet3 (genesis `000002623f…e1cd`, magic `f7 76 6e 33`, data directory `testnet3`): upgrade the
binaries, keep the data directory.

### Added
- Reproducible release builds for six platforms: Windows, Linux and macOS on amd64 and arm64
  (`scripts/release.ps1`, `scripts/release.sh`, `tools/release`). Sources come from `git archive`; same commit and
  Go version give the same SHA-256 on any machine.
- Signed `SHA256SUMS` (Ed25519 release key, `RELEASE-SIGNING-KEY.pub`, `tools/sign`, OpenSSL-compatible); verify
  instructions in the README (EN/FR).
- `-version` on every program; the version is set at link time (`internal/version`) and appears in the P2P user
  agent and `getnetworkinfo` `subversion` (`/veiniumd:1.0.0-testnet4/`).
- Docker image (Alpine, non-root, health check through `veinium-cli`) and `docker-compose.yml` (node + explorer,
  testnet by default).
- Documentation: `docs/rpc.md` and `docs/cli.md` (generated by `tools/rpcdoc`), `docs/running-a-node.md` (EN/FR),
  `docs/mining.md`.
- GitHub CI (vet, tests on Linux/Windows/macOS, race detector, integration test, six-platform build, reproducible
  release check), issue and pull request templates, CONTRIBUTING, Code of Conduct.

### Security
- Consensus: cheap header rules checked before parent PoW; bounded Base58 address decoding; RandomX backend seam.
- Node: RandomX seed-cache DoS policy ("rule B": cache-build rate limit and bans) before RandomX activation.
- Node: bounded orphan blocks, `getdata` answers and header queues; block time rules use the local clock.

### Changed
- `veinium-wallet` works with a double-click: `-runnode` is on by default, so the wallet starts `veiniumd` from
  its own folder when no node answers (`-runnode=false` never starts one).
- Testnet packages build the wallet with `-X main.defaultNetwork=testnet` (the release scripts do it for every
  version containing "testnet"): a double-clicked wallet opens testnet. Mainnet packages keep mainnet.
- `veinium-wallet` reports the release version instead of its own 0.1.0.

### Tests
- Consensus adversarial scenario tests: idle-algo attack, deep reorgs, timestamps, MaxConsecutive.

## [1.0.0-testnet3] - 2026-12-16

New testnet ("testnet3", eight algorithms) with a new genesis and magic; the first testnet is retired.
Released for Windows and Linux amd64 with the desktop wallet.

### Added
- Algorithm registry with eight ids and per-network activation heights: sha256d, scrypt, kawpow, x11, groestl,
  equihash200, equihash144, randomx; n-th root chain weight; parent-format AuxPoW.
- Pure-Go PoW: X11 and Groestl; Equihash verifier with Zcash-family parent parsing (v1–v6 coinbase, ZIP 244/229
  txids); RandomX v1 light-mode verifier with Monero parent parsing.
- Zcash and Monero AuxPoW parents; equihash and randomx enabled on testnet and regtest.
- `veinium-wallet`: desktop wallet (local UI server, embedded web app, EN/FR), official logo; shared `internal/qr`.
- `sendmany` RPC (one transaction, many recipients) for pool payouts.
- Eight-algo mining in the node, `tools/mm` and the merged-mining simulator (direct = bitcoin80 algorithms,
  synthetic Monero parents); eight-algo launch simulation; explorer with the algo registry and per-algo spacing.

### Changed
- Mainnet launches with five algorithms (sha256d, scrypt, kawpow, x11, groestl); equihash200, equihash144 and
  randomx follow by activation height. SPEC and whitepaper describe eight algorithms.

## [1.0.0-testnet2] - 2026-12-16

Same network as testnet1.

### Added
- Persistent block index and transaction index, rotating block/undo files, pruning (`-prune`).
- `veinium-explorer` block explorer (HTML pages, JSON API, embedded address index).
- P2P address book, bans, orphan handling and seeds; wallet encryption and history; new RPCs.
- `veinium.conf` (`-conf`, data/base directory, network sections), `-txindex`, `-seednode`, `-dnsseed`,
  `-banloopback`.
- Mainnet fair-launch gate (no block before 2027-01-02 17:00 UTC), launch emission envelope and fast-start LWMA;
  `tools/launchsim`.

### Changed
- Default data directory `%APPDATA%\Veinium` (Windows), `~/Library/Application Support/Veinium` (macOS),
  `~/.veinium` (Linux), like Bitcoin Core.

## [1.0.0-testnet1] - 2026-12-16

First public testnet (three algorithms, magic "vnm", genesis `00004a02…f1d1`, now retired).

### Added
- Pure-Go sha256d, scrypt and KawPoW, checked against official vectors and real Ravencoin blocks.
- Consensus: multi-algo AuxPoW (Namecoin-compatible), LWMA per algorithm, geometric chain weight, auto-balancing
  rewards, multi-hardware finality, parent-chain registry; bounded allocations in the types.
- Full node (store, chain, mempool, P2P, JSON-RPC, wallet, mining) and RPC client.
- Merged-mining simulator, load tester, local 3-node testnet scripts, integration tests.
- Veinium network identity (magic, AuxPoW chain id 0x564E, genesis); rebrand from the code name VEIN to Veinium
  (VNM): `veiniumd`, `veinium-cli`.
- README (EN/FR), whitepaper, MIT license, SPEC.

[Unreleased]: https://github.com/Veinium/veinium/compare/v1.0.0-testnet17...HEAD
[1.0.0-testnet17]: https://github.com/Veinium/veinium/releases/tag/v1.0.0-testnet17
[1.0.0-testnet16]: https://github.com/Veinium/veinium/releases/tag/v1.0.0-testnet16
[1.0.0-testnet15]: https://github.com/Veinium/veinium/releases/tag/v1.0.0-testnet15
[1.0.0-testnet14]: https://github.com/Veinium/veinium/releases/tag/v1.0.0-testnet14
[1.0.0-testnet13]: https://github.com/Veinium/veinium/releases/tag/v1.0.0-testnet13
[1.0.0-testnet12]: https://github.com/Veinium/veinium/releases/tag/v1.0.0-testnet12
[1.0.0-testnet11]: https://github.com/Veinium/veinium/releases/tag/v1.0.0-testnet11
[1.0.0-testnet10]: https://github.com/Veinium/veinium/releases/tag/v1.0.0-testnet10
[1.0.0-testnet9]: https://github.com/Veinium/veinium/releases/tag/v1.0.0-testnet9
[1.0.0-testnet8]: https://github.com/Veinium/veinium/releases/tag/v1.0.0-testnet8
[1.0.0-testnet7]: https://github.com/Veinium/veinium/releases/tag/v1.0.0-testnet7
