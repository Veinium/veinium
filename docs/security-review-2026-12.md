# Internal security review: December 2026

**This is an internal review by the Veinium developers. It is not an independent audit.** No independent security
review has been done before the mainnet launch; independent reviews are welcome.

The review covers the testnet code at commit `c5d5942` and later. Problems are reported privately as described in
[SECURITY.md](../SECURITY.md).

## Automated checks (on every change)

| Check | What it does | Status |
|---|---|---|
| GitHub CodeQL (`security-extended`) | Static security analysis of all Go code | Runs on every push, pull request and weekly |
| OpenSSF Scorecard | Public score of the repository's security practices | Runs on every push and weekly |
| Secret scanning + push protection | Blocks credentials from entering the repository | Enabled |
| Private vulnerability reporting | Confidential reports through GitHub | Enabled |
| Dependabot | Dependency and GitHub Actions updates | Weekly |
| CI | vet, tests on Linux and Windows, race detector, 3-node integration, reproducible release (macOS tests: by hand before a release) | Every push |

GitHub Actions are pinned by commit hash, and the `main` branch refuses force pushes and deletion.

## Manual review: scope and results

| Area | Files | Result |
|---|---|---|
| Block and transaction validation | `consensus/validation.go` | No issue found. It covers sanity checks, duplicate txids (CVE-2012-2459 mutation), merkle root, BIP34 height, locktime finality, value ranges and coinbase value. |
| Signatures and scripts | `consensus/script.go` | No issue found. Spending is P2PKH only, with strict DER, low-S, compressed keys and `SIGHASH_ALL` only. |
| UTXO connection and reorgs | `node/chain/chain.go` | No issue found. The checks cover in-block double spends, coinbase maturity and fee accounting, and blocks that fail validation are invalidated. |
| Emission, auto-balancing and launch envelope | `consensus/reward.go` | No issue found. The envelope uses the parent's time, and the future-time limit is 120 s, so a time-warp gains at most about 2 blocks of envelope. |
| 3 % development fund | `consensus/devfund.go` | No issue found. The output is mandatory, and the mainnet node refuses to start while the address is unset. |
| Merged-mining verification | `consensus/auxpow.go` | No issue found. It requires exactly one commitment and coinbase index 0, bounds branch lengths, checks the deterministic chain slot and the KAWPOW nonce/epoch rules, and runs the parent PoW check last. **Corrected on 2026-12-21:** the KAWPOW epoch rule did have a flaw, see "Found after this review". |
| Deserialization limits | `core/types/types.go` | No issue found. Counts and lengths are bounded before allocation. |
| Mempool | `node/mempool/mempool.go` | No issue found. It has a minimum relay fee, a bounded size with eviction by feerate, and a bounded orphan pool with expiry. |
| HTTP services | explorer, web wallet, RPC, desktop wallet UI | No issue found. Timeouts, header and body size limits, per-IP rate limits (explorer), loopback only with a session token and origin checks (wallet UI). |
| P2P networking | `node/p2p/server.go` | **One issue found and fixed** (see below). |

### Fixed: inbound connections could isolate a node (eclipse)

Inbound connections could fill every peer slot (`MaxPeers`). The outbound dialer stops when all slots are used, so an
attacker who opened enough inbound connections could keep a node from reaching honest peers. Inbound peers now use at
most `MaxPeers - MaxOutbound` slots, and one IP address gets at most 4 inbound links (loopback is exempt). The
regression test is `node/p2p/inbound_slots_test.go`.

### Fixed: CodeQL findings

- The pool RPC client (`tools/rpc`) now range-checks numbers from the node before converting them (chain id, bits,
  height, values, algo).
- The explorer, wallet servers and RPC server quote request paths and method names in logs (log injection).
- The capacity of the explorer block list is bounded by the index size, and the P2P listen port is parsed as a 16-bit
  value.

### Reviewed and accepted

- `walletui` backup path (CodeQL `go/path-injection`): the destination is a path the user chooses on their own
  machine. The server listens on loopback only and requires the per-launch session token and a matching Origin, so the
  path is the user's own input by design.

## Found after this review

- **KAWPOW parent epochs could be captured** (reported by Mehmet on 2026-12-21, fixed in 1.0.0-testnet12). This
  review listed the KAWPOW epoch rule as checked with no issue. That was wrong: eight blocks with made-up parent
  heights could fill the eight recent epochs and shut real Ravencoin parents out for good. 1.0.0-testnet12 added a far-epoch door; the
  next release replaces it with a free epoch (next item).
- **Two valid AuxPoW proofs for one block could split the chain** (internal review, 2026-12-21). The block hash
  does not cover the AuxPoW, and the KAWPOW epoch rule read parent heights recorded from earlier proofs. The rule
  is gone: the parent epoch is free up to the maximum (SPEC §3.1 rule 6).
- **A bad second proof could make a node reject a valid block for good** (internal review, 2026-12-21). Same
  cause. A proof that fails a contextual rule now gets its sender banned and never marks the block invalid.
- **After a reorg, blocks built from the mempool could be invalid** (internal review, 2026-12-21). This review
  listed the mempool as checked with no issue. That was wrong: a pool transaction spending a transaction that
  returned to the pool, or that could not return, was kept without a link to it. The pool now re-checks its
  transactions after each disconnected block.
- **Almost-free fake KAWPOW blocks froze a node** (internal review, 2026-12-21). The epoch cache is now built
  outside the chain lock, at a limited rate, and the epochs the main chain uses stay in memory
  (`node/chain/lightctx_policy.go`).
- **IPv6 bans covered one address** (internal review, 2026-12-21). A ban now covers the /64.
- **A block could become final before it was fully checked** (reported by Mehmet on 2026-12-21, fixed in
  1.0.0-testnet15). This review listed block connection as checked with no issue. That was wrong: finality was
  computed from connected headers, before the UTXO checks of a branch activated in one step. A side branch whose
  first block overpaid its miner became final, could not be invalidated, and the node refused honest blocks until
  a restart. Finality now advances only once every block of the chosen branch has passed all checks.
- Accepted, low: a peer can send a block whose parent is unknown with a damaged body or proof. It waits in the
  bounded orphan pool, and a good copy that arrives before the parent is dropped as a duplicate. The damaged copy
  fails when the parent arrives and the node asks for the block again, so the cost is one extra download.
- The fixes of 2026-12-20 (1.0.0-testnet10 and 1.0.0-testnet11) are listed in [CHANGELOG.md](../CHANGELOG.md).
  They include the FiroPoW and RandomX parent epoch rules, which are no longer "not covered".

## Not covered yet

The remaining parent formats (Equihash/Zcash, Odocrypt, and the RandomX/Monero and FiroPoW proof formats beyond their epoch rules) and the algorithms that activate at
testnet height 3000 will be reviewed when those algorithms are enabled on mainnet. The wallet key derivation (`hd/`) and
its storage will also be reviewed before v1.0.0.
