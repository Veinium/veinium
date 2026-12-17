# Security policy

Veinium (VNM) is a proof-of-work chain with real value at stake. If you find a vulnerability, please tell us
privately first so it can be fixed before it is exploited.

## Reporting

Email **security@veinium.org** (or open a private report in the repository's Security tab), with:

- a description of the issue and its impact (what an attacker gains or breaks);
- the affected component and version (`veiniumd --version`, or the commit hash);
- steps to reproduce, a proof of concept or a failing test if you have one;
- whether you want to be credited, and under which name.

Please do **not** open a public GitHub issue, pull request or discussion for a vulnerability, and do not test
attacks against mainnet nodes or pools you do not operate. Use regtest or testnet.

There is no PGP key. If your report contains material you do not want to send in clear text (for example a
working exploit for a consensus bug), send a short first email without the details; we will answer and agree
on a channel (for example an encrypted messenger or a password-protected archive with the password sent
separately).

## What happens next

1. We acknowledge your report within **72 hours**.
2. We confirm or reject the issue and give a first severity assessment within **7 days**.
3. We fix it, prepare a release and coordinate the disclosure date with you. Our target is a fix within
   **30 days** for critical and high issues; consensus fixes may need longer because miners, pools and
   exchanges must upgrade first.
4. After the fixed release is out and enough of the network has upgraded, we publish an advisory crediting you
   (unless you prefer to stay anonymous).

Please give us a reasonable time to fix the issue before any public disclosure. We will not take legal action
against good-faith research that follows this policy.

## Scope

In scope (this repository):

- **Consensus** (`consensus/`, `core/`, `pow/`): anything that lets an invalid block or transaction be accepted,
  a valid one be rejected, nodes split on the same data, the emission cap be exceeded, finality be bypassed, or
  AuxPoW / merged-mining proofs (bitcoin80, kawpow, zcash, monero parents) be forged.
- **Node** (`node/`): remote crashes, panics, memory or CPU exhaustion from the network, ban evasion, eclipse
  attacks, RPC authentication bypass, wallet key or fund loss.
- **Mining interfaces**: `getblocktemplate`, `createauxblock` / `submitauxblock` and the parent formats they
  accept.
- **Explorer** (`explorer/`): remote crashes, injection, or wrong balances / supply shown to users.
- Release artifacts and build scripts published from this repository.

Out of scope:

- Attacks that need more hashrate than the honest network on several algorithms and hardware families (the
  limits are stated in WHITEPAPER.md §5).
- Issues in third-party pools, exchanges, wallets or parent chains (report those to their maintainers; tell us
  too if Veinium users are affected).
- Denial of service that needs more bandwidth than the target node has, or RPC abuse by an authenticated user.
- Social engineering, physical attacks, and reports from automated scanners without a demonstrated impact.

## Severity guide

| Severity | Examples |
|---|---|
| Critical | Inflation or theft, consensus split, remote code execution, forged AuxPoW accepted |
| High | Remote crash or halt of nodes, finality bypass, wallet key exposure |
| Medium | Resource exhaustion needing sustained effort, peer-ban evasion, RPC information leak |
| Low | Hardening issues with no demonstrated exploit |

## Supported versions

Security fixes go to the latest release. Before mainnet launch (2027-01-02 17:00 UTC) only the `main` branch is
supported.
