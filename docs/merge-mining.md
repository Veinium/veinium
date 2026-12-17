# How to merge-mine VNM (for miners)

You keep mining the coin you already mine (Litecoin, Dogecoin, Bitcoin, Bitcoin Cash, Dash, Groestlcoin,
Ravencoin, ...). The pool checks every share you send against the Veinium target as well: when it is good
enough, it is a Veinium block. **Same hardware, same power, same hash rate, VNM on top.**

Mainnet blocks are valid from **2 January 2027, 17:00 UTC**. Until then everything below can be tried on the
public testnet.

## 1. Get a VNM address (2 minutes)

1. Open **https://wallet.veinium.org** (phone or computer, nothing to install), or use the desktop wallet
   from https://veinium.org/download/.
2. "Create a wallet". Write the **recovery words on paper**, in order. Never type them into a website, a chat or
   a support form: nobody from Veinium will ever ask for them.
3. Copy your address. Mainnet addresses start with `V`, testnet addresses with `t`.

## 2. Point your miner at a pool that merge-mines Veinium

The only change from normal mining is the **password** field:

| field | value | example |
|---|---|---|
| URL | the pool's usual stratum address for your coin | `stratum+tcp://veinpool.fr:3622` |
| worker / user | your parent-coin address `.` rig name | `ltc1q…xyz.L7-01` |
| password | `x;vnm=` followed by your VNM address | `x;vnm=V8abc…` |

Without `;vnm=…` you simply mine the parent coin as before.

### ASIC (Antminer, Whatsminer, Elphapex, iBeLink, ...)

Open the miner's web panel → *Miner Configuration* / *Pools* → pool 1: URL, worker and password as above →
*Save & Apply*. No firmware change. The ready-to-copy values per algorithm are in
[`veinium-asic-settings.txt`](https://veinium.org/dl/mining/veinium-asic-settings.txt).

### GPU / CPU (ready-made scripts)

Download the kit for your system from https://veinium.org/dl/mining/:

| file | content |
|---|---|
| `veinium-mining-scripts-windows.zip` | one `.bat` per algorithm and miner: edit 3 lines, double-click |
| `veinium-mining-scripts-linux.tar.gz` | the same as `.sh` scripts |
| `veinium-mining-scripts-macos.tar.gz` | cpuminer-opt scripts (no GPU miners exist for macOS) |
| `SHA256SUMS-mining.txt` (+ `.sig`) | checksums, signed with the Veinium release key |

Each script asks for three values only (`PARENT_ADDRESS`, `VNM_ADDRESS`, `WORKER`), checks them, checks that the
miner program is there (it prints the official download page if not) and restarts the miner if it stops.
The kits do not contain any miner binary: download miners only from their official pages
([cpuminer-opt](https://github.com/JayDDee/cpuminer-opt/releases),
[T-Rex](https://github.com/trexminer/T-Rex/releases),
[SRBMiner-MULTI](https://github.com/doktor83/SRBMiner-Multi/releases)).

| algorithm (VNM) | you mine | hardware |
|---|---|---|
| sha256d | Bitcoin, Bitcoin Cash | ASIC |
| scrypt | Litecoin, Dogecoin | ASIC |
| x11 | Dash | ASIC |
| groestl | Groestlcoin | GPU / CPU |
| kawpow | Ravencoin | GPU |

## 3. Check your earnings

- The pool's miner page shows the parent coin and VNM separately.
- VNM block rewards mature after **100 blocks**, then the pool pays them to your `V…` address.
- Look your address up on the explorer (https://explorer.veinium.org from launch, testnet:
  https://testnet-explorer.veinium.org) or open your wallet.

## Questions

- **Does it slow down my parent-coin mining?** No. The pool builds one job; the same work is checked against
  both targets.
- **Can I merge-mine VNM at any pool?** Only at pools that enabled Veinium. Ask your pool: the operator guide is
  [docs/pool-integration.md](pool-integration.md).
- **Why do several VNM blocks sometimes come quickly?** Block times are random; the network averages one block
  per minute over all algorithms, and each algorithm's difficulty adjusts at every block.
- **Safety:** Veinium never asks for your recovery words, private keys or a "validation fee". Beware of direct
  messages from "admins".
