# Running a Veinium node

French version: [running-a-node.fr.md](running-a-node.fr.md). Flags of every program: [cli.md](cli.md).
RPC methods: [rpc.md](rpc.md). Mining: [mining.md](mining.md).

`veiniumd` is the full node: it downloads and checks every block, relays transactions, keeps an optional wallet
and answers JSON-RPC on 127.0.0.1. `veinium-cli` talks to it. Mainnet opens on **2027-01-02 17:00 UTC**; until
then use the testnet.

## 1. Requirements

| | minimum | recommended |
|---|---|---|
| CPU | 2 cores, amd64 or arm64 | 4 cores |
| RAM | 1 GB free | 2 GB free |
| Disk | 2 GB (pruned: about 1 GB) | SSD, 20 GB free for the first years |
| Network | outbound TCP | inbound TCP on the P2P port (helps the network) |
| OS | Windows 10/11, Linux (glibc or musl, static binary), macOS 12+ | |

The binaries are static (pure Go, no cgo): nothing else to install.

## 2. Download and verify

Get the archive for your platform from <https://veinium.org/download/> (or the GitHub release) together with
`SHA256SUMS`, `SHA256SUMS.sig` and `RELEASE-SIGNING-KEY.pub`, then follow
["Verify a download" in the README](../README.md#verify-a-download). The release key fingerprint is
`68D9 EB62 17F8 62AF A67F F2F6 1517 55E2 87B1 A5CC 6E60 B26A D72C 70A1 C979 6C3A`.

| platform | archive |
|---|---|
| Windows x64 / ARM64 | `veinium-<version>-windows-amd64.zip` / `-windows-arm64.zip` |
| Linux x64 / ARM64 (Raspberry Pi 4/5 with a 64-bit OS) | `veinium-<version>-linux-amd64.tar.gz` / `-linux-arm64.tar.gz` |
| macOS Intel / Apple silicon | `veinium-<version>-darwin-amd64.tar.gz` / `-darwin-arm64.tar.gz` |

Each archive holds `veiniumd`, `veinium-cli`, `veinium-explorer`, `veinium-wallet`, the README, the whitepaper,
the license and the release public key. `veiniumd -version` prints the version.

## 3. Windows

```powershell
Expand-Archive .\veinium-<version>-windows-amd64.zip -DestinationPath C:\Veinium
cd C:\Veinium\veinium-<version>-windows-amd64
.\veiniumd.exe -testnet -addnode seed.veinium.org:17740          # leave this window open
# second window:
.\veinium-cli.exe -testnet getblockchaininfo
```

Data directory: `%APPDATA%\Veinium\<network>` (`mainnet`, `testnet3`, `regtest`); configuration file:
`%APPDATA%\Veinium\veinium.conf`. SmartScreen may warn about an unsigned program: check the SHA-256 first, then
"More info" > "Run anyway". Desktop users can simply start `veinium-wallet.exe`, which offers to run the node.

Run at logon without a window (Task Scheduler, current user):

```powershell
$a = New-ScheduledTaskAction -Execute "C:\Veinium\veinium-<version>-windows-amd64\veiniumd.exe" -Argument "-testnet"
Register-ScheduledTask -TaskName "Veinium node" -Action $a -Trigger (New-ScheduledTaskTrigger -AtLogOn) `
  -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0)
```

Firewall (only if you want inbound peers; RPC stays local):

```powershell
New-NetFirewallRule -DisplayName "Veinium P2P testnet" -Direction Inbound -Protocol TCP -LocalPort 17740 -Action Allow
New-NetFirewallRule -DisplayName "Veinium P2P mainnet" -Direction Inbound -Protocol TCP -LocalPort 7740 -Action Allow
```

## 4. Linux

```sh
tar -xzf veinium-<version>-linux-amd64.tar.gz
sudo install -m 0755 veinium-<version>-linux-amd64/veinium* /usr/local/bin/
veiniumd -testnet -addnode seed.veinium.org:17740 &
veinium-cli -testnet getblockchaininfo
```

Data directory: `~/.veinium/<network>`, configuration file `~/.veinium/veinium.conf`.

### systemd service

```sh
sudo useradd --system --create-home --home-dir /var/lib/veinium --shell /usr/sbin/nologin veinium
sudo tee /etc/systemd/system/veiniumd.service > /dev/null <<'EOF'
[Unit]
Description=Veinium node
After=network-online.target
Wants=network-online.target

[Service]
User=veinium
Group=veinium
ExecStart=/usr/local/bin/veiniumd -testnet -datadir /var/lib/veinium/testnet3
ExecStop=/usr/local/bin/veinium-cli -testnet -datadir /var/lib/veinium/testnet3 stop
Restart=on-failure
TimeoutStopSec=120
Environment=GOMEMLIMIT=1500MiB
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/veinium

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable --now veiniumd
sudo -u veinium veinium-cli -testnet -datadir /var/lib/veinium/testnet3 getblockchaininfo
journalctl -u veiniumd -f                      # logs (also in <datadir>/debug.log)
```

Firewall (ufw): `sudo ufw allow 17740/tcp` (testnet) or `sudo ufw allow 7740/tcp` (mainnet). Never open the RPC
port (7741 / 17741).

## 5. macOS

```sh
tar -xzf veinium-<version>-darwin-arm64.tar.gz          # darwin-amd64 on Intel Macs
cd veinium-<version>-darwin-arm64
xattr -d com.apple.quarantine veiniumd veinium-cli veinium-explorer veinium-wallet   # after checking SHA256SUMS
./veiniumd -testnet -addnode seed.veinium.org:17740
```

The binaries are not notarized by Apple, hence the `xattr` step. Data directory:
`~/Library/Application Support/Veinium/<network>`, configuration file
`~/Library/Application Support/Veinium/veinium.conf`. To start it at login, create a LaunchAgent
(`~/Library/LaunchAgents/org.veinium.veiniumd.plist` with `ProgramArguments` = the path of `veiniumd` and
`-testnet`, `RunAtLoad` and `KeepAlive` true) and run `launchctl load` on it.

## 6. Docker

The repository has a `Dockerfile` (static binaries on Alpine, non-root user, health check through `veinium-cli`)
and a `docker-compose.yml` with a node and the block explorer, testnet by default:

```sh
git clone <repo-url> vein-core && cd vein-core
docker compose up -d --build
docker compose exec node veinium-cli -network testnet -datadir /data getblockchaininfo
# explorer: http://127.0.0.1:8090/
```

Mainnet: `VEINIUM_NETWORK=mainnet VEINIUM_P2P_PORT=7740 VEINIUM_RPC_PORT=7741 docker compose -p veinium-main up -d`.
Only the P2P port is published; RPC stays inside the compose network and the explorer reads the node's cookie
from the shared volume (read-only). A single container:

```sh
docker build --build-arg VERSION=<version> -t veinium:<version> .
docker run -d --name veinium -p 17740:17740 -v veinium-testnet:/data veinium:<version>
docker run -d --name veinium-main -e VEINIUM_NETWORK=mainnet -p 7740:7740 -v veinium-main:/data veinium:<version>
docker run --rm veinium:<version> veiniumd -version
```

Extra `veiniumd` flags go after the image name (`... veinium:<version> -prune=1000`).

## 7. veinium.conf

Bitcoin Core style: `name=value` per line (`name` alone means `name=1`), `#` comments, and optional `[main]`,
`[test]` and `[regtest]` sections that only apply to that network. Every `veiniumd` flag is accepted without its
dash. The file is read from the base directory (see above), or from `<datadir>/veinium.conf` when you pass
`-datadir`, or from `-conf <path>`. Command-line flags win over the file. Select the network on the command line
(`-testnet`): the file's sections are chosen from it.

```ini
# ~/.veinium/veinium.conf  (Windows: %APPDATA%\Veinium\veinium.conf)

# keep about 2 GB of blocks instead of the whole chain (minimum 550)
#prune=2000

[test]
addnode=seed.veinium.org:17740

[main]
# addnode=<a node you trust>:7740
# a pool or exchange node: fixed RPC credentials instead of the cookie
#rpcuser=pool
#rpcpassword=<long random password>
#nowallet=1
```

A pool node that serves Miningcore in WSL or Docker on the same machine can listen for RPC on a private address:
`rpcbind=172.17.0.1` with `rpcuser`/`rpcpassword`, and a firewall rule that only allows that network. Never bind
RPC to a public address.

## 8. Pruning

`-prune=<MiB>` (or `prune=` in the conf) deletes old block and undo files to keep the block files near that size
(minimum 550 MiB, 0 = off). A pruned node still validates everything and serves recent blocks; it cannot serve old
blocks to peers, and RPCs that need deleted blocks (old `getblock`, `getblockstats`, `getrawtransaction` of old
transactions) return an error. `getblockchaininfo` shows `pruned` and `pruneheight`. To go back to an unpruned
node, sync again into a new data directory. Pool and explorer nodes should not prune; `-txindex` (on by default)
can be turned off with `-txindex=false` to save space when you do not need `getrawtransaction` for any txid.

## 9. Ports and firewall

| network | P2P (inbound optional) | RPC (local only) | data directory | address prefix |
|---|---|---|---|---|
| mainnet | 7740 | 7741 | `mainnet` | `V` |
| testnet | 17740 | 17741 | `testnet3` | `t` |
| regtest | 27740 | 27741 | `regtest` | `t` |

- Outbound P2P is enough to sync. Opening the P2P port (router port forward + firewall) lets other nodes connect
  to you and helps the network.
- RPC listens on 127.0.0.1 by default and uses a cookie file (`<datadir>/.cookie`, recreated at each start) unless
  you set `-rpcuser`/`-rpcpassword`. It controls the wallet: never expose it to the internet.
- `veinium-explorer` listens on 127.0.0.1:8090 by default; publish it through a reverse proxy with TLS.

## 10. Everyday commands

```sh
veinium-cli -testnet getblockchaininfo        # height, sync progress, difficulties per algo
veinium-cli -testnet getpeerinfo              # connected peers
veinium-cli -testnet getnetworkinfo           # version (subversion), connections
veinium-cli -testnet getmininginfo            # per-algo difficulty, reward, hash rate
veinium-cli -testnet getnewaddress            # a receiving address (t... on testnet)
veinium-cli -testnet encryptwallet "<passphrase>"
veinium-cli -testnet backupwallet /safe/place/wallet-backup.dat
veinium-cli -testnet stop
```

Upgrading: stop the node (`veinium-cli stop`), replace the binaries with the new verified ones, start it again.
The data directory is kept. Read the CHANGELOG first: a consensus upgrade has an activation height and every node
must upgrade before it.

## 11. Troubleshooting

| symptom | what to check |
|---|---|
| no peers | outbound TCP to 17740/7740 allowed? add `-addnode seed.veinium.org:17740` (testnet); clock correct? |
| `cannot read cookie` from veinium-cli | same `-testnet` / `-datadir` as the node; the node must be running |
| `incorrect rpcuser or rpcpassword` | the conf has `rpcuser`/`rpcpassword`: pass the same to veinium-cli |
| "address already in use" | another veiniumd on the same ports or data directory (the data directory is locked) |
| mainnet node does not mine before 2027-01-02 17:00 UTC | expected: no block before the launch time is valid |
| "waiting for the launch block" after 17:00 UTC on 2027-01-02 | expected until block 1 exists: it needs the first Bitcoin block stamped after the launch time (see [pool-integration.md](pool-integration.md), step 5) |
| mainnet node finds no peers with a build older than v1.0.0 | expected: v1.0.0 nodes refuse older protocol versions; install v1.0.0 |

Logs are in `<datadir>/debug.log`. Bugs: open an issue with `veiniumd -version` and the relevant log lines (remove
passwords). Vulnerabilities: follow SECURITY.md, never a public issue.
