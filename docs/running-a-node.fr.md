# Faire tourner un nœud Veinium

English version: [running-a-node.md](running-a-node.md). Options de chaque programme : [cli.md](cli.md).
Méthodes RPC : [rpc.md](rpc.md). Minage : [mining.md](mining.md).

`veiniumd` est le nœud complet : il télécharge et vérifie chaque bloc, relaie les transactions, contient un
portefeuille optionnel et répond en JSON-RPC sur 127.0.0.1. `veinium-cli` dialogue avec lui. Le mainnet ouvre le
**2 janvier 2027 à 17:00 UTC** ; d'ici là, utilisez le testnet.

## 1. Prérequis

| | minimum | conseillé |
|---|---|---|
| Processeur | 2 cœurs, amd64 ou arm64 | 4 cœurs |
| Mémoire | 1 Go libre | 2 Go libres |
| Disque | 2 Go (élagué : environ 1 Go) | SSD, 20 Go libres pour les premières années |
| Réseau | TCP sortant | TCP entrant sur le port P2P (aide le réseau) |
| Système | Windows 10/11, Linux (glibc ou musl, binaire statique), macOS 12+ | |

Les binaires sont statiques (Go pur, sans cgo) : rien d'autre à installer.

## 2. Télécharger et vérifier

Récupérez l'archive de votre plateforme sur <https://veinium.org/download/> (ou la release GitHub) avec
`SHA256SUMS`, `SHA256SUMS.sig` et `RELEASE-SIGNING-KEY.pub`, puis suivez
[« Vérifier un téléchargement » dans le README](../README.fr.md#vérifier-un-téléchargement). Empreinte de la clé de
publication : `68D9 EB62 17F8 62AF A67F F2F6 1517 55E2 87B1 A5CC 6E60 B26A D72C 70A1 C979 6C3A`.

| plateforme | archive |
|---|---|
| Windows x64 / ARM64 | `veinium-<version>-windows-amd64.zip` / `-windows-arm64.zip` |
| Linux x64 / ARM64 (Raspberry Pi 4/5 avec un système 64 bits) | `veinium-<version>-linux-amd64.tar.gz` / `-linux-arm64.tar.gz` |
| macOS Intel / Apple silicon | `veinium-<version>-darwin-amd64.tar.gz` / `-darwin-arm64.tar.gz` |

Chaque archive contient `veiniumd`, `veinium-cli`, `veinium-explorer`, `veinium-wallet`, le README, le livre
blanc, la licence et la clé publique de publication. `veiniumd -version` affiche la version.

## 3. Windows

```powershell
Expand-Archive .\veinium-<version>-windows-amd64.zip -DestinationPath C:\Veinium
cd C:\Veinium\veinium-<version>-windows-amd64
.\veiniumd.exe -testnet -addnode seed.veinium.org:17740          # laissez cette fenêtre ouverte
# deuxième fenêtre :
.\veinium-cli.exe -testnet getblockchaininfo
```

Dossier de données : `%APPDATA%\Veinium\<réseau>` (`mainnet`, `testnet3`, `regtest`) ; fichier de configuration :
`%APPDATA%\Veinium\veinium.conf`. SmartScreen peut signaler un programme non signé : vérifiez d'abord le SHA-256,
puis « Informations complémentaires » > « Exécuter quand même ». Sur un PC de bureau, il suffit de lancer
`veinium-wallet.exe`, qui propose de démarrer le nœud.

Démarrage à l'ouverture de session, sans fenêtre (Planificateur de tâches, utilisateur courant) :

```powershell
$a = New-ScheduledTaskAction -Execute "C:\Veinium\veinium-<version>-windows-amd64\veiniumd.exe" -Argument "-testnet"
Register-ScheduledTask -TaskName "Veinium node" -Action $a -Trigger (New-ScheduledTaskTrigger -AtLogOn) `
  -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0)
```

Pare-feu (seulement pour accepter des pairs entrants ; le RPC reste local) :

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

Dossier de données : `~/.veinium/<réseau>`, fichier de configuration `~/.veinium/veinium.conf`.

### Service systemd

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
journalctl -u veiniumd -f                      # journaux (aussi dans <datadir>/debug.log)
```

Pare-feu (ufw) : `sudo ufw allow 17740/tcp` (testnet) ou `sudo ufw allow 7740/tcp` (mainnet). N'ouvrez jamais le
port RPC (7741 / 17741).

## 5. macOS

```sh
tar -xzf veinium-<version>-darwin-arm64.tar.gz          # darwin-amd64 sur les Mac Intel
cd veinium-<version>-darwin-arm64
xattr -d com.apple.quarantine veiniumd veinium-cli veinium-explorer veinium-wallet   # après vérification de SHA256SUMS
./veiniumd -testnet -addnode seed.veinium.org:17740
```

Les binaires ne sont pas notarisés par Apple, d'où l'étape `xattr`. Dossier de données :
`~/Library/Application Support/Veinium/<réseau>`, fichier de configuration
`~/Library/Application Support/Veinium/veinium.conf`. Pour un démarrage à l'ouverture de session, créez un
LaunchAgent (`~/Library/LaunchAgents/org.veinium.veiniumd.plist` avec `ProgramArguments` = le chemin de
`veiniumd` et `-testnet`, `RunAtLoad` et `KeepAlive` à true) puis `launchctl load` sur ce fichier.

## 6. Docker

Le dépôt contient un `Dockerfile` (binaires statiques sur Alpine, utilisateur non root, contrôle de santé via
`veinium-cli`) et un `docker-compose.yml` avec un nœud et l'explorateur de blocs, en testnet par défaut :

```sh
git clone <url-du-depot> vein-core && cd vein-core
docker compose up -d --build
docker compose exec node veinium-cli -network testnet -datadir /data getblockchaininfo
# explorateur : http://127.0.0.1:8090/
```

Mainnet : `VEINIUM_NETWORK=mainnet VEINIUM_P2P_PORT=7740 VEINIUM_RPC_PORT=7741 docker compose -p veinium-main up -d`.
Seul le port P2P est publié ; le RPC reste dans le réseau compose et l'explorateur lit le cookie du nœud dans le
volume partagé (en lecture seule). Un conteneur seul :

```sh
docker build --build-arg VERSION=<version> -t veinium:<version> .
docker run -d --name veinium -p 17740:17740 -v veinium-testnet:/data veinium:<version>
docker run -d --name veinium-main -e VEINIUM_NETWORK=mainnet -p 7740:7740 -v veinium-main:/data veinium:<version>
docker run --rm veinium:<version> veiniumd -version
```

Les options supplémentaires de `veiniumd` se placent après le nom de l'image (`... veinium:<version> -prune=1000`).

## 7. veinium.conf

Format Bitcoin Core : `nom=valeur` par ligne (`nom` seul vaut `nom=1`), commentaires `#`, et sections
facultatives `[main]`, `[test]` et `[regtest]` qui ne s'appliquent qu'à ce réseau. Toutes les options de
`veiniumd` sont acceptées sans le tiret. Le fichier est lu dans le dossier de base (voir plus haut), ou dans
`<datadir>/veinium.conf` si vous passez `-datadir`, ou à l'emplacement `-conf <chemin>`. Les options de la ligne de
commande l'emportent sur le fichier. Choisissez le réseau sur la ligne de commande (`-testnet`) : c'est lui qui
détermine la section lue.

```ini
# ~/.veinium/veinium.conf  (Windows : %APPDATA%\Veinium\veinium.conf)

# garder environ 2 Go de blocs au lieu de toute la chaîne (minimum 550)
#prune=2000

[test]
addnode=seed.veinium.org:17740

[main]
# addnode=<un nœud de confiance>:7740
# nœud de pool ou de plateforme : identifiants RPC fixes au lieu du cookie
#rpcuser=pool
#rpcpassword=<long mot de passe aléatoire>
#nowallet=1
```

Un nœud de pool qui sert Miningcore dans WSL ou Docker sur la même machine peut écouter le RPC sur une adresse
privée : `rpcbind=172.17.0.1` avec `rpcuser`/`rpcpassword`, et une règle de pare-feu qui n'autorise que ce réseau.
N'exposez jamais le RPC sur une adresse publique.

## 8. Élagage (pruning)

`-prune=<Mio>` (ou `prune=` dans le fichier) supprime les anciens fichiers de blocs et d'annulation pour garder
les fichiers de blocs autour de cette taille (minimum 550 Mio, 0 = désactivé). Un nœud élagué vérifie toujours
tout et sert les blocs récents ; il ne peut plus fournir les anciens blocs aux pairs, et les appels RPC qui en ont
besoin (`getblock` ancien, `getblockstats`, `getrawtransaction` d'une ancienne transaction) renvoient une erreur.
`getblockchaininfo` indique `pruned` et `pruneheight`. Pour revenir à un nœud complet, resynchronisez dans un
nouveau dossier de données. Les nœuds de pool et d'explorateur ne doivent pas élaguer ; `-txindex` (actif par
défaut) peut être coupé avec `-txindex=false` pour gagner de la place si vous n'avez pas besoin de
`getrawtransaction` pour n'importe quel txid.

## 9. Ports et pare-feu

| réseau | P2P (entrant facultatif) | RPC (local uniquement) | dossier de données | préfixe d'adresse |
|---|---|---|---|---|
| mainnet | 7740 | 7741 | `mainnet` | `V` |
| testnet | 17740 | 17741 | `testnet3` | `t` |
| regtest | 27740 | 27741 | `regtest` | `t` |

- Le P2P sortant suffit pour se synchroniser. Ouvrir le port P2P (redirection sur la box + pare-feu) permet aux
  autres nœuds de se connecter à vous et aide le réseau.
- Le RPC écoute sur 127.0.0.1 par défaut et utilise un fichier cookie (`<datadir>/.cookie`, recréé à chaque
  démarrage) sauf si vous fixez `-rpcuser`/`-rpcpassword`. Il pilote le portefeuille : ne l'exposez jamais sur
  internet.
- `veinium-explorer` écoute sur 127.0.0.1:8090 par défaut ; publiez-le derrière un proxy inverse avec TLS.

## 10. Commandes courantes

```sh
veinium-cli -testnet getblockchaininfo        # hauteur, synchronisation, difficultés par algo
veinium-cli -testnet getpeerinfo              # pairs connectés
veinium-cli -testnet getnetworkinfo           # version (subversion), connexions
veinium-cli -testnet getmininginfo            # difficulté, récompense et puissance par algo
veinium-cli -testnet getnewaddress            # une adresse de réception (t... en testnet)
veinium-cli -testnet encryptwallet "<phrase secrète>"
veinium-cli -testnet backupwallet /lieu/sur/wallet-backup.dat
veinium-cli -testnet stop
```

Mise à jour : arrêtez le nœud (`veinium-cli stop`), remplacez les binaires par les nouveaux (vérifiés),
redémarrez. Le dossier de données est conservé. Lisez d'abord le CHANGELOG : une mise à niveau du consensus a une
hauteur d'activation et chaque nœud doit être mis à jour avant.

## 11. Dépannage

| symptôme | à vérifier |
|---|---|
| aucun pair | TCP sortant vers 17740/7740 autorisé ? ajoutez `-addnode seed.veinium.org:17740` (testnet) ; horloge à l'heure ? |
| `cannot read cookie` avec veinium-cli | mêmes `-testnet` / `-datadir` que le nœud ; le nœud doit tourner |
| `incorrect rpcuser or rpcpassword` | le fichier contient `rpcuser`/`rpcpassword` : passez les mêmes à veinium-cli |
| « address already in use » | un autre veiniumd sur les mêmes ports ou le même dossier de données (il est verrouillé) |
| le nœud mainnet ne mine pas avant le 2 janvier 2027 17:00 UTC | normal : aucun bloc antérieur à l'heure de lancement n'est valide |

Les journaux sont dans `<datadir>/debug.log`. Bogues : ouvrez un ticket avec `veiniumd -version` et les lignes de
journal utiles (sans mots de passe). Vulnérabilités : suivez SECURITY.md, jamais de ticket public.
