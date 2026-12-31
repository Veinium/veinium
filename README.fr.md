# Veinium (VNM)

[![Telegram chat](https://img.shields.io/badge/Telegram-chat-26A5E4?logo=telegram&logoColor=white)](https://t.me/veinium_chat) [![Telegram news](https://img.shields.io/badge/Telegram-news-26A5E4?logo=telegram&logoColor=white)](https://t.me/veinium_vnm) [![X](https://img.shields.io/badge/X-@veinium__vnm-000000?logo=x&logoColor=white)](https://x.com/veinium_vnm) [![Website](https://img.shields.io/badge/web-veinium.org-C9A227)](https://veinium.org)

**Minez ce que vous voulez, gagnez aussi du VNM, et protégez les petites chaînes contre les attaques à 51 %.**

Veinium est une cryptomonnaie à preuve de travail écrite en Go pur. Ses blocs sont sécurisés par plusieurs
algorithmes à la fois : **cinq au lancement du mainnet** (sha256d, scrypt, KawPow, X11, Groestl), jusqu'à treize à
mesure que les autres s'activent à des hauteurs annoncées (Equihash 200,9 et 144,5, RandomX, SHA-512/256d, Skein,
Qubit, Odocrypt, FiroPoW). Le VNM se mine **par algorithme, pas par crypto**. Quoi que vous minez aujourd'hui (ASIC, GPU ou CPU), deux façons
de gagner du VNM :

- **Minage fusionné** (merged mining) avec **n'importe quelle** crypto qui utilise l'un de ces algorithmes, par exemple
  SHA-256d (Bitcoin, Bitcoin Cash, eCash, Namecoin, Syscoin...), Scrypt (Litecoin, Dogecoin, Pepecoin...), KawPow
  (Ravencoin, Neoxa, Satox...), X11 (Dash...) ou Groestl (Groestlcoin...). La crypto parente ne change rien : le pool
  ajoute l'engagement VNM, le même travail compte pour les deux chaînes, et vous gagnez du VNM en plus sans calcul
  supplémentaire.
- **Minage direct** du VNM avec le même algorithme, en solo ou en pool, sans aucune autre crypto.

Pas de premine, pas de prévente. Chaque VNM provient d'une récompense de bloc : 97 % de la subvention de chaque
bloc (et tous les frais) vont au mineur, 3 % à un fonds de développement du protocole inscrit dans les règles de
consensus et visible on-chain.

> Statut : **version 1.0.0, celle du mainnet**. Le minage du mainnet commence le 2 janvier 2027 avec le premier
> bloc Bitcoin après 17:00 UTC ; d'ici là un nœud mainnet reste à la hauteur 0. Le testnet public continue.
> Le nom de code pendant le développement était « VEIN ».

Version anglaise : [README.md](README.md). Conception et économie : [WHITEPAPER.md](WHITEPAPER.md).
Règles exactes : [SPEC.md](SPEC.md).

Guides : [faire tourner un nœud](docs/running-a-node.fr.md) (Windows, Linux, macOS, Docker) ·
[minage](docs/mining.md) (EN) · [référence RPC](docs/rpc.md) (EN) · [options en ligne de commande](docs/cli.md)
(EN) · [journal des versions](CHANGELOG.md) · [contribuer](CONTRIBUTING.md).

## Ce qui rend Veinium unique

| Fonction | Ce que cela signifie |
|---|---|
| Minage fusionné multi-algo (AuxPoW) | AuxPoW compatible Namecoin pour des chaînes parentes **sha256d**, **scrypt**, **KawPow**, **X11** et **Groestl** au lancement (13 algorithmes dans le code, voir [docs/mining.md](docs/mining.md)). Les pools ajoutent Veinium comme chaîne auxiliaire, à côté des chaînes de type Namecoin/Dogecoin. |
| LWMA par algorithme | Chaque algo a sa propre difficulté (LWMA-1, fenêtre de 45 blocs, cible de 60 s × le nombre d'algos actifs, soit 300 s par algo avec les cinq algos du lancement et un bloc par minute en moyenne) : une variation de hashrate sur un algo ne perturbe pas les autres. |
| Poids géométrique de la chaîne | La meilleure chaîne est celle qui a le plus de travail *géométrique* sur tous les algos : la puissance sur un seul algo ne suffit pas à prendre la chaîne. Un mineur bien plus puissant que le réseau sur deux ou trois algos peut encore la dépasser (voir [WHITEPAPER.md](WHITEPAPER.md) §5). Au plus 6 blocs consécutifs d'un même algo. |
| Récompenses auto-équilibrées | Un algo qui a produit moins que sa juste part (1/N avec N algos actifs) des 360 derniers blocs paie jusqu'à 2x la récompense de base ; un algo sur-représenté paie jusqu'à 0,5x. L'émission attendue ne change pas. |
| Finalité multi-matériel | Un bloc devient final (jamais réorganisé par le nœud) quand 10 blocs sont construits dessus, dont au moins 2 blocs de chacune de 2 familles de matériel (ASIC et GPU). **Sur le mainnet, aucun bloc n'est final avant la hauteur 1 440 (environ le premier jour).** |
| Registre des chaînes parentes | Chaque bloc fusionné enregistre le bloc parent qui l'a porté. Les nœuds détectent les réorganisations des chaînes parentes (une possible attaque à 51 % sur une petite chaîne) et publient des alertes via RPC. |
| Lancement équitable | Récompense de base 10 VNM, halving tous les 1 051 200 blocs (environ 2 ans), plafond 21 024 000 VNM. Fonds de développement de 3 % pris sur chaque subvention (0,3 VNM d'un bloc de 10 VNM), à l'intérieur du plafond. |

## Lancement équitable, en chiffres

Ce sont des règles de consensus de ce dépôt, pas des promesses :

- **Aucun minage anticipé.** Tout bloc du mainnet après la genèse doit être horodaté au plus tôt le 2027-01-02 à
  17:00 UTC (`LaunchTime` 1798909200), et le bloc 1 doit contenir l'en-tête d'un bloc Bitcoin daté de cette heure
  ou d'après (`CheckLaunchAnchor`), que personne ne peut connaître à l'avance : aucune partie de la chaîne ne peut
  être calculée avant le lancement, ni par les développeurs ni par qui que ce soit. Le minage démarre avec le
  premier bloc Bitcoin après 17:00 UTC, en moyenne une dizaine de minutes plus tard. Limites : un mineur Bitcoin
  peut dater son bloc jusqu'à deux heures en avance, et fabriquer un tel en-tête coûte environ un demi-bloc Bitcoin
  de calcul (WHITEPAPER, lancement équitable).
- **Pas de premine, pas de prévente, pas d'ICO.** La coinbase de la genèse est inutilisable ; chaque pièce vient des
  récompenses de bloc.
- **Enveloppe d'émission au lancement.** L'émission totale ne peut jamais dépasser 200 VNM plus 12,5 VNM par minute
  depuis le lancement (`BaseSubsidy × (20 + ⌊t × 5 / 240⌋)`, t en secondes) : au plus 950 VNM après la première heure
  et environ 18 200 VNM après le premier jour (0,0045 % et 0,09 % du plafond). Un gros mineur arrivé en premier ne
  gagne rien au-delà de l'enveloppe.
- **Aucun algorithme seul ne peut diriger la chaîne.** Cinq algorithmes avec leur propre difficulté, récompenses
  équilibrées sur les 360 derniers blocs, au plus 6 blocs consécutifs d'un même algorithme, et meilleure chaîne
  choisie par travail géométrique sur tous les algorithmes.
- **Le fonds de développement est visible.** 3 % de chaque subvention vont à une adresse fixe publiée avant le
  lancement ; un bloc qui ne la paie pas est invalide. Les mineurs gardent 97 % de la subvention et 100 % des frais.

## État de la sécurité

- Chaque fonction de hachage est vérifiée contre les vecteurs de test officiels ; le dépôt compte plus de 100 fichiers
  de tests, des tests de fuzzing et une CI sous Linux, Windows et macOS avec le détecteur de concurrence, un test
  d'intégration et une vérification de compilation reproductible.
- Les versions sont reproductibles et leur `SHA256SUMS` est signé avec la clé de publication Ed25519 (voir
  [Vérifier un téléchargement](#vérifier-un-téléchargement)).
- Les nouveaux algorithmes tournent d'abord sur le testnet public et ne s'activent sur le mainnet qu'à une hauteur
  annoncée à l'avance.
- Aucune revue de sécurité indépendante n'a été faite. Le mainnet est lancé avec la revue interne et les rapports de
  chercheurs extérieurs seulement ([docs/security-review-2026-12.md](docs/security-review-2026-12.md)) ; les limites
  connues sont listées dans [WHITEPAPER.md](WHITEPAPER.md) §5. Les revues indépendantes sont les bienvenues. Signaler
  une faille en privé : voir [SECURITY.md](SECURITY.md).

## Compilation

Prérequis : Go 1.27.5 ou plus récent. Pas de cgo ni de bibliothèque externe.

Windows (PowerShell) :

```powershell
git clone <url-du-depot> vein-core
cd vein-core
go build -o bin\veiniumd.exe .\cmd\veiniumd
go build -o bin\veinium-cli.exe .\cmd\veinium-cli
go build -o bin\vein-mergesim.exe .\cmd\vein-mergesim
go build -o bin\vein-loadtest.exe .\cmd\vein-loadtest
```

Linux / macOS :

```sh
git clone <url-du-depot> vein-core
cd vein-core
go build -o bin/veiniumd ./cmd/veiniumd
go build -o bin/veinium-cli ./cmd/veinium-cli
go build -o bin/vein-mergesim ./cmd/vein-mergesim
go build -o bin/vein-loadtest ./cmd/vein-loadtest
```

Tests :

```sh
go test -p 1 ./...                                                  # tests unitaires
go test -tags integration -timeout 30m ./tools/integration/         # test d'intégration regtest à 3 nœuds
```

Compilation reproductible des versions publiées (six plateformes : Windows, Linux et macOS en amd64 et arm64) :

```powershell
powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Version 1.0.0 -VerifyReproducible   # Windows
```

```sh
VERIFY=1 scripts/release.sh 1.0.0                                                               # Linux / macOS
```

Les sources sont extraites par `git archive` du commit : le même commit compilé avec la même version de Go donne
les mêmes SHA-256 sur n'importe quelle machine. Comparez votre `SHA256SUMS` avec celui qui est publié.

## Vérifier un téléchargement

Chaque version publiée contient `SHA256SUMS` et `SHA256SUMS.sig`, une signature Ed25519 faite avec la clé de
publication de Veinium. La clé publique est [RELEASE-SIGNING-KEY.pub](RELEASE-SIGNING-KEY.pub) (aussi sur
veinium.org/dl/) :

```
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAsEFaTc22LKYk+Sd252p3rQe3itNSY8Zq3M8T0GyG5n0=
-----END PUBLIC KEY-----
```

Empreinte (SHA-256 de la clé publique DER) :
`68D9 EB62 17F8 62AF A67F F2F6 1517 55E2 87B1 A5CC 6E60 B26A D72C 70A1 C979 6C3A`

Avec OpenSSL 3 (Linux, macOS, Git Bash sous Windows), dans le dossier des fichiers téléchargés :

```sh
openssl pkey -pubin -in RELEASE-SIGNING-KEY.pub -outform DER | sha256sum     # doit afficher l'empreinte ci-dessus
openssl pkeyutl -verify -pubin -inkey RELEASE-SIGNING-KEY.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum --ignore-missing -c SHA256SUMS                                     # macOS : shasum -a 256 --ignore-missing -c
```

Avec Go, depuis un clone de ce dépôt (vérifie la signature et les fichiers listés dans `SHA256SUMS`) :

```sh
go run ./tools/sign verify -pub RELEASE-SIGNING-KEY.pub -in /chemin/vers/SHA256SUMS -checkfiles
```

PowerShell, empreinte d'un fichier : `Get-FileHash .\veinium-<version>-windows-amd64.zip -Algorithm SHA256`.
Ne faites confiance qu'à la clé dont l'empreinte correspond à celle ci-dessus (README, site et annonce
BitcoinTalk). Les binaires macOS ne sont pas notarisés : après vérification, lancez une fois
`xattr -d com.apple.quarantine veiniumd veinium-cli`.

## Lancer un nœud

```sh
bin/veiniumd -testnet -datadir ./data/testnet           # testnet : P2P 17740, RPC 17741 (127.0.0.1)
bin/veiniumd -regtest -datadir ./data/regtest           # regtest local : P2P 27740, RPC 27741
bin/veinium-cli -testnet -datadir ./data/testnet getblockchaininfo
```

| réseau | port P2P | port RPC | préfixe d'adresse | magic |
|---|---|---|---|---|
| mainnet (lancement le 2027-01-02) | 7740 | 7741 | `V…` (version 0x46) | `f7 56 4e 4d` |
| testnet | 17740 | 17741 | `t…` (version 0x7f) | `f7 76 6e 33` |
| regtest | 27740 | 27741 | `t…` (version 0x7f) | `f7 72 6e 6d` |

Options utiles (`veiniumd -h` les liste toutes) : `-datadir`, `-port`, `-rpcport`, `-rpcuser`/`-rpcpassword`
(sans eux, le nœud écrit un fichier cookie `<datadir>/.cookie` que `veinium-cli` lit), `-addnode`, `-connect`,
`-listen=false`, `-nowallet`, `-gbtalgo`.

Le RPC écoute sur 127.0.0.1 par défaut. Ne l'exposez pas sur Internet.

## Portefeuille de bureau (Veinium Wallet)

`veinium-wallet` sert son interface (français / anglais) sur 127.0.0.1 (port aléatoire, lien de lancement à
usage unique, jeton de session vérifié à chaque requête, CSP stricte, aucune ressource externe) et l'ouvre dans le
navigateur. Il pilote `veiniumd` en JSON-RPC avec le cookie du nœud, et peut lancer `veiniumd` lui-même
(« Lancer un nœud pour moi ») s'il le trouve à côté de son exécutable.

```powershell
go build -ldflags "-s -w -H windowsgui" -o bin\veinium-wallet.exe .\cmd\veinium-wallet   # sans fenêtre console
bin\veinium-wallet.exe -testnet            # -regtest, -datadir, -rpcport, -runnode, -walletdir, -nobrowser
```

Le logo est généré depuis le visuel officiel par `go run ./tools/walletlogo -in <logo> -out walletui/web/static
-syso cmd/veinium-wallet/rsrc_windows_amd64.syso` (icône Windows incluse).

## Testnet local à 3 nœuds en une commande

Les scripts compilent les binaires, démarrent 3 nœuds regtest sur 127.0.0.1, les connectent, minent tous les
algos en fusionné avec le simulateur, lancent les tests de charge, écrivent un rapport markdown puis arrêtent
**uniquement** les processus qu'ils ont démarrés.

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File scripts\testnet-local.ps1 -Minutes 3 -Fresh `
  -DataRoot .\data -ReportDir .\reports
```

```sh
# Linux / Git Bash
NETWORK=regtest MINUTES=3 FRESH=1 DATA_ROOT=./data REPORT_DIR=./reports scripts/testnet-local.sh
```

Par défaut, chaque nœud est limité par `GOMEMLIMIT=400MiB` et `GOMAXPROCS=2`.

## Aperçu du RPC

JSON-RPC 1.0 et 2.0 en HTTP POST avec authentification basic. Les noms de méthodes suivent Bitcoin Core quand
ils existent. La référence complète est dans [node/rpc/README.md](node/rpc/README.md).

| domaine | méthodes |
|---|---|
| chaîne | `getblockchaininfo`, `getblockcount`, `getbestblockhash`, `getblockhash`, `getblock`, `getblockheader`, `getdifficulty [algo]` |
| minage | `getmininginfo` (difficulté et prochaine récompense par algo), `createauxblock`, `submitauxblock`, `getauxblock`, `getblocktemplate`, `submitblock` |
| portefeuille | `getnewaddress`, `getbalance`, `sendtoaddress`, `validateaddress`, `listunspent`, `getwalletinfo` |
| tx / mempool | `getrawtransaction`, `sendrawtransaction`, `getmempoolinfo`, `getrawmempool` |
| spécifique Veinium | `getfinality [hash]`, `getparentregistry [tag]`, `getparentalerts` |
| réseau | `getnetworkinfo`, `getpeerinfo`, `getconnectioncount`, `addnode`, `stop` |

## Minage fusionné (opérateurs de pool)

Veinium utilise le même flux AuxPoW que Namecoin. Si votre logiciel de pool mine déjà Namecoin ou Dogecoin en
fusionné, ajouter Veinium est une question de configuration.

1. Lancez `veiniumd` avec un portefeuille ou une adresse de paiement et des identifiants RPC.
2. Pour chaque job parent, appelez `createauxblock <adresse-de-paiement> <algo>` avec `algo` = `sha256d`,
   `scrypt`, `kawpow`, `x11` ou `groestl` (puis les algos suivants une fois actifs). Vous obtenez `hash`, `chainid` (0x564E = 22094), `target`, `bits`, `height`,
   `coinbasevalue` (ce que reçoit votre adresse) et `devfund` (la sortie du fonds de développement de 3 % déjà
   placée par le nœud dans la coinbase).
3. Placez l'engagement de minage fusionné dans le scriptSig de la coinbase parente :
   `fa be 6d 6d` ‖ racine merkle aux (avec Veinium seul : le `hash` tel que renvoyé) ‖ merkleSize (u32 LE) ‖
   merkleNonce (u32 LE). Avec plusieurs chaînes aux, l'emplacement de Veinium est donné par `getExpectedIndex` de
   Namecoin avec le chain id 0x564E.
4. Quand le hash PoW d'une share parente est inférieur ou égal à la `target` Veinium, appelez
   `submitauxblock <hash> <auxpow-hex>`. La disposition AuxPoW Veinium (avec un tag de chaîne parente de 8 octets)
   et la disposition Namecoin classique `CAuxPow` sont toutes deux acceptées. Avec la disposition Namecoin,
   passez le tag parent (par exemple `LTC`) en troisième paramètre pour que le registre sache quelle chaîne a
   porté le bloc.

| algo | chaînes parentes | en-tête parent |
|---|---|---|
| sha256d | chaînes SHA256d de la famille Bitcoin | 80 octets |
| scrypt | chaînes scrypt(1024,1,1,32) de la famille Litecoin | 80 octets |
| kawpow | chaînes KawPow de la famille Ravencoin | en-tête 80 octets ‖ nHeight ‖ nNonce64 ‖ mixHash (124 octets) |
| x11 | chaînes X11 de la famille Dash | 80 octets |
| groestl | Groestlcoin | 80 octets |

Le minage direct (solo, non fusionné) est possible pour sha256d, scrypt, x11 et groestl via `getblocktemplate` /
`submitblock`. KawPow est uniquement en minage fusionné en v1.

Vous pouvez tester votre intégration contre un nœud regtest local avec le simulateur :

```sh
bin/vein-mergesim -rpc http://127.0.0.1:27741 -rpcuser u -rpcpass p -algos sha256d,scrypt,kawpow,x11,groestl -duration 2m
```

## Organisation du dépôt

| chemin | contenu |
|---|---|
| `pow/` | les 13 algorithmes de preuve de travail en Go pur (vecteurs officiels et vrais blocs des chaînes parentes) |
| `core/types` | en-têtes, AuxPoW, transactions, blocs, sérialisation, arbres merkle |
| `consensus/` | paramètres, LWMA, récompenses, poids de chaîne, finalité, validation AuxPoW, registre parent |
| `node/` | stockage, ensemble UTXO, mempool, P2P, JSON-RPC, portefeuille, minage |
| `cmd/` | `veiniumd`, `veinium-cli`, `vein-mergesim`, `vein-loadtest` |
| `tools/` | simulateur de minage fusionné, testeur de charge, outils de cluster local, tests d'intégration |
| `scripts/` | testnet local à 3 nœuds, compilation reproductible des versions, image Docker (PowerShell et bash) |
| `docs/` | guides (nœud, minage) et références RPC / ligne de commande générées |

## Communauté et liens officiels

| Canal | Lien |
|---|---|
| Annonces (Telegram) | https://t.me/veinium_vnm |
| Discussion (Telegram) | https://t.me/veinium_chat |
| X | https://x.com/veinium_vnm |
| Site | https://veinium.org |
| Liens officiels (à vérifier avant de faire confiance à un compte) | https://veinium.org/official-links/ |
| Contact | contact@veinium.org |

L'équipe n'envoie jamais le premier message privé, ne demande jamais de fonds ni de « frais de validation », et ne
demande jamais une phrase de récupération ou des clés privées. VNM est sa propre blockchain, pas un jeton sur une autre chaîne.

## Licence

MIT. Voir [LICENSE](LICENSE).
