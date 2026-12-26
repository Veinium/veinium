# Contributing to Veinium

Thanks for helping. Veinium is a small, pure-Go proof-of-work coin; the bar for consensus code is high, the bar
for documentation fixes is low. By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security first

Do **not** open a public issue or pull request for a vulnerability (consensus split, crash or DoS of the node,
P2P abuse, wallet or key exposure, merged-mining validation bypass). Follow [SECURITY.md](SECURITY.md).

## Getting started

Requirements: Go 1.27.5 or newer, git. No cgo, no C toolchain. Two pinned Go modules (see go.mod).

```sh
git clone <repo-url> vein-core && cd vein-core
go build ./...
go vet ./...
go test -p 1 ./...                                                # unit tests (-p 1 keeps RAM use low)
go test -tags integration -timeout 30m ./tools/integration/       # 3-node regtest integration test
go test -race ./node/...                                          # race detector (needs cgo: CGO_ENABLED=1 + gcc)
```

`scripts/testnet-local.ps1` / `scripts/testnet-local.sh` start a local 3-node regtest network with merged mining
and load tests (see the README).

## Repository map

| path | what lives there | review level |
|---|---|---|
| `consensus/`, `core/types/`, `pow/` | consensus rules, serialization, PoW algorithms | consensus: two reviewers, SPEC.md must match |
| `node/` | store, chain, mempool, P2P, RPC, wallet, mining | careful: network-facing |
| `explorer/`, `walletui/`, `cmd/` | explorer, desktop wallet, programs | normal |
| `tools/`, `scripts/`, `docs/` | simulators, release tooling, documentation | normal |

## Rules for changes

- **Format and vet**: `gofmt -l .` prints nothing, `go vet ./...` passes.
- **Pure Go**: no cgo, no assembly without a pure-Go fallback, no new dependency unless it is clearly justified.
- **Tests**: every bug fix comes with a test that fails without it. PoW and parser code is checked against
  official test vectors or real blocks of the parent chain.
- **Consensus**: any change to block validity, rewards, difficulty, weight, finality or AuxPoW parsing must update
  [SPEC.md](SPEC.md) in the same pull request and must say how it activates (height, network). Mainnet rules never
  change retroactively.
- **RPC**: keep Bitcoin Core names and error codes where a method exists there. Update the usage line in
  `node/rpc/methods_more.go`, then regenerate the reference with `go run ./tools/rpcdoc` (CI-friendly: it
  rewrites `docs/rpc.md`). Flags: regenerate `docs/cli.md` with `go run ./tools/rpcdoc -cli`.
- **Untrusted input**: anything read from the network, RPC or disk is bounded (sizes, counts, allocations) before
  use.
- **Docs**: user-visible changes update README.md (and README.fr.md when the section exists in French) and add a
  line to [CHANGELOG.md](CHANGELOG.md) under "Unreleased".
- **No secrets**: never commit keys, wallets, cookies, RPC passwords or personal data (`.gitignore` blocks the
  usual file names; check your diff anyway).

## Commits and pull requests

- One logical change per commit. Subject line `area: what changed` (for example `node/p2p: cap addr messages`),
  imperative or descriptive, no trailing period.
- Pull requests use the template; CI (vet, tests on Linux/Windows/macOS, race, integration, the six-platform build
  and the reproducible-release check) must be green.
- Line endings are LF for Go, Markdown and shell files (`.gitattributes`); `.editorconfig` sets the rest.

## Releases

Releases are built with `scripts/release.ps1` or `scripts/release.sh` from a tagged commit. The builds are
reproducible: anyone can rebuild a tag with the same Go version and compare `SHA256SUMS`. `SHA256SUMS` is signed
with the release key ([RELEASE-SIGNING-KEY.pub](RELEASE-SIGNING-KEY.pub)); see "Verify a download" in the README.

## License

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE).
