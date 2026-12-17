## What and why

<!-- What does this change do, and why is it needed? Link the issue if there is one (Fixes #123). -->

## Kind of change

- [ ] Bug fix
- [ ] New feature (RPC, flag, tool, UI)
- [ ] Consensus change (SPEC.md updated, activation height planned)
- [ ] P2P / network behaviour
- [ ] Documentation, build or CI only

## Checklist

- [ ] `gofmt -l .` prints nothing and `go vet ./...` passes
- [ ] `go test -p 1 ./...` passes (and `go test -tags integration ./tools/integration/` for node / mining changes)
- [ ] Pure Go, no cgo, no new dependency (or the new dependency is justified below)
- [ ] Docs updated (README, SPEC.md, node/rpc/README.md, docs/; run `go run ./tools/rpcdoc` after RPC changes)
- [ ] CHANGELOG.md updated under "Unreleased"
- [ ] No secrets, keys, wallets or personal data in the diff

## How it was tested

<!-- Commands run, networks used (regtest / testnet), screenshots for UI changes. -->
