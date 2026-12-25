#!/usr/bin/env bash
# Reproducible Veinium release build (same output, byte for byte, as scripts/release.ps1).
#
#   scripts/release.sh 1.0.0
#   OUT_DIR=/tmp/rel SIGNING_KEY=~/keys/veinium-release-signing.key VERIFY=1 scripts/release.sh 1.0.0-testnet4
#
# Environment:
#   REF                git ref to build (default HEAD); sources come from `git archive`, never the working tree
#   OUT_DIR            output directory (default <repo>/../dist/release/<version>)
#   SOURCE_DATE_EPOCH  archive mtime (default: commit time of REF)
#   PLATFORMS          space separated GOOS/GOARCH list (default: the six release platforms)
#   SIGNING_KEY        Ed25519 private key (PEM PKCS #8) to sign SHA256SUMS -> SHA256SUMS.sig
#   VERIFY=1           build a second time in another directory and compare the SHA-256 values
#   FORCE=1            replace a non-empty OUT_DIR
#   MIN_FREE_MB        wait (60 s steps) before each build until this much RAM is available (default 0 = off)
#   KEEP_WORK=1        keep the temporary work directory
#
# Every binary: CGO_ENABLED=0, -trimpath, -buildvcs=false,
# -ldflags "-s -w -buildid= -X github.com/Veinium/veinium/internal/version.Version=<version>" (+ -H windowsgui for the Windows wallet,
# + -X main.defaultNetwork=testnet for the wallet of a version containing "testnet").
# One go build at a time (GOFLAGS=-p=1), GOMAXPROCS=4 and GOMEMLIMIT=1500MiB unless already set.
set -euo pipefail

VERSION="${1:-}"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
	echo "usage: $0 <version>   (semantic version like 1.0.0 or 1.0.0-testnet4)" >&2
	exit 2
fi

REPO="$(cd "$(dirname "$0")/.." && pwd)"

# Mainnet release guard: the development fund address must be set (consensus/devfund.go). It applies to final
# versions (1.0.0, 1.0.1...); pre-releases (-testnet7, -ci, -rc1) skip it, veiniumd refuses mainnet anyway.
if [[ "$VERSION" != *-* ]]; then
	(cd "$REPO" && VEINIUM_MAINNET_RELEASE=1 go test -count=1 -run '^TestMainnetDevFundAddressSet$' ./consensus/) || { echo "mainnet release refused: MainNetDevFundAddress is not set" >&2; exit 1; }
fi
REF="${REF:-HEAD}"
PLATFORMS="${PLATFORMS:-windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64}"
COMMANDS="veiniumd veinium-cli veinium-explorer veinium-wallet"
DOCS="LICENSE README.md README.fr.md WHITEPAPER.md CHANGELOG.md RELEASE-SIGNING-KEY.pub"
MIN_FREE_MB="${MIN_FREE_MB:-0}"

# Paths handed to Go programs: on Git Bash / MSYS convert them to C:/... form.
native() {
	if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

available_mb() {
	if grep -q '^MemAvailable:' /proc/meminfo 2>/dev/null; then
		awk '/^MemAvailable:/ {print int($2 / 1024)}' /proc/meminfo
	elif command -v powershell.exe >/dev/null 2>&1; then
		powershell.exe -NoProfile -Command '(Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory).AvailableMBytes' | tr -d '\r'
	else
		echo 999999
	fi
}

wait_free_memory() {
	[ "$MIN_FREE_MB" -gt 0 ] || return 0
	local mb
	while :; do
		mb="$(available_mb)"
		[ "$mb" -ge "$MIN_FREE_MB" ] && return 0
		echo "  only $mb MB of RAM available (< $MIN_FREE_MB), waiting 60 s"
		sleep 60
	done
}

COMMIT="$(git -C "$REPO" rev-parse --verify "$REF^{commit}")"
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
	SOURCE_DATE_EPOCH="$(git -C "$REPO" log -1 --format=%ct "$COMMIT")"
fi
OUT_DIR="${OUT_DIR:-$(dirname "$REPO")/dist/release/$VERSION}"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/veinium-release-$VERSION-XXXXXXXX")"
SRC="$WORK/src"
mkdir -p "$SRC" "$WORK/tools"
ok=0
cleanup() {
	if [ "${KEEP_WORK:-0}" = 1 ] || [ "$ok" != 1 ]; then echo "work directory kept: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

echo "Veinium release $VERSION"
echo "  commit            $COMMIT"
echo "  SOURCE_DATE_EPOCH $SOURCE_DATE_EPOCH"
echo "  output            $OUT_DIR"

git -C "$REPO" -c core.autocrlf=false archive --format=tar "$COMMIT" | tar -xf - -C "$SRC"

export CGO_ENABLED=0 GOFLAGS=-p=1 GOTOOLCHAIN=local GOWORK=off SOURCE_DATE_EPOCH
export GOMAXPROCS="${GOMAXPROCS:-4}" GOMEMLIMIT="${GOMEMLIMIT:-1500MiB}"
unset GOEXPERIMENT GOOS GOARCH GOAMD64 GOARM64

EXE=""
case "$(go env GOHOSTOS)" in windows) EXE=".exe" ;; esac
RELEASE_TOOL="$WORK/tools/release$EXE"
SIGN_TOOL="$WORK/tools/sign$EXE"
wait_free_memory
(cd "$SRC" && go build -trimpath -o "$(native "$RELEASE_TOOL")" ./tools/release && go build -trimpath -o "$(native "$SIGN_TOOL")" ./tools/sign)

# Windows resources (icon, VERSIONINFO publisher/product/version, manifest), generated in the exported tree
# (deterministic, no timestamp) so Explorer/SmartScreen show who published each executable.
mkdir -p "$WORK/winres"
(cd "$SRC" && go run ./tools/walletlogo -in walletui/web/static/logo-256.png -out "$(native "$WORK/winres")" -ico "$(native "$WORK/winres/veinium.ico")" >/dev/null)
for c in $COMMANDS; do
	case "$c" in
	veiniumd) d="Veinium full node" ;;
	veinium-cli) d="Veinium command-line RPC client" ;;
	veinium-explorer) d="Veinium block explorer" ;;
	veinium-wallet) d="Veinium Wallet" ;;
	*) d="Veinium $c" ;;
	esac
	gui=""
	[ "$c" = "veinium-wallet" ] && gui="-gui"
	(cd "$SRC" && go run ./tools/winres -dir "cmd/$c" -name "$c" -desc "$d" -version "$VERSION" -icon "$(native "$WORK/winres/veinium.ico")" $gui >/dev/null)
done

build_release() {
	local dest="$1" bins goos goarch name pdir ext c ld out d archive
	if [ -n "$(ls -A "$dest" 2>/dev/null)" ]; then
		[ "${FORCE:-0}" = 1 ] || { echo "$dest is not empty (FORCE=1 to replace it)" >&2; exit 1; }
		rm -rf "$dest"
	fi
	mkdir -p "$dest"
	bins="$(mktemp -d "$WORK/bin-XXXXXXXX")"
	for plat in $PLATFORMS; do
		goos="${plat%/*}" goarch="${plat#*/}"
		case "$plat" in windows/amd64 | windows/arm64 | linux/amd64 | linux/arm64 | darwin/amd64 | darwin/arm64) ;;
		*) echo "unsupported platform $plat" >&2; exit 2 ;; esac
		name="veinium-$VERSION-$goos-$goarch"
		pdir="$bins/$name"
		mkdir -p "$pdir"
		ext=""
		[ "$goos" = windows ] && ext=".exe"
		local files=()
		for c in $COMMANDS; do
			ld="-s -w -buildid= -X github.com/Veinium/veinium/internal/version.Version=$VERSION"
			[ "$goos" = windows ] && [ "$c" = veinium-wallet ] && ld="$ld -H windowsgui"
			# Testnet packages: a double-clicked wallet opens testnet.
			case "$c:$VERSION" in veinium-wallet:*testnet*) ld="$ld -X main.defaultNetwork=testnet" ;; esac
			out="$pdir/$c$ext"
			wait_free_memory
			echo "  build $goos/$goarch $c"
			local amd64="" arm64=""
			[ "$goarch" = amd64 ] && amd64=v1
			[ "$goarch" = arm64 ] && arm64=v8.0
			(cd "$SRC" && GOOS="$goos" GOARCH="$goarch" GOAMD64="$amd64" GOARM64="$arm64" \
				go build -trimpath -buildvcs=false -ldflags "$ld" -o "$(native "$out")" "./cmd/$c")
			files+=("$c$ext=$(native "$out")")
		done
		for d in $DOCS; do
			[ -f "$SRC/$d" ] && files+=("$d=$(native "$SRC/$d")")
		done
		if [ "$goos" = windows ]; then archive="$dest/$name.zip"; else archive="$dest/$name.tar.gz"; fi
		"$RELEASE_TOOL" archive -o "$(native "$archive")" -prefix "$name" -mtime "$SOURCE_DATE_EPOCH" "${files[@]}"
	done
	"$RELEASE_TOOL" sums -dir "$(native "$dest")"
	rm -rf "$bins"
}

build_release "$OUT_DIR"

if [ "${VERIFY:-0}" = 1 ]; then
	echo "Second build in another directory to check reproducibility"
	build_release "$WORK/verify"
	"$RELEASE_TOOL" compare "$(native "$OUT_DIR/SHA256SUMS")" "$(native "$WORK/verify/SHA256SUMS")"
fi

if [ -n "${SIGNING_KEY:-}" ]; then
	if [ -f "$SRC/RELEASE-SIGNING-KEY.pub" ]; then
		"$SIGN_TOOL" sign -key "$(native "$SIGNING_KEY")" -pub "$(native "$SRC/RELEASE-SIGNING-KEY.pub")" -in "$(native "$OUT_DIR/SHA256SUMS")"
		"$SIGN_TOOL" verify -pub "$(native "$SRC/RELEASE-SIGNING-KEY.pub")" -in "$(native "$OUT_DIR/SHA256SUMS")" -checkfiles
	else
		"$SIGN_TOOL" sign -key "$(native "$SIGNING_KEY")" -in "$(native "$OUT_DIR/SHA256SUMS")"
	fi
else
	echo "Not signed. Sign with: go run ./tools/sign sign -key <key> -pub RELEASE-SIGNING-KEY.pub -in $OUT_DIR/SHA256SUMS"
fi
ok=1

echo
echo "SHA256SUMS ($OUT_DIR):"
sed 's/^/  /' "$OUT_DIR/SHA256SUMS"
