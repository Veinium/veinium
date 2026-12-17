#!/usr/bin/env bash
# Local 3-node Veinium (VNM) test network (Linux / Git Bash): start 3 nodes on 127.0.0.1, connect them, merge-mine all
# algos for MINUTES, run the load tests, collect the report, stop ONLY the processes this script started (by PID).
#
#   NETWORK=regtest MINUTES=2 FRESH=1 scripts/testnet-local.sh
set -euo pipefail

NETWORK="${NETWORK:-regtest}"
MINUTES="${MINUTES:-2}"
NODES="${NODES:-3}"
FRESH="${FRESH:-0}"
SKIP_LOADTEST="${SKIP_LOADTEST:-0}"
LOADTEST_ARGS="${LOADTEST_ARGS:--block-phase 45s -skew-phase 45s -tx-phase 40s -rpc-phase 20s -rpc-clients 128}"
MERGESIM_RATES="${MERGESIM_RATES:-sha256d=20,scrypt=20,kawpow=10}"
DATA_ROOT="${DATA_ROOT:-/d/VEIN/chain/data}"
REPORT_DIR="${REPORT_DIR:-/d/VEIN/chain/reports}"
NODE_MEMLIMIT="${NODE_MEMLIMIT:-400MiB}"
NODE_PROCS="${NODE_PROCS:-2}"

REPO="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$REPO/bin"
EXE=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXE=".exe" ;; esac
USER_="local"
PASS_="local-$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
if [ "$NETWORK" = "regtest" ]; then BASE_P2P=27740; else BASE_P2P=17740; fi
PIDS=()
RPCS=()

rpc() { # port method [json-params]
  curl -s --max-time 5 -u "$USER_:$PASS_" -H 'Content-Type: application/json' \
    --data-binary "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"$2\",\"params\":${3:-[]}}" "http://127.0.0.1:$1/"
}

cleanup() {
  echo "== stopping the ${#PIDS[@]} node(s) started by this script"
  for i in "${!PIDS[@]}"; do rpc "${RPCS[$i]}" stop >/dev/null 2>&1 || true; done
  for i in "${!PIDS[@]}"; do
    pid="${PIDS[$i]}"
    for _ in $(seq 1 60); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
    if kill -0 "$pid" 2>/dev/null; then echo "node $i (pid $pid) did not stop via RPC; killing that PID only"; kill "$pid" 2>/dev/null || true; fi
    echo "node $i (pid $pid) stopped"
  done
  rm -f "$DATA_ROOT/local-pids.txt"
}
trap cleanup EXIT

mkdir -p "$BIN" "$DATA_ROOT" "$REPORT_DIR"
echo "== building"
(cd "$REPO" && go build -o "$BIN/veiniumd$EXE" ./cmd/veiniumd && go build -o "$BIN/vein-mergesim$EXE" ./cmd/vein-mergesim \
  && go build -o "$BIN/vein-loadtest$EXE" ./cmd/vein-loadtest)

for i in $(seq 0 $((NODES - 1))); do
  dd="$DATA_ROOT/local-$i"
  [ "$FRESH" = "1" ] && rm -rf "$dd"
  mkdir -p "$dd"
  p2p=$((BASE_P2P + 10 * i)); rpcp=$((p2p + 1))
  args=(-network "$NETWORK" -datadir "$dd" -bind 127.0.0.1 -port "$p2p" -rpcbind 127.0.0.1 -rpcport "$rpcp" -rpcuser "$USER_" -rpcpassword "$PASS_")
  if [ "$i" -gt 0 ]; then
    peers=""; for j in $(seq 0 $((i - 1))); do peers="${peers:+$peers,}127.0.0.1:$((BASE_P2P + 10 * j))"; done
    args+=(-addnode "$peers")
  fi
  GOMEMLIMIT="$NODE_MEMLIMIT" GOMAXPROCS="$NODE_PROCS" "$BIN/veiniumd$EXE" "${args[@]}" >"$dd/stdout.log" 2>"$dd/stderr.log" &
  pid=$!
  PIDS+=("$pid"); RPCS+=("$rpcp")
  echo "$i $pid $rpcp" >>"$DATA_ROOT/local-pids.txt"
  echo "node $i pid $pid p2p 127.0.0.1:$p2p rpc 127.0.0.1:$rpcp datadir $dd"
  ok=0
  for _ in $(seq 1 120); do
    sleep 0.5
    kill -0 "$pid" 2>/dev/null || { echo "node $i exited early"; tail -20 "$dd/stderr.log"; exit 1; }
    if rpc "$rpcp" getblockcount | grep -q '"result"'; then ok=1; break; fi
  done
  [ "$ok" = 1 ] || { echo "node $i RPC not ready"; exit 1; }
done
sleep 3
URLS=""; for p in "${RPCS[@]}"; do URLS="${URLS:+$URLS,}http://127.0.0.1:$p"; done

secs=$(awk "BEGIN{print int($MINUTES*60)}")
if [ "$secs" -gt 0 ]; then
  echo "== merged mining all algos for ${secs}s"
  "$BIN/vein-mergesim$EXE" -rpc "$URLS" -rpcuser "$USER_" -rpcpass "$PASS_" -algos sha256d,scrypt,kawpow \
    -rates "$MERGESIM_RATES" -duration "${secs}s" -parents 2 -dummy-aux -spread -gomaxprocs 4
fi
for i in "${!RPCS[@]}"; do echo "node $i: $(rpc "${RPCS[$i]}" getblockcount)"; done

if [ "$SKIP_LOADTEST" != "1" ]; then
  echo "== load tests"
  # shellcheck disable=SC2086
  "$BIN/vein-loadtest$EXE" -rpc "$URLS" -rpcuser "$USER_" -rpcpass "$PASS_" -network "$NETWORK" -out "$REPORT_DIR" -gomaxprocs 4 $LOADTEST_ARGS
  ls -t "$REPORT_DIR"/loadtest-*.md 2>/dev/null | head -1 | sed 's/^/== report: /'
fi
