#!/usr/bin/env bash
# launch-anchor.sh: make block 1 of Veinium as soon as it can exist.
#
# Block 1 must carry the header of a Bitcoin block stamped at or after the launch time (SPEC §6). This script
# watches Bitcoin for such a block and then calls `veinium-cli launchblock <header> <address>` until block 1 is in
# the chain. Anyone may run it; the first valid block 1 to reach the network wins. The node checks the header, so
# the Bitcoin source does not have to be trusted.
#
# Settings (environment):
#   ADDRESS      VNM address that receives block 1's reward (required)
#   VNM_CLI      command that reaches the Veinium node, default "veinium-cli"
#                (it may be remote: VNM_CLI='ssh user@host /opt/veinium/veinium-cli')
#   BTC_CLI      command that reaches a Bitcoin node, e.g. 'bitcoin-cli -rpcport=8332'. When empty, headers are
#                read from a public explorer instead (BTC_API).
#   BTC_API      Esplora-style API base, default https://mempool.space/api (used only without BTC_CLI)
#   LAUNCH_TIME  unix time of the launch, default 1798909200 (2027-01-02 17:00:00 UTC)
#   DRY_RUN      1: do everything except calling launchblock (prints the command it would run)
#   LOG          log file, default ./launch-anchor.log
#   POLL         seconds between two looks at Bitcoin, default 2
#   CALL_TIMEOUT seconds after which one call to BTC_CLI or VNM_CLI is abandoned and retried, default 20
#                (a call that never returns would otherwise stall the script without a word)
#   HEARTBEAT    seconds between two "still waiting" log lines, default 60
set -u
LAUNCH_TIME=${LAUNCH_TIME:-1798909200}
VNM_CLI=${VNM_CLI:-veinium-cli}
BTC_CLI=${BTC_CLI:-}
BTC_API=${BTC_API:-https://mempool.space/api}
DRY_RUN=${DRY_RUN:-0}
LOG=${LOG:-./launch-anchor.log}
POLL=${POLL:-2}
CALL_TIMEOUT=${CALL_TIMEOUT:-20}
HEARTBEAT=${HEARTBEAT:-60}
ADDRESS=${ADDRESS:-}
[ -n "$ADDRESS" ] || { echo "set ADDRESS to the VNM address that receives block 1" >&2; exit 2; }

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$LOG"; }

# bounded: runs a command with no input and gives up after CALL_TIMEOUT seconds (status 124, or 137 when the
# command had to be killed). Without the `timeout` tool the command runs unbounded, and the start line says so.
if command -v timeout >/dev/null 2>&1; then
  bounded() { timeout -k 5 "$CALL_TIMEOUT" "$@" </dev/null; }
  BOUNDED="each call abandoned after ${CALL_TIMEOUT}s"
else
  bounded() { "$@" </dev/null; }
  BOUNDED="no timeout tool: calls are NOT time-limited"
fi

tip_hash() {
  if [ -n "$BTC_CLI" ]; then bounded $BTC_CLI getbestblockhash 2>/dev/null
  else curl -fsS -m 10 "$BTC_API/blocks/tip/hash" 2>/dev/null; fi
}
header_hex() { # $1 = block hash
  if [ -n "$BTC_CLI" ]; then bounded $BTC_CLI getblockheader "$1" false 2>/dev/null
  else curl -fsS -m 10 "$BTC_API/block/$1/header" 2>/dev/null; fi
}
valid_hex() { case "$1" in *[!0-9a-fA-F]*|'') return 1;; esac; [ "${#1}" -eq "$2" ]; }
rev_bytes() { # reverse the byte order of a hex string
  local s=$1 out=''
  while [ -n "$s" ]; do out="${s:0:2}$out"; s=${s:2}; done
  printf '%s' "$out"
}
header_time() { printf '%d' "0x$(rev_bytes "${1:136:8}")"; }
header_prev() { rev_bytes "${1:8:64}"; }

# find_anchor: prints the header of a block stamped at or after LAUNCH_TIME, looking at the tip and up to 12
# blocks behind it (Bitcoin timestamps are not strictly increasing). Returns 1 when there is none yet.
find_anchor() {
  local h hdr t i
  h=$(tip_hash | tr -d '\r\n "')
  valid_hex "$h" 64 || { SOURCE_OK=0; return 1; }
  SOURCE_OK=1; LAST_OK=$(date +%s)
  [ "$h" = "$CHECKED_TIP" ] && return 1 # nothing new since the last look
  CHECKED_TIP=$h
  for i in 1 2 3 4 5 6 7 8 9 10 11 12 13; do
    hdr=$(header_hex "$h" | tr -d '\r\n "')
    valid_hex "$hdr" 160 || { CHECKED_TIP=''; SOURCE_OK=0; return 1; }
    t=$(header_time "$hdr")
    if [ "$t" -ge "$LAUNCH_TIME" ]; then
      ANCHOR=$hdr; ANCHOR_HASH=$h; ANCHOR_TIME=$t; return 0
    fi
    [ "$i" -eq 1 ] && TIP_SEEN="$h time $t"
    h=$(header_prev "$hdr")
  done
  return 1
}

log "start: launch time $LAUNCH_TIME ($(date -u -d "@$LAUNCH_TIME" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)), bitcoin source: ${BTC_CLI:-$BTC_API}, dry run: $DRY_RUN, $BOUNDED"
ANCHOR=''; TIP_SEEN=''; last=''; CHECKED_TIP=''; SOURCE_OK=1; was_ok=1; LAST_OK=''; beat=$(date +%s)
while :; do
  if find_anchor; then
    log "Bitcoin block $ANCHOR_HASH is stamped $ANCHOR_TIME, at or after the launch time"
    break
  fi
  now=$(date +%s)
  if [ "$SOURCE_OK" != "$was_ok" ]; then
    if [ "$SOURCE_OK" = 0 ]; then log "the Bitcoin source did not answer (or timed out), retrying every ${POLL}s"
    else log "the Bitcoin source answers again"; fi
    was_ok=$SOURCE_OK
  fi
  [ "$TIP_SEEN" != "$last" ] && { log "waiting: Bitcoin tip ${TIP_SEEN:-unreachable}, launch time $LAUNCH_TIME"; last=$TIP_SEEN; beat=$now; }
  if [ $((now - beat)) -ge "$HEARTBEAT" ]; then
    if [ "$now" -lt "$LAUNCH_TIME" ]; then left="launch time in $((LAUNCH_TIME - now))s"; else left="launch time passed $((now - LAUNCH_TIME))s ago"; fi
    if [ -n "$LAST_OK" ]; then ans="last answer from the Bitcoin source $((now - LAST_OK))s ago"; else ans="no answer from the Bitcoin source since the start"; fi
    log "still waiting: Bitcoin tip ${TIP_SEEN:-unreachable}, $ans, $left"
    beat=$now
  fi
  sleep "$POLL"
done

if [ "$DRY_RUN" = 1 ]; then
  log "dry run, not sent: $VNM_CLI launchblock $ANCHOR $ADDRESS"
  exit 0
fi

n=0
while :; do
  n=$((n + 1))
  out=$(bounded $VNM_CLI launchblock "$ANCHOR" "$ADDRESS" 2>&1); rc=$?
  out=$(printf '%s' "$out" | tr '\r\n' '  ')
  if [ $rc -eq 0 ]; then
    log "block 1 made: $out"
    exit 0
  fi
  [ $rc -eq 124 ] || [ $rc -eq 137 ] && out="no answer from the node within ${CALL_TIMEOUT}s"
  case "$out" in
    *"already started"*) log "block 1 is already in the chain (made by another node): done"; exit 0 ;;
    *"mining has not started"*) [ $((n % 10)) -eq 1 ] && log "the node's clock has not reached the launch time yet, retrying every second" ;;
    *) log "launchblock failed (try $n): $out" ;;
  esac
  sleep 1
  # a Bitcoin reorganisation could drop the block: look again from time to time
  if [ $((n % 30)) -eq 0 ]; then CHECKED_TIP=''; find_anchor && log "anchor now $ANCHOR_HASH (time $ANCHOR_TIME)"; fi
done
