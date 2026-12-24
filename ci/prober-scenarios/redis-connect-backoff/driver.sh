#!/usr/bin/env bash
# Redis topology coverage: real connect failure, fail-fast backoff, and a
# healthy-L2 control on a second node that distinguishes L2 fill from an
# origin refetch.
set -euo pipefail
# shellcheck source=/dev/null
. "$PROBER_LIB"

HOST=127.0.0.1
PORT="$PROBER_RESOLVED_PORT"
ELOG="$PROBER_PREFIX/logs/error.log"
ORIGIN_LOG="$PROBER_PREFIX/logs/origin.log"
FAILED=0

# The second node: the same conf with its own prefix, port and cold L1.
B_PREFIX="$PROBER_PREFIX/instance-b"
B_ELOG="$B_PREFIX/logs/error.log"
B_ERR="$B_PREFIX/logs/server.err"
B_ORIGIN_LOG="$B_PREFIX/logs/origin.log"
B_PID=""

# shellcheck disable=SC2317  # invoked by the EXIT trap
reap_b() {
  local rc=$? f
  if [ -n "$B_PID" ]; then
    kill -TERM "$B_PID" 2>/dev/null || true
    for _ in $(seq 1 40); do
      kill -0 "$B_PID" 2>/dev/null || break
      sleep 0.05
    done
    kill -KILL "$B_PID" 2>/dev/null || true
    wait "$B_PID" 2>/dev/null || true
  fi
  # Give the harness's log scrape the second node's logs too.
  for f in "$B_ELOG" "$B_ERR"; do
    [ -f "$f" ] && cat "$f" >>"$PROBER_PREFIX/logs/server.err"
  done
  return "$rc"
}
trap reap_b EXIT

start_b() {
  local objs load="" up=0
  objs="$(dirname "$PROBER_SERVER_BIN")"
  if [ -n "${PROBER_MODULE:-}" ] && [ -f "$objs/$PROBER_MODULE" ]; then
    load="load_module $objs/$PROBER_MODULE;"
  fi
  mkdir -p "$B_PREFIX/logs"
  sed -e "s#@REDIS_PORT@#${CT_REDIS_PORT}#g" \
    -e "s#@DEAD_PORT@#${CT_DEAD_PORT}#g" \
    -e "s#@LOAD@#${load}#" \
    -e "s#@BUILD_OBJS@#${objs}#" \
    -e "s#@PORT@#${CT_B_PORT}#g" \
    -e "s#@PREFIX@#${B_PREFIX}#g" \
    -e "s#@PROBE@#${PROBER_PROBE:-}#" \
    "$CT_SCENARIO_DIR/server.conf.in" >"$B_PREFIX/nginx.conf"
  "$PROBER_SERVER_BIN" -p "$B_PREFIX" -c "$B_PREFIX/nginx.conf" >"$B_ERR" 2>&1 &
  B_PID=$!
  for _ in $(seq 1 200); do
    if (exec 3<>"/dev/tcp/$HOST/$CT_B_PORT") 2>/dev/null; then
      up=1
      break
    fi
    kill -0 "$B_PID" 2>/dev/null || break
    sleep 0.05
  done
  # An open port means nothing unless our own process is still there.
  if [ "$up" = 1 ] && kill -0 "$B_PID" 2>/dev/null; then
    return 0
  fi
  echo "# second node did not start: $(tr '\n' ' ' <"$B_ERR" | tail -c 400)"
  return 1
}

echo '1..5'
fail() {
  echo "not ok $1 - $2"
  FAILED=1
}
origin_hits() { [ -f "$ORIGIN_LOG" ] && wc -l <"$ORIGIN_LOG" || echo 0; }

request() {
  local uri="$1" out="$2" port="${3:-$PORT}" pid deadline
  (
    exec 3<>"/dev/tcp/$HOST/$port" || exit 1
    printf 'GET %s HTTP/1.1\r\nHost: prober\r\nConnection: close\r\n\r\n' "$uri" >&3
    cat <&3 2>/dev/null || true
  ) >"$out" 2>/dev/null &
  pid=$!
  deadline=$((SECONDS + 15))
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      kill "$pid" 2>/dev/null || true
      break
    fi
    sleep 0.05
  done
  wait "$pid" 2>/dev/null || true
  grep -q '^HTTP/1.1 200' "$out"
}

header() {
  tr -d '\r' <"$1" | awk -v n="$2" '
        BEGIN { IGNORECASE=1 }
        /^$/ { exit }
        index(tolower($0),tolower(n) ":") == 1 {
            sub(/^[^:]*:[ \t]*/, ""); print tolower($0); exit
        }'
}

redis_skips() {
  local value
  value="$(header "$1" X-Cache-Turbo-Test-L2-Backoff)"
  case "$value" in
    redis=[0-9]*,memcached=[0-9]*) ;;
    *)
      echo "bad backoff header '$value'" >&2
      return 1
      ;;
  esac
  value="${value#redis=}"
  echo "${value%%,*}"
}

if [ "${CT_REDIS_UP:-0}" = 1 ]; then
  echo "ok 1 - healthy Redis accepted connections and the dead control port stayed closed"
else
  fail 1 "healthy Redis did not start on ${CT_REDIS_PORT:-?}"
fi

A_OUT="$PROBER_PREFIX/healthy-a.out"
B_OUT="$PROBER_PREFIX/healthy-b.out"
if [ "$FAILED" -eq 0 ] && request /healthy/item "$A_OUT"; then
  STORED=0
  for _i in $(seq 1 100); do
    if redis-cli -h "$HOST" -p "$CT_REDIS_PORT" --scan --pattern 'ctbo:*' 2>/dev/null | grep -q .; then
      STORED=1
      break
    fi
    sleep 0.05
  done
  if [ "$STORED" -eq 1 ]; then
    echo "ok 2 - the first node wrote the shared key to Redis"
  else
    fail 2 "the first node returned 200 but never wrote the L2 key"
  fi
else
  fail 2 "the first node did not return 200"
fi

HITS_A="$(origin_hits)"
N_A="$(redis_skips "$A_OUT" 2>/dev/null || echo invalid)"
LOG_A="$(wc -l <"$ELOG")"
if [ "$FAILED" -eq 0 ] && start_b && request /healthy/item "$B_OUT" "$CT_B_PORT"; then
  N_B="$(redis_skips "$B_OUT" 2>/dev/null || echo invalid)"
  XC_B="$(header "$B_OUT" X-Cache)"
  if [ "$N_A" = 0 ] && [ "$N_B" = 0 ] \
    && [ "$XC_B" = hit ] && [ "$(origin_hits)" -eq "$HITS_A" ] \
    && [ ! -s "$B_ORIGIN_LOG" ] \
    && ! grep -Eqi '(connect|send|recv).*failed' \
      <<<"$(tail -n "+$((LOG_A + 1))" "$ELOG"; cat "$B_ELOG")"; then
    echo "ok 3 - healthy Redis control filled the cold L1 of a second node as an L2 HIT with no failure log or backoff skip"
  else
    fail 3 "healthy control was not an L2 HIT: X-Cache=$XC_B origin=$(origin_hits)/$HITS_A skips=$N_A/$N_B"
  fi
else
  fail 3 "the second node did not return 200"
fi

DEAD1="$PROBER_PREFIX/dead-1.out"
DEAD2="$PROBER_PREFIX/dead-2.out"
LOG_BEFORE="$(wc -l <"$ELOG")"
N1=invalid
if [ "$FAILED" -eq 0 ] && request /dead/one "$DEAD1"; then
  N1="$(redis_skips "$DEAD1" 2>/dev/null || echo invalid)"
  if [ "$N1" != invalid ] && [ "$N_A" != invalid ] && [ "$N1" = "$N_A" ] \
    && grep -Eqi '(connect|send|recv).*failed.*(refused|111)' \
      <<<"$(tail -n "+$((LOG_BEFORE + 1))" "$ELOG")"; then
    echo "ok 4 - closed Redis produced the connect-failure log and armed backoff without counting a skip"
  else
    fail 4 "first dead-peer request lacked the connect-failure oracle or moved skips ($N_A -> $N1); log: $(tail -n "+$((LOG_BEFORE + 1))" "$ELOG" | tr '\n' ' ' | tail -c 600)"
  fi
else
  fail 4 "first dead-peer request did not fall back to the origin"
fi

LOG_SECOND="$(wc -l <"$ELOG")"
if request /dead/two "$DEAD2"; then
  N2="$(redis_skips "$DEAD2" 2>/dev/null || echo invalid)"
  if [ "$N1" != invalid ] && [ "$N2" -eq $((N1 + 1)) ] \
    && ! grep -Eqi '(connect|send|recv).*failed' \
      <<<"$(tail -n "+$((LOG_SECOND + 1))" "$ELOG")"; then
    echo "ok 5 - immediate retry took one fail-fast skip with no second connect failure: redis backoff observable moved exactly once ($N1 -> $N2)"
  else
    fail 5 "retry did not take exactly one silent fail-fast skip ($N1 -> $N2)"
  fi
else
  fail 5 "second dead-peer request did not fall back to the origin: $(head -1 "$DEAD2" 2>/dev/null || echo no-response); log: $(tail -n "+$((LOG_SECOND + 1))" "$ELOG" | tr '\n' ' ' | tail -c 600)"
fi

[ "$FAILED" -eq 0 ]
