#!/usr/bin/env bash
#
# Sustained mixed cache-traffic soak for cache-turbo. CI Deep runs it under
# memcheck and, with ABORT=1, on the ASan build. The runtime suite never churns
# the shm slab. Drives a real nginx (ideally an ASAN/UBSAN build, optionally under valgrind):
# an origin server with a short max-age behind a cache_turbo edge, hit
# with varied keys and sizes for minutes so the memory-heavy paths run:
#   - L1 shm store + LRU eviction (small zone, huge key space)
#   - fresh -> stale -> revalidate (short valid + background_update => SWR)
#   - single-flight under concurrency on the same hot key
# Then asserts the worker survived cleanly: no sanitizer report, no
# valgrind error, no crash, no error-log [alert]/[emerg] — AND that the
# cache actually served from L1 (saw a HIT/STALE), so a clean run means
# the module ran, not that everything missed straight to origin.
#
# Usage:
#   ci/tools/soak.sh <nginx-binary> [duration_seconds] [concurrency]
#   USE_VALGRIND=1 ci/tools/soak.sh <nginx-binary> 600 8
#
# Build the nginx binary with the module + -fsanitize=address,undefined
# for the ASAN path, or a plain debug build for the valgrind path.
#
# --- Abort mode (ABORT=1) -------------------------------------------------
# A different workload against the same harness: client ABORTS while a request
# is parked on L2 (CT-RESUME-FINALIZE-UAF / CT-PARKED-REENTRY). 24 client
# threads mix HTTP/1 RST and FIN, HTTP/2 RST_STREAM and connection close, clean
# clients, primed and fresh keys, and a blocked-send "poke" stimulus (a
# keep-alive connection with a tiny receive window whose send blocked, then a
# parked request that is poked / reset). Origin, fake Redis (per-GET delay, so
# requests really park) and the client mix are ci/tools/soak_abort.py.
#
#   ABORT=1 MODULE=<.so> ci/tools/soak.sh <nginx-binary> [duration_seconds]
#   ABORT_PORT_BASE=28950   uses base..base+3 (edge h1, edge h2, origin, kv)
#   ABORT_KV_DELAY=0.1      per-GET reply delay of the fake Redis
#
# Fails on any [alert]/[emerg], a "count is zero" line, a sanitizer marker, a
# worker exit/signal, a nginx non-zero exit, a clean client that gets no
# complete answer, or a server-side socket still held after the clients left.
# The nginx binary must be a build with http_v2; the L1/L2 flags are ignored.
#
# --- L2 (Redis / memcached) -----------------------------------------------
# By default this soak is L1-ONLY: no cache_turbo_redis or cache_turbo_memcached
# upstream exists in the generated vhost, so the L2 drivers -- their RESP and
# memcached reply parsers, connection pooling, and every timeout and error path
# in them -- have never executed under valgrind or helgrind at all. That is a
# real coverage gap, not a config preference: those drivers are the code holding
# attacker-influenceable bytes from a shared, possibly compromised backend.
#
#   REDIS=127.0.0.1:6379     add a /l2r/ location backed by cache_turbo_redis
#   MEMCACHED=127.0.0.1:11211 add a /l2m/ location backed by cache_turbo_memcached
#
# Both are opt-in so the default invocation keeps working with no server
# running. When either is set the driver hits its location alongside the L1
# paths, and the run FAILS if that L2 tier never served a HIT -- the same
# engagement gate the L1 path has, for the same reason: a soak that silently
# missed straight through to origin proves nothing about the driver, and a
# clean valgrind log over code that never ran looks exactly like a pass.
#
#   REDIS=127.0.0.1:6379 USE_HELGRIND=1 ci/tools/soak.sh <nginx-binary> 600 8

set -euo pipefail

NGINX="${1:?usage: soak.sh <nginx-binary> [duration] [concurrency]}"
DURATION="${2:-120}"
[[ "$DURATION" =~ ^[1-9][0-9]*$ ]] || { echo "FAIL: the duration must be 1 second or more: $DURATION" >&2; exit 2; }
CONC="${3:-8}"
EDGE=18345
ORIGIN=18335
ABORT="${ABORT:-0}"
if [ "$ABORT" = "1" ]; then
    # The header promises the L2 flags are ignored: an inherited REDIS or
    # MEMCACHED must not arm the real-backend engagement gates below.
    unset REDIS MEMCACHED
    ABORT_BASE="${ABORT_PORT_BASE:-28950}"
    EDGE="$ABORT_BASE"; EDGE_H2=$((ABORT_BASE + 1))
    ORIGIN=$((ABORT_BASE + 2)); KVPORT=$((ABORT_BASE + 3))
    SOAK_ABORT_PY="$(cd "$(dirname "$0")" && pwd)/soak_abort.py"
fi
HELPER_PIDS=()

WORK="$(mktemp -d)"
cleanup() {
    for _hp in "${HELPER_PIDS[@]:-}"; do
        if [ -n "$_hp" ]; then kill "$_hp" 2>/dev/null || true; fi
    done
    # SOAK_LOG_COPY=<file>: keep the nginx error log past the WORK cleanup.
    if [ -n "${SOAK_LOG_COPY:-}" ] && [ -f "$WORK/logs/error.log" ]; then
        cp "$WORK/logs/error.log" "$SOAK_LOG_COPY" 2>/dev/null || true
    fi
    rm -rf "${WORK:?}"
}
trap cleanup EXIT
mkdir -p "$WORK/conf" "$WORK/logs" "$WORK/html"

# Mixed payload sizes so single- and multi-buffer store paths both run.
head -c 200    /dev/urandom | base64 > "$WORK/html/tiny"
head -c 200000 /dev/urandom | base64 > "$WORK/html/medium"
head -c 4000000 /dev/urandom | base64 > "$WORK/html/large"

# Small zone + short valid + background_update so eviction and the
# stale-while-revalidate cycle both fire many times over the soak.
# When the module was built as a dynamic .so (ci-build.sh debug/nginx modes),
# point MODULE=<path/to/ngx_http_cache_turbo_module.so> and it is load_module'd.
# A statically linked build (asan mode) leaves MODULE empty — nothing to load.
LOAD_MODULE=""
if [ -n "${MODULE:-}" ]; then
    LOAD_MODULE="load_module ${MODULE};"
fi

# Valgrind slows the worker ~30x, so request arrival outpaces service rate
# and SWR background-refresh upstream connections pile up far beyond what a
# native run needs. 256 worker_connections trips "not enough" alerts (which
# the log gate treats as failure). Raise the soft fd limit to the hard cap
# (worker_rlimit_nofile needs privileges the runner lacks) and give nginx
# most of it, capped at 8192.
# L2 tiers, opt-in (see the header). Each contributes an extra location to the
# edge server and an extra path to the worker's rotation. The zone is shared
# with L1 on purpose: promotion from L2 into L1 is itself a code path, and it
# only runs when both tiers are live on the same zone.
# ⚠ Each L2 tier gets its OWN zone and its own admin endpoint. The engagement
# gate below reads cache_turbo_l2_hits_total, which is a ZONE-GLOBAL counter --
# sharing one zone would make redis's hits indistinguishable from memcached's,
# and a dead tier would hide behind the live one. Separate zones make the
# counter attributable, which is the whole point of measuring it.
# ⚠ A missing probe tool must ABORT, never return an empty count. Falling back
# to "0 stores" would look identical to a dead backend, and any fallback that
# returned SUCCESS would make the gate advisory -- passing every run on a
# machine without the tool, which is exactly how a check ends up guarding
# nothing. Checked here, before the soak burns its full duration, so the message
# arrives while it can still be acted on.
if [ -n "${REDIS:-}" ] && ! command -v redis-cli >/dev/null 2>&1; then
    echo "soak: REDIS is set but redis-cli is not installed — the L2 engagement" >&2
    echo "      gate cannot verify the driver ran. Install it or unset REDIS." >&2
    exit 1
fi
if [ -n "${MEMCACHED:-}" ] && ! command -v nc >/dev/null 2>&1; then
    echo "soak: MEMCACHED is set but nc is not installed — the L2 engagement" >&2
    echo "      gate cannot verify the driver ran. Install it or unset MEMCACHED." >&2
    exit 1
fi

L2_ZONES=""
L2_LOCATIONS=""
L2_PATHS=""
if [ -n "${REDIS:-}" ]; then
    L2_ZONES="$L2_ZONES
    cache_turbo_zone name=ctr 16m;"
    L2_LOCATIONS="$L2_LOCATIONS
        location /l2r/ {
            cache_turbo             ctr;
            cache_turbo_key         \"\$uri?\$arg_k\";
            cache_turbo_valid       2s;
            cache_turbo_redis       ${REDIS};
            proxy_pass http://127.0.0.1:$ORIGIN/;
        }
        location /_ctr { cache_turbo_admin ctr; }
"
    L2_PATHS="$L2_PATHS /l2r/tiny /l2r/medium"
fi
if [ -n "${MEMCACHED:-}" ]; then
    L2_ZONES="$L2_ZONES
    cache_turbo_zone name=ctm 16m;"
    L2_LOCATIONS="$L2_LOCATIONS
        location /l2m/ {
            cache_turbo             ctm;
            cache_turbo_key         \"\$uri?\$arg_k\";
            cache_turbo_valid       2s;
            cache_turbo_memcached   ${MEMCACHED};
            proxy_pass http://127.0.0.1:$ORIGIN/;
        }
        location /_ctm { cache_turbo_admin ctm; }
"
    L2_PATHS="$L2_PATHS /l2m/tiny /l2m/medium"
fi

ulimit -n "$(ulimit -Hn)" 2>/dev/null || true
NOFILE=$(ulimit -n)
WORKER_CONNS=$(( NOFILE > 17000 ? 8192 : NOFILE / 2 - 64 ))
[ "$WORKER_CONNS" -ge 256 ] || WORKER_CONNS=256

cat > "$WORK/conf/nginx.conf" <<EOF
daemon off;
${LOAD_MODULE}
master_process on;
worker_processes 2;
error_log $WORK/logs/error.log info;
pid $WORK/logs/nginx.pid;
events { worker_connections $WORKER_CONNS; }
http {
    access_log off;

    cache_turbo_zone name=ct 16m;${L2_ZONES}

    # Origin: short freshness window so the edge keeps revalidating.
    server {
        listen 127.0.0.1:$ORIGIN;
        root $WORK/html;
        default_type text/plain;
        location / { add_header Cache-Control "max-age=2"; }
    }

    # Edge: cache-turbo in front of the origin.
    server {
        listen 127.0.0.1:$EDGE;
        location / {
            cache_turbo             ct;
            cache_turbo_key         "\$uri?\$arg_k";
            cache_turbo_valid       2s;
            cache_turbo_background_update on;
            # The module emits its own "X-Cache: HIT|STALE" header on an
            # L1 serve; the soak driver reads that to confirm engagement.
            proxy_pass http://127.0.0.1:$ORIGIN;
        }
${L2_LOCATIONS}    }
}
EOF

if [ "$ABORT" = "1" ]; then
    # Replaces the L1/L2 config above. One worker, as the reproducers ran: the
    # parked request and the abort that hits it must land on the same process.
    # /_ab_big is a sparse file larger than the largest send buffer, so a
    # client with a tiny window blocks nginx's send (write event goes active).
    _wm="$(awk '{print $3}' /proc/sys/net/ipv4/tcp_wmem 2>/dev/null || true)"
    truncate -s $(( ${_wm:-4194304} + (1 << 20) )) "$WORK/html/ab_big"
    cat > "$WORK/conf/nginx.conf" <<EOF
daemon off;
${LOAD_MODULE}
${ZSTD_LOAD:-}
master_process on;
worker_processes 1;
error_log $WORK/logs/error.log info;
pid $WORK/logs/nginx.pid;
events { worker_connections 4096; }
http {
    access_log off;
    proxy_buffers 4 8k; proxy_buffer_size 8k; proxy_max_temp_file_size 1m;
    keepalive_timeout 5s;
    cache_turbo_zone name=ct 16m;
    server {
        listen 127.0.0.1:$EDGE;
        listen 127.0.0.1:$EDGE_H2;
        http2 on;
        location = /_ab_big { alias $WORK/html/ab_big; }
        location = /_ct { cache_turbo_admin ct; }
        location / {
            cache_turbo        ct;
            cache_turbo_key    "\$uri";
            cache_turbo_valid  60s;
            cache_turbo_redis  127.0.0.1:$KVPORT timeout=2s;
            proxy_pass http://127.0.0.1:$ORIGIN;
        }
    }
}
EOF
    python3 -I "$SOAK_ABORT_PY" origin "$ORIGIN" & HELPER_PIDS+=($!)
    python3 -I "$SOAK_ABORT_PY" kv "$KVPORT" "${ABORT_KV_DELAY:-0.1}" & HELPER_PIDS+=($!)
    sleep 0.5
fi

ASAN_OPTIONS="${ASAN_OPTIONS:-}:detect_leaks=1:abort_on_error=1:exitcode=42:log_path=$WORK/logs/asan"
export ASAN_OPTIONS
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-}:print_stacktrace=1:halt_on_error=1"

RUN=("$NGINX" -p "$WORK" -c "$WORK/conf/nginx.conf")
SUPP="$(cd "$(dirname "$0")" && pwd)/valgrind.supp"
if [ "${USE_VALGRIND:-0}" = "1" ]; then
    VG=(valgrind --error-exitcode=99 --leak-check=full
        --errors-for-leak-kinds=definite
        --gen-suppressions=all --log-file="$WORK/logs/valgrind.%p")
    [ -f "$SUPP" ] && VG+=(--suppressions="$SUPP")
    RUN=("${VG[@]}" "${RUN[@]}")
elif [ "${USE_HELGRIND:-0}" = "1" ]; then
    # Data-race / lock-order checking under helgrind (shm locks + shared state).
    # error-exitcode=99 so a detected race fails the job, not just log grep.
    #
    # No workflow uses USE_HELGRIND, on purpose. This
    # module has zero threads in src/ -- all shared state is cross-PROCESS
    # POSIX shm under ngx_shmtx (atomic-CAS), never a pthread_mutex -- and
    # helgrind's happens-before engine only models pthread sync primitives
    # within one process, so it structurally cannot see this module's race
    # class (green here was vacuous; TSan is equally blind for the same
    # reason). Kept as a manual/dispatch entry point only -- do not re-wire a
    # CI job to this branch without a different tool that can actually reach
    # cross-process shm races. The real oracle for that race class is
    # ci/prober-scenarios/shm-coherence-varidx (`at_rest varidx_inflight == 0`).
    VG=(valgrind --tool=helgrind --error-exitcode=99
        --gen-suppressions=all --log-file="$WORK/logs/helgrind.%p")
    [ -f "$SUPP" ] && VG+=(--suppressions="$SUPP")
    RUN=("${VG[@]}" "${RUN[@]}")
fi

"${RUN[@]}" &
NGINX_PID=$!

for _ in $(seq 1 100); do
    # Fail fast when nginx died at startup (bad config/module/binary) instead
    # of letting the clients print dozens of "Connection refused" lines.
    if ! kill -0 "$NGINX_PID" 2>/dev/null; then
        wait "$NGINX_PID" 2>/dev/null && _rc=0 || _rc=$?
        echo "FAIL: nginx exited at startup (rc=$_rc) before accepting connections" >&2
        tail -20 "$WORK/logs/error.log" >&2 2>/dev/null || true
        exit 1
    fi
    if [ "$ABORT" = "1" ]; then
        # No /tiny in abort mode: wait for the edge port to accept.
        (exec 3<>"/dev/tcp/127.0.0.1/$EDGE") 2>/dev/null && break
    else
        curl -fsS -o /dev/null "http://127.0.0.1:$EDGE/tiny?k=warm" 2>/dev/null && break
    fi
    sleep 0.1
done

[ "$ABORT" = "1" ] && echo "soak: abort mode, ${DURATION}s, 24 client threads"
echo "soak: ${DURATION}s, concurrency ${CONC}$( [ "${USE_VALGRIND:-0}" = 1 ] && echo ' (valgrind)'; [ "${USE_HELGRIND:-0}" = 1 ] && echo ' (helgrind)')"
END=$(( $(date +%s) + DURATION ))
saw_hit="$WORK/logs/saw_hit"

worker() {
    # shellcheck disable=SC2206  # deliberate word-split: L2_PATHS is a list
    local paths=(/tiny /medium /large $L2_PATHS)
    local i=0
    # The time is checked after a request: in whole seconds a soak of 1 s can be
    # over before the first one.
    while :; do
        # 70%: small hot key set (HIT/STALE/SWR + single-flight).
        # 30%: huge key space (MISS + LRU eviction).
        if [ $((RANDOM % 10)) -lt 7 ]; then
            k=$((RANDOM % 30))
        else
            k=$((RANDOM % 100000))
        fi
        p=${paths[$((RANDOM % ${#paths[@]}))]}
        # L2 locations get a SMALL key space regardless of the draw above. The
        # 100k spread is there to churn the L1 slab, but against an L2 tier it
        # means almost every lookup is for a key nothing ever stored: the
        # driver's read path runs, yet the L2-hit path (fetch, parse a stored
        # blob, promote it back into L1) never does. A shared 64-key space is
        # what makes the reply parser actually parse a reply.
        case "$p" in /l2r/*|/l2m/*) k=$((RANDOM % 64)) ;; esac
        i=$((i + 1))
        # Read only the response headers; a transient request failure
        # under heavy ASAN load is not a module bug, so do not gate on it.
        # The real signals are the sanitizer/valgrind/crash checks below
        # plus "did the cache ever serve from L1" (X-Cache HIT/STALE).
        xc=$(curl -fsS -D - -o /dev/null \
             "http://127.0.0.1:$EDGE$p?k=$k" 2>/dev/null \
             | grep -i '^X-Cache:' | tr -d '\r' | awk '{print $2}' || true)
        case "$xc" in HIT|STALE) : > "$saw_hit";; esac
        [ "$(date +%s)" -lt "$END" ] || break
    done
}

stress_rc=0
if [ "$ABORT" = "1" ]; then
    python3 -I "$SOAK_ABORT_PY" stress "$EDGE" "$EDGE_H2" "$DURATION" "$KVPORT" \
        || stress_rc=$?
else
    pids=()
    for w in $(seq 1 "$CONC"); do worker "$w" & pids+=($!); done
    for pid in "${pids[@]}"; do wait "$pid" || true; done
fi
# Abort mode engagement, read before shutdown: requests must really have gone to
# L2 (every L2 lookup is a park). l2_hits + l2_misses counts attempts, which is
# exactly the question here (the L2 gate further down needs STORED keys instead).
# This total includes the priming requests, so it only proves L2 is wired; the
# client mix itself fails unless the count rose during the worker phase.
ABORT_L2_LOOKUPS=0
if [ "$ABORT" = "1" ]; then
    ABORT_L2_LOOKUPS="$(curl -fsS "http://127.0.0.1:$EDGE/_ct?format=prometheus" 2>/dev/null \
        | awk '/^cache_turbo_l2_(hits|misses)_total/ {n += $NF} END {print n + 0}' || true)"
fi

# --- L2 engagement, measured BEFORE shutdown ------------------------------
# Engagement is measured at the BACKEND: did the server actually receive writes
# from the module? That is the one signal which is both unambiguous (a dead port
# cannot report stores) and not timing-dependent. A store proves the driver
# connected, serialised a blob and spoke the protocol end to end -- exactly the
# code valgrind and helgrind need to have executed.
#
# Three module-side signals were tried first. All three were WRONG here, each
# observed rather than reasoned about:
#
#   - X-Cache: HIT on the L2 location. Says only that the LOCATION served from
#     cache, which an L1 hit satisfies -- a dead /l2m/ still fills L1 from
#     origin and answers HIT forever. Passed a soak on a closed port.
#   - l2_hits + l2_misses. l2_misses counts ATTEMPTS, failed connects included:
#     a dead memcached port scored 202 "lookups". Also passed.
#   - l2_hits alone. Correctly failed the dead port, but ALSO failed a healthy
#     memcached: L1 satisfies almost everything first, so an L1 miss rarely
#     reaches L2 while the entry is still stored. Live memcached measured
#     l2_hits=0 with cmd_set=846 and get_hits=4 -- the driver was plainly
#     working. Gating on it is a flake waiting to happen, not a stricter test.
l2_stored_redis() {
    redis-cli -h "${1%%:*}" -p "${1##*:}" dbsize 2>/dev/null \
        | tr -dc '0-9' | head -n1
}
# ⚠ The `quit` is load-bearing. memcached holds the connection open after
# `stats`, so a bare `printf 'stats' | nc` blocks until the outer timeout --
# a probe that appears to hang the whole soak rather than answering it.
l2_stored_memcached() {
    printf 'stats\r\nquit\r\n' \
        | timeout 5 nc "${1%%:*}" "${1##*:}" 2>/dev/null \
        | sed -n 's/^STAT cmd_set \([0-9]*\).*/\1/p' | head -n1
}
# ⚠ `|| true` on both, and the whole thing OUTSIDE any && chain. These run under
# `set -e`, and a probe against a DEAD backend exits non-zero with empty output
# -- exactly the case the gate exists to catch. Without the guard the script
# died right here: no FAIL message, no sanitizer/leak checks, no engagement
# assertions, just a bare exit 1 that reads like a crash rather than a verdict.
# A dead backend must reach the gate below and be REPORTED, not abort the run.
L2R_HITS=""
L2M_HITS=""
if [ -n "${REDIS:-}" ]; then
    L2R_HITS="$(l2_stored_redis "$REDIS" || true)"
fi
if [ -n "${MEMCACHED:-}" ]; then
    L2M_HITS="$(l2_stored_memcached "$MEMCACHED" || true)"
fi

# Clean shutdown so all pool/shm cleanups run.
kill -QUIT "$NGINX_PID" 2>/dev/null || true
# ⚠ `|| true` is load-bearing. Under `set -e` a bare `wait "$PID"` ABORTS the
# script when the child exits non-zero -- and valgrind exits 99
# (--error-exitcode) exactly when it has found something. Without the guard the
# soak died right here on every real finding: no FAIL message, no leak stacks,
# no engagement assertions, just a bare non-zero exit that reads like a crash
# rather than a verdict. The failing case must reach the gates below and be
# REPORTED. (Same trap the L2 probes above are guarded against; observed
# 2026-08-24 as an unexplained rc=99 with completely empty output.)
wait "$NGINX_PID" 2>/dev/null && rc=0 || rc=$?

# ⚠ `wait` above returns when the process we backgrounded exits -- under
# valgrind that is the tool instance tracing nginx's MASTER. Each forked worker
# is traced by its OWN valgrind, which writes its --log-file=%p report when that
# WORKER exits, and that can happen after the wait returns. The log FILE is
# created early (it carries the header), so an `ls`-based check finds a file
# that does not hold the findings yet: the greps below would then read a
# half-written log and report a clean soak over real errors.
#
# Verified 2026-08-24: a child outliving its parent under `--log-file=%p` has
# its "definitely lost" record appear only AFTER `wait` returned, in a file that
# already existed. So drain the tool processes before reading anything.
#
# Bounded so a wedged valgrind cannot hang the soak forever; if the drain times
# out we say so and let the greps run on what exists rather than exiting clean.
if [ "${USE_VALGRIND:-0}" = "1" ] || [ "${USE_HELGRIND:-0}" = "1" ]; then
    # The running process is the TOOL binary (memcheck-amd64-linux /
    # helgrind-amd64-linux), never "valgrind" -- pgrep -x on "valgrind" matches
    # nothing and the drain would silently no-op. Only the tool prefix is
    # matched so the arch suffix is not hardcoded.
    #
    # ⚠ Do NOT scope this by process group. With job control the backgrounded
    # valgrind lands in its OWN pgid, so a pgid-scoped pgrep matches nothing,
    # returns 0 immediately and restores the very race this drains (observed
    # 2026-08-24: the soak printed "✓ clean" while two worker logs held
    # `ERROR SUMMARY: 1 errors`).
    # ⚠ Do NOT switch to `pgrep -f` either: it matches this script's own wrapper
    # shell, so the count never reaches 0.
    #
    # Scope by the tool processes' session instead: every valgrind we spawned is
    # in our session, and a parallel soak run from a different shell is not.
    _vg_sid="$(ps -o sess= -p $$ 2>/dev/null | tr -d ' ')"
    _vg_deadline=$(( $(date +%s) + 60 ))
    while :; do
        # `|| true` is load-bearing: pgrep exits 1 when nothing matches, which
        # under `set -euo pipefail` is the DRAIN-COMPLETE case and would
        # otherwise kill the script before any gate below runs.
        _vg_left="$( { pgrep -s "${_vg_sid:-0}" '^(memcheck|helgrind|drd)-' || true; } 2>/dev/null | wc -l)"
        [ "$_vg_left" -eq 0 ] && break
        [ "$(date +%s)" -ge "$_vg_deadline" ] && {
            echo "WARN: valgrind still running after 60s drain;" \
                 "log-based checks below may be incomplete"
            break
        }
        sleep 0.5
    done
fi

problems=0
if ls "$WORK"/logs/asan* >/dev/null 2>&1; then
    echo "FAIL: ASAN/UBSAN report:"; cat "$WORK"/logs/asan*; problems=1
fi
# ⚠ Collect the logs that EXIST into an array first. Passing both
# `valgrind.*` and `helgrind.*` to grep directly is a silent-pass bug: only one
# of the two ever exists (memcheck writes valgrind.*, helgrind writes
# helgrind.*), and grep exits 2 on the unmatched glob EVEN WHEN THE PATTERN
# MATCHED in the other file. `if grep -q ...` then reads that 2 as false and the
# gate passes over real errors. Verified 2026-08-24: two worker logs holding
# `ERROR SUMMARY: 1 errors` while the soak printed "✓ soak clean".
# The `for` loop below was always correct -- it guards each path with `[ -f ]`.
# ⚠ if/fi, not `[ -f ] && ...`: a trailing test that fails is the loop body's
# exit status, and under `set -e` an unmatched glob (the normal case -- only one
# tool's logs exist) would abort the script right here, before any gate runs.
_vglogs=()
for _f in "$WORK"/logs/valgrind.* "$WORK"/logs/helgrind.*; do
    if [ -f "$_f" ]; then
        _vglogs+=("$_f")
    fi
done
if [ "${USE_VALGRIND:-0}" = "1" ] || [ "${USE_HELGRIND:-0}" = "1" ]; then
    # A log without a summary is one of a tool that died: it found nothing because it
    # never finished.
    if [ "${#_vglogs[@]}" -eq 0 ]; then
        echo "FAIL: valgrind wrote no log"; problems=1
    fi
    for _vglog in ${_vglogs[@]+"${_vglogs[@]}"}; do
        grep -q 'ERROR SUMMARY: ' "$_vglog" && continue
        echo "FAIL: no ERROR SUMMARY in $_vglog:"; tail -n 20 "$_vglog"; problems=1
    done
fi
if [ "${#_vglogs[@]}" -gt 0 ]; then
    if grep -qE 'ERROR SUMMARY: [1-9]|definitely lost: [1-9]' \
            "${_vglogs[@]}" 2>/dev/null; then
        echo "FAIL: valgrind/helgrind errors:"
        grep -E 'ERROR SUMMARY|definitely lost' \
            "${_vglogs[@]}" 2>/dev/null
        # Dump every log holding errors in full: the WORK dir is wiped on
        # exit, so this is the only place the stacks (and the exact
        # suppression blocks from --gen-suppressions=all) survive, e.g.
        # in a CI job log.
        for _vglog in "${_vglogs[@]}"; do
            grep -qE 'ERROR SUMMARY: [1-9]|definitely lost: [1-9]' "$_vglog" || continue
            echo "---- $_vglog ----"
            cat "$_vglog"
        done
        problems=1
    fi
fi
# Any alert/emerg fails — EXCEPT benign shutdown-race noise nginx logs when it
# is QUIT while connections are still in flight under load:
#   - "shared memory zone ... was locked by <pid>" (worker held a zone mutex)
#   - "open socket #N left in connection M" + the trailing "aborting" (nginx
#     force-exits with sockets still open)
# These are shutdown artifacts, not runtime memory bugs — ASAN/valgrind below
# catch real corruption — and are flaky, so they must not turn the soak red.
if grep -anE '\[alert\]|\[emerg\]' "$WORK/logs/error.log" 2>/dev/null \
        | grep -vE 'shared memory zone .* was locked by|open socket #[0-9]+ left in connection|\[alert\][^:]*: aborting'; then
    echo "FAIL: alert/emerg in error.log"; problems=1
fi
if [ "$rc" -ne 0 ] && [ "$rc" -ne 130 ]; then
    echo "FAIL: nginx exited $rc"; tail -40 "$WORK/logs/error.log" || true
    problems=1
fi
if [ "$ABORT" = "1" ]; then
    if [ "$stress_rc" -ne 0 ]; then
        echo "FAIL: abort client mix reported failures (rc=$stress_rc)"; problems=1
    fi
    if [ "${ABORT_L2_LOOKUPS:-0}" -le 0 ] 2>/dev/null; then
        echo "FAIL: no L2 lookups recorded -- no request ever parked, the abort mix proves nothing"
        problems=1
    fi
    # grep -m, not `grep | head`: under pipefail head's early close can SIGPIPE
    # grep and turn a match into a false "no match".
    if grep -m 5 -anE 'count is zero' "$WORK/logs/error.log" 2>/dev/null; then
        echo "FAIL: 'count is zero' in error.log"; problems=1
    fi
    if grep -m 5 -anE 'exited on signal|exited with fatal code|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|SUMMARY: .*Sanitizer|core dumped' \
            "$WORK/logs/error.log" 2>/dev/null; then
        echo "FAIL: worker exit/signal or sanitizer marker in error.log"; problems=1
    fi
elif [ ! -f "$saw_hit" ]; then
    echo "FAIL: never saw an L1 HIT/STALE — cache path did not engage, soak is not exercising the module"
    problems=1
fi
# Same gate per L2 tier: an opted-in tier that never served from L2 is a soak
# that did not exercise its driver, and must not report clean.
if [ -n "${REDIS:-}" ] && [ "${L2R_HITS:-0}" -eq 0 ] 2>/dev/null; then
    echo "FAIL: REDIS was set but ${REDIS} holds no keys — the Redis driver"
    echo "      never stored anything, so a clean valgrind/helgrind log over it"
    echo "      proves nothing. Check the server is up and reachable."
    problems=1
fi
if [ -n "${MEMCACHED:-}" ] && [ "${L2M_HITS:-0}" -eq 0 ] 2>/dev/null; then
    echo "FAIL: MEMCACHED was set but ${MEMCACHED} reports cmd_set 0 — the"
    echo "      memcached driver never stored anything, so a clean valgrind/"
    echo "      helgrind log over it proves nothing. Check it is up."
    problems=1
fi

[ "$problems" -ne 0 ] && exit 1
_tiers="L1"
[ -n "${REDIS:-}" ]     && _tiers="$_tiers+redis(${L2R_HITS} keys)"
[ -n "${MEMCACHED:-}" ] && _tiers="$_tiers+memcached(${L2M_HITS} sets)"
if [ "$ABORT" = "1" ]; then
    echo "✓ abort soak clean: ${DURATION}s, ${ABORT_L2_LOOKUPS} L2 lookups (parks), no alert/count-zero/sanitizer/worker exit/held socket"
    exit 0
fi
echo "✓ soak clean: ${DURATION}s @ ${CONC} concurrent — ${_tiers}, store+evict+SWR exercised, no sanitizer/leak/crash"
