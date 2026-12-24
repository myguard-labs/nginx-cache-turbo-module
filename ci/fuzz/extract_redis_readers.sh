#!/usr/bin/env bash
#
# Slice the verbatim bodies of the two Redis reply readers that parse straight
# out of the op's fixed recv[] scratch (not through op->rbuf) from the shipped
# ../src/ngx_http_cache_turbo_redis.c into generated_redis_readers.inc:
#
#   ngx_http_cache_turbo_redis_read_preamble() - AUTH/SELECT one-line replies
#   ngx_http_cache_turbo_redis_read_lock()     - SET NX PX lock reply
#   ngx_http_cache_turbo_redis_read_drain()    - fire-and-forget replies
#
# All are event handlers (`static void`, an ngx_event_t argument). The fuzz
# target compiles them against ngx_shim_redis_readers.h, whose connection
# recv() hands the reply over in the chunks the fuzzer chose, so the handlers'
# own accumulate-and-rescan loop is what gets fuzzed. read_lock() and
# read_drain() call ngx_http_cache_turbo_redis_frame(), which
# extract_parser.sh slices into generated_parser.inc; include that file first.
#
# Called by extract_parser.sh (the registry slicer for fuzz_resp_parser), so
# every build of that target regenerates both files. Fails closed: a renamed or
# reshaped reader, or a recv[] scratch size that no longer matches the shim,
# stops the build naming what is missing rather than fuzzing nothing.

set -euo pipefail

FUZZ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${FUZZ_REDIS_READERS_SRC:-$FUZZ_DIR/../../src/ngx_http_cache_turbo_redis.c}"
SHIM="$FUZZ_DIR/ngx_shim.h"
OUT="${FUZZ_REDIS_READERS_OUT:-$FUZZ_DIR/generated_redis_readers.inc}"
# shellcheck source=ci/fuzz/atomic_out.sh
. "$FUZZ_DIR/atomic_out.sh"

# Fail closed: every failure path below drops any .inc from an earlier run so
# none (missing source, recv[] drift, bad slice) leaves a stale slice. A
# successful run replaces it atomically instead of removing it up front, so a
# concurrent reader never sees a missing or partial include.
if [ ! -f "$SRC" ]; then
    echo "✗ cannot find $SRC" >&2
    rm -f "$OUT"
    exit 1
fi

# --- guard: the recv[] scratch size. Both readers bound their accumulation by
# sizeof(op->recv); a drift would fuzz a different cap than production.
recv_decl() {
    grep -E '^[[:space:]]+u_char[[:space:]]+recv\[[0-9]+\];' "$1" \
        | sed -n '1p' | sed -E 's/.*recv\[([0-9]+)\].*/\1/'
}
if ! got=$(recv_decl "$SRC") || [ -z "$got" ]; then
    echo "✗ op->recv[] scratch not found in $SRC (update extract_redis_readers.sh)" >&2
    rm -f "$OUT"
    exit 1
fi
if ! shim=$(recv_decl "$SHIM") || [ -z "$shim" ]; then
    echo "✗ op->recv[] scratch not found in shim $SHIM (update ci/fuzz/ngx_shim.h)" >&2
    rm -f "$OUT"
    exit 1
fi
if [ "$got" != "$shim" ]; then
    echo "✗ op->recv[] drifted: source=$got shim=$shim" >&2
    echo "  update ci/fuzz/ngx_shim.h to match src/ngx_http_cache_turbo_redis.c" >&2
    rm -f "$OUT"
    exit 1
fi

# --- guard: the L2 failure-reason enum, the first-wins setter macro and the op
# `reason:3` field the sliced readers tag. The shim mirrors them verbatim from
# src/ngx_http_cache_turbo_internal.h; any drift (a renumbered reason, a new
# one, a changed first-wins rule) would fuzz a different classification than
# production ships.
l2_reason_text() {
    awk '
        /^enum \{$/ { buf = $0 ORS; inblk = 1; next }
        inblk { buf = buf $0 ORS
                if ($0 == "};") { if (buf ~ /L2_REASON_NONE/) printf "%s", buf
                                  inblk = 0; buf = "" } }
    ' "$1" || return 1
    awk '
        /^#define ngx_http_cache_turbo_l2_reason\(/ { p = 1 }
        p { print }
        p && /while \(0\)$/ { exit }
    ' "$1" || return 1
}
INTERNAL_H="${FUZZ_REDIS_READERS_INTERNAL:-$FUZZ_DIR/../../src/ngx_http_cache_turbo_internal.h}"
if ! want_reason=$(l2_reason_text "$INTERNAL_H") || [ -z "$want_reason" ] || ! grep -q 'ngx_http_cache_turbo_l2_reason(' <<<"$want_reason"; then
    echo "✗ L2 reason enum/macro not found in $INTERNAL_H (update extract_redis_readers.sh)" >&2
    rm -f "$OUT"
    exit 1
fi
if ! shim_reason=$(l2_reason_text "$SHIM") || [ "$want_reason" != "$shim_reason" ]; then
    echo "✗ L2 reason enum/macro drifted between $INTERNAL_H and shim $SHIM" >&2
    echo "  update ci/fuzz/ngx_shim.h to match src/ngx_http_cache_turbo_internal.h" >&2
    rm -f "$OUT"
    exit 1
fi
if ! grep -qE '^[[:space:]]+unsigned[[:space:]]+reason:3;' "$SRC" \
    || ! grep -qE '^[[:space:]]+unsigned[[:space:]]+reason:3;' "$SHIM"; then
    echo "✗ op->reason:3 field missing from $SRC or shim $SHIM" >&2
    rm -f "$OUT"
    exit 1
fi

fail() {
    echo "✗ failed to extract $1 from $SRC" >&2
    echo "  (source layout changed? update extract_redis_readers.sh)" >&2
    rm -f "$OUT"
    exit 1
}

# --- slice: a bare `static void` line, then the definition line, then the body
# up to the first column-0 `}` (nginx style). The forward declarations at the
# top of the source are one-liners (`static void name(...);`) and never match
# the bare `static void` line. Each reader is sliced and validated on its own:
# exactly one definition, closing on its own bare `}`, never running into
# another top-level declaration first.
fuzz_atomic_begin
: > "$TMP_OUT"
for fn in read_preamble read_lock read_drain; do
    name="ngx_http_cache_turbo_redis_${fn}("
    awk -v want="$name" '
        # An open capture must close on a bare "}"; reaching another top-level
        # declaration first (closing brace gained a trailing comment) is a bad slice.
        capture && ($0 ~ /^static / || $0 ~ /^[a-z_][a-z_0-9 ]*$/) { exit 3 }
        /^static void$/ { pending = 1; buf = $0 ORS; next }
        pending && index($0, want) == 1 {
            capture = 1; pending = 0; printf "%s", buf; print; next
        }
        pending { pending = 0; buf = "" }
        capture {
            print
            if ($0 == "}") { capture = 0 }
        }
    ' "$SRC" > "$TMP_PART" || fail "$name (slice reached the next top-level declaration before its closing brace)"
    n=$(grep -c "^ngx_http_cache_turbo_redis_${fn}[(]" "$TMP_PART" || true)
    if [ "$n" -ne 1 ]; then
        fail "$name (expected exactly one definition, got $n)"
    fi
    if [ "$(tail -n1 "$TMP_PART")" != "}" ]; then
        fail "$name (slice does not end on a closing brace)"
    fi
    cat "$TMP_PART" >> "$TMP_OUT"
done
rm -f "$TMP_PART"

LINES=$(wc -l < "$TMP_OUT")
fuzz_atomic_publish
echo "✓ extracted redis read_preamble() + read_lock() + read_drain() — $LINES lines -> $OUT"
