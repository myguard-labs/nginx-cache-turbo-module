#!/usr/bin/env bash
#
# Slice the verbatim bodies of the three RESP reply parsers out of the shipped
# ../src/ngx_http_cache_turbo_redis.c into generated_parser.inc:
#
#   ngx_http_cache_turbo_redis_parse()        - bulk-string GET reply
#   ngx_http_cache_turbo_redis_parse_scan()   - SCAN [cursor, keys] 2-tuple
#
#   ngx_http_cache_turbo_redis_frame()        - STAB-3 pre-framer (recursive)
#   ngx_http_cache_turbo_redis_frame_scan()   - S231-L2-FRAMEQUAD resumable framer
#
#   ngx_http_cache_turbo_redis_error_reason()      - refused-reply reason
#   ngx_http_cache_turbo_redis_error_line_ready()  - error-line wait (parse()
#                                                    and the frame_scan prologue)
#   ngx_http_cache_turbo_redis_line_end()          - CRLF line framing shared
#                                                    by parse() and the framers
#
# plus the MAX_MEMBERS #define that sits among them (FRAME_MAX_DEPTH comes from
# ngx_shim.h instead — see the awk rule below). They are captured in source order. _frame() is directly recursive, so the .inc emits a
# forward declaration for it ahead of the bodies; the other three call nothing
# but _resp_len() (directly or through _resp_len_line()), both of which
# precede them in source order. _frame_scan() calls
# neither of the other two -- it is a standalone iterative walk over the op's
# resume state -- but is captured for the same reason: fuzz production code
# with no hand-copy.
#
# This keeps the fuzz target locked to production code: there is no hand-copied
# parser. If a signature or body changes upstream, the next fuzz build picks it
# up automatically. If a function can no longer be found, we fail loudly rather
# than silently fuzz nothing.

set -euo pipefail

FUZZ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$FUZZ_DIR/../../src/ngx_http_cache_turbo_redis.c"
SHIM="$FUZZ_DIR/ngx_shim.h"
OUT="$FUZZ_DIR/generated_parser.inc"
# shellcheck source=ci/fuzz/atomic_out.sh
. "$FUZZ_DIR/atomic_out.sh"

if [ ! -f "$SRC" ]; then
    echo "✗ cannot find $SRC" >&2
    exit 1
fi

# --- guard: the size constants the shim hard-codes must still match the source.
# The parsers compare against these; a drift would make the fuzzer exercise a
# different control flow than production. Fail the build if they diverge.
check_define() {
    name="$1"
    src="${2:-$SRC}"
    got=$(grep -E "^#define[[:space:]]+${name}[[:space:]]" "$src" \
          | sed -n '1p' | sed -E "s/^#define[[:space:]]+${name}[[:space:]]+//; s/[[:space:]]*$//")
    shim=$(grep -E "^#define[[:space:]]+${name}[[:space:]]" "$SHIM" \
          | sed -n '1p' | sed -E "s/^#define[[:space:]]+${name}[[:space:]]+//; s/[[:space:]]*$//")
    if [ -z "$got" ]; then
        echo "✗ $name not found in $src (renamed? update extract_parser.sh)" >&2
        exit 1
    fi
    if [ "$got" != "$shim" ]; then
        echo "✗ $name drifted: source='$got' shim='$shim'" >&2
        echo "  update ci/fuzz/ngx_shim.h to match $src" >&2
        exit 1
    fi
}
check_define NGX_HTTP_CACHE_TURBO_REDIS_MAX_REPLY
check_define NGX_HTTP_CACHE_TURBO_REDIS_MAX_VALUE
check_define NGX_HTTP_CACHE_TURBO_REDIS_GET_FRAMING_MAX
check_define NGX_HTTP_CACHE_TURBO_REDIS_MAX_ITER_REPLY
check_define NGX_HTTP_CACHE_TURBO_REDIS_CURSOR_MAX
check_define NGX_HTTP_CACHE_TURBO_REDIS_MAX_MEMBERS
check_define NGX_HTTP_CACHE_TURBO_REDIS_FRAME_MAX_DEPTH
# GET-WRONG-KEY: redis_parse and get_reply_max add the L2 key-binding envelope
# length to their caps; it lives in _internal.h, not redis.c.
INTERNAL_H="$FUZZ_DIR/../../src/ngx_http_cache_turbo_internal.h"
check_define NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC_LEN "$INTERNAL_H"
check_define NGX_HTTP_CACHE_TURBO_L2ENV_LEN "$INTERNAL_H"

# --- slice the four parser bodies + the MAX_MEMBERS / FRAME_MAX_DEPTH defines,
# in source order. Each opens with a bare `static ngx_int_t` line immediately
# followed by its definition line, and closes with a bare `}` in column 0 (nginx
# style). The interleaved read handlers are `static void`, so matching on
# `static ngx_int_t` + the name regex picks out exactly the four we want (and not
# _fill / _launch, which are ngx_int_t but differently named).
#
# _frame() is directly recursive: its body calls itself before the definition is
# complete, so the slice needs a prototype up front. Emitted here rather than in
# ngx_shim.h so it stays adjacent to the extraction that requires it.
fuzz_atomic_begin
cat > "$TMP_OUT" <<'PROTO'
/* forward declaration — ngx_http_cache_turbo_redis_frame() is recursive */
static ngx_int_t ngx_http_cache_turbo_redis_frame(u_char *p, u_char *end,
    size_t room, ngx_uint_t depth, u_char **next);

PROTO

awk '
    /^#define[[:space:]]+NGX_HTTP_CACHE_TURBO_REDIS_MAX_MEMBERS[[:space:]]/ {
        print; next
    }
    # FRAME_MAX_DEPTH is deliberately NOT copied: ngx_shim.h defines it, and
    # check_define above already fails the build if the two ever drift. Copying
    # it here as well would be a macro redefinition under -Werror.
    /^#define[[:space:]]+NGX_HTTP_CACHE_TURBO_REDIS_FRAME_MAX_DEPTH[[:space:]]/ {
        next
    }
    /^static (ngx_int_t|ngx_uint_t|size_t)$/ { pending = 1; buf = $0 ORS; next }
    pending && /^ngx_http_cache_turbo_redis_(get_reply_max|parse(_array|_scan|_bulk)?|resp_len(_line)?|error_reason|error_line_ready|line_end|frame|frame_scan|frame_scan_prologue|frame_scan_bulk_cap)\(/ {
        capture = 1; pending = 0; printf "%s", buf; print; next
    }
    pending { pending = 0; buf = "" }
    capture {
        print
        if ($0 == "}") { capture = 0 }
    }
' "$SRC" >> "$TMP_OUT"

# --- sanity: all three must be present and the file must end on a closing brace.
for fn in \
    'ngx_http_cache_turbo_redis_resp_len(' \
    'ngx_http_cache_turbo_redis_resp_len_line(' \
    'ngx_http_cache_turbo_redis_get_reply_max(' \
    'ngx_http_cache_turbo_redis_error_reason(' \
    'ngx_http_cache_turbo_redis_error_line_ready(' \
    'ngx_http_cache_turbo_redis_line_end(' \
    'ngx_http_cache_turbo_redis_parse(' \
    'ngx_http_cache_turbo_redis_parse_scan(' \
    'ngx_http_cache_turbo_redis_parse_bulk(' \
    'ngx_http_cache_turbo_redis_frame(' \
    'ngx_http_cache_turbo_redis_frame_scan(' \
    'ngx_http_cache_turbo_redis_frame_scan_prologue(' \
    'ngx_http_cache_turbo_redis_frame_scan_bulk_cap('
do
    # Anchored at column 0: this matches the DEFINITION line only. A bare -F
    # match would also hit the forward declaration this script emits for
    # _frame(), turning a failed body slice into a silent pass.
    if ! grep -qE "^${fn//(/\\(}" "$TMP_OUT"; then
        echo "✗ failed to extract $fn from $SRC" >&2
        echo "  (source layout changed? update extract_parser.sh)" >&2
        rm -f "$OUT"
        exit 1
    fi
done
if [ "$(tail -n1 "$TMP_OUT")" != "}" ]; then
    echo "✗ generated_parser.inc does not end on a closing brace (bad slice)" >&2
    rm -f "$OUT"
    exit 1
fi

LINES=$(wc -l < "$TMP_OUT")
fuzz_atomic_publish
echo "✓ extracted redis_parse() + _parse_scan() + _frame() + _frame_scan() — $LINES lines -> $OUT"

# The AUTH/SELECT preamble and lock reply readers (fuzz_resp_parser blocks 6-7)
# have their own slicer; run it here so this registry slicer keeps producing
# everything fuzz_resp_parser.c includes.
bash "$FUZZ_DIR/extract_redis_readers.sh"
