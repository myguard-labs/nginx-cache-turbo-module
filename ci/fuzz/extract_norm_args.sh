#!/usr/bin/env bash
#
# Slice the verbatim bodies of the query-string normaliser out of the shipped
# src/ into generated_norm_args.inc:
#
#   ngx_http_cache_turbo_tok_t                     - one token of the query
#   ngx_http_cache_turbo_tok_denied()              - may a token be left out
#       (splits a denied token on ';')
#   ngx_http_cache_turbo_name_same() and its name reader (match.c)
#   ngx_http_cache_turbo_tok_cmp/_tok_sort_pass/_tok_sort() and the check
#       whether the order may be changed
#   ngx_http_cache_turbo_normalized_args_variable() - $cache_turbo_normalized_args:
#       splits the attacker-controlled query string on '&'/'=', drops denied
#       params, sorts, then builds a '?'-prefixed buffer sized by a computed
#       `total`. The size-vs-write consistency + the '&'/'=' pointer walk are
#       an OOB-WRITE / OOB-READ surface on fully attacker-controlled bytes.
#
# The other helpers (vary_suffix / var_set / name_denied) are NOT sliced: the
# harness stubs them, because the write bound is computed from the same
# kept-token set it writes, so it is independent of which tokens are removed.
#
# No hand-maintained copy: if a signature or body changes upstream, the
# next build picks it up; if a function vanishes, we fail loudly.

set -euo pipefail

FUZZ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_MODULE="$FUZZ_DIR/../../src/ngx_http_cache_turbo_module.c"
SRC_VARY="$FUZZ_DIR/../../src/ngx_http_cache_turbo_vary.c"
SRC_MATCH="$FUZZ_DIR/../../src/ngx_http_cache_turbo_match.c"
SRC_HDR="$FUZZ_DIR/../../src/ngx_http_cache_turbo_internal.h"
OUT="$FUZZ_DIR/generated_norm_args.inc"
# shellcheck source=ci/fuzz/atomic_out.sh
. "$FUZZ_DIR/atomic_out.sh"

if [ ! -f "$SRC_MODULE" ]; then
    echo "✗ cannot find $SRC_MODULE" >&2
    exit 1
fi
if [ ! -f "$SRC_MATCH" ]; then
    echo "✗ cannot find $SRC_MATCH" >&2
    exit 1
fi
if [ ! -f "$SRC_VARY" ]; then
    echo "✗ cannot find $SRC_VARY" >&2
    exit 1
fi

# The token type from internal.h; the name reader from match.c; tok_denied, the
# sort and its helpers from vary.c; normalized_args_variable from module.c. Each function is
# taken with its return type line, which precedes the name line.
extract_fn() {
    awk -v name="ngx_http_cache_turbo_$1(" '
        capture { print; if ($0 == "}") { exit }; next }
        index($0, name) == 1 { capture = 1; print prev; print; next }
        { prev = $0 }
    ' "$2"
}

fuzz_atomic_begin
awk '
    /^typedef struct \{$/ { on = 1; buf = "" }
    on { buf = buf $0 ORS
         if (/^\} /) { if (/ngx_http_cache_turbo_tok_t;/) printf "%s", buf; on = 0 } }
' "$SRC_HDR" > "$TMP_OUT"
if [ ! -s "$TMP_OUT" ]; then
    echo "✗ failed to extract ngx_http_cache_turbo_tok_t from $SRC_HDR" >&2
    rm -f "$OUT"
    exit 1
fi

for spec in "hexval:$SRC_MATCH" "name_fold:$SRC_MATCH" \
            "name_next:$SRC_MATCH" "qs_skip_spaces:$SRC_MATCH" \
            "name_same:$SRC_MATCH" \
            "tok_denied:$SRC_VARY" "tok_cmp:$SRC_VARY" \
            "tok_part_end:$SRC_VARY" "tok_part_name:$SRC_VARY" \
            "tok_share_name:$SRC_VARY" "tok_plain:$SRC_VARY" \
            "tok_order_matters:$SRC_VARY" \
            "tok_sort_pass:$SRC_VARY" "tok_sort:$SRC_VARY" \
            "normalized_args_variable:$SRC_MODULE"
do
    body="$(extract_fn "${spec%%:*}" "${spec#*:}")"
    if [ -z "$body" ] || [ "$(printf '%s\n' "$body" | tail -n1)" != "}" ]; then
        echo "✗ failed to extract ${spec%%:*} from ${spec#*:}" >&2
        echo "  (source layout changed? update extract_norm_args.sh)" >&2
        rm -f "$OUT"
        exit 1
    fi
    printf '%s\n\n' "$body" >> "$TMP_OUT"
done

LINES=$(wc -l < "$TMP_OUT")
fuzz_atomic_publish
echo "✓ extracted the token sort + normalized_args_variable() — $LINES lines -> $OUT"
