#!/usr/bin/env bash
# Extract the real L2 marker helpers (resolution, answer drop, marker test) so
# their rules are executable policy coverage rather than source-text assertions.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$DIR/../../../src/ngx_http_cache_turbo_access.c"
OUT="$DIR/generated_access_marker_resolve.inc"

awk '
    !capture && /^static (ngx_int_t|ngx_inline void|ngx_inline ngx_uint_t)$/ {
        pending = 1; buf = $0 ORS; next
    }
    pending && /^ngx_http_cache_turbo_(marker_answer_drop|blob_is_marker|access_l2_marker_resolve)\(/ {
        capture = 1; pending = 0; printf "%s", buf; print; next
    }
    pending { pending = 0; buf = "" }
    capture {
        print
        if ($0 == "}") { capture = 0; buf = "" }
    }
' "$SRC" >"$OUT"

for fn in marker_answer_drop blob_is_marker access_l2_marker_resolve; do
	if ! grep -q "^ngx_http_cache_turbo_$fn(" "$OUT"; then
		echo "✗ failed to extract $fn from $SRC" >&2
		rm -f "$OUT"
		exit 1
	fi
done

echo "✓ extracted L2 marker helpers → $(basename "$OUT")"
