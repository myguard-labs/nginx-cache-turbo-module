#!/usr/bin/env bash
# Extract both marker-store entry points to test their L1 and L2 outcomes.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$DIR/../../../src/ngx_http_cache_turbo_vary.c"
OUT="$DIR/generated_marker_store_key.inc"

awk '
    /^ngx_int_t$/ { pending = 1; buf = $0 ORS; next }
    pending && /^ngx_http_cache_turbo_marker_store(_key)?\(/ {
        capture = 1; pending = 0; printf "%s", buf; print; next
    }
    pending { pending = 0; buf = "" }
    capture {
        print
        if ($0 == "}") { capture = 0; print "" }
    }
' "$SRC" >"$OUT"

for fn in ngx_http_cache_turbo_marker_store_key ngx_http_cache_turbo_marker_store; do
	if ! grep -q "^$fn(" "$OUT"; then
		echo "✗ failed to extract $fn from $SRC" >&2
		rm -f "$OUT"
		exit 1
	fi
done

echo "✓ extracted marker-store helper → $(basename "$OUT")"
