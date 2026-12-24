#!/usr/bin/env bash
# Extract the real admin single-key purge helper and its replies so digest
# failure propagation and the L2 answer are executable unit coverage, not a
# source-text assertion.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$DIR/../../../src/ngx_http_cache_turbo_admin.c"
OUT="$DIR/generated_admin_purge_key.inc"

awk '
    /^static ngx_int_t$/ { pending = 1; buf = $0 ORS; next }
    pending && /^ngx_http_cache_turbo_admin_purge(d_reply|_key|_key_reply)\(/ {
        capture = 1; pending = 0; printf "%s", buf; print; next
    }
    pending { pending = 0; buf = "" }
    capture {
        print
        if ($0 == "}") { capture = 0 }
    }
' "$SRC" >"$OUT"

for fn in \
	ngx_http_cache_turbo_admin_purged_reply \
	ngx_http_cache_turbo_admin_purge_key_reply \
	ngx_http_cache_turbo_admin_purge_key; do
	if ! grep -q "^$fn(" "$OUT"; then
		echo "✗ failed to extract $fn from $SRC" >&2
		rm -f "$OUT"
		exit 1
	fi
done

echo "✓ extracted admin purge-key helper → $(basename "$OUT")"
