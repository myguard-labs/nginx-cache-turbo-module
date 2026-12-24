#!/usr/bin/env bash
# Extract the production refresh-slot table (bg_owners[]) with source attribution.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$DIR/../../../src/ngx_http_cache_turbo_shm.c"
HDR="$DIR/../../../src/ngx_http_cache_turbo_module.h"
SRC_CANON="$(realpath "$SRC")"
OUT="$DIR/generated_bg_slots.inc"
TYPES="$DIR/generated_bg_types.inc"

awk '
    /^#define NGX_HTTP_CACHE_TURBO_BG_OWNERS / { on = 1 }
    on { print }
    on && /^} ngx_http_cache_turbo_bg_owner_t;$/ { exit }
' "$HDR" >"$TYPES"

awk -v source_name="$SRC_CANON" '
    index($0, "/* ---- P3-7 refresh slots.") == 1 {
        on = 1
        printf "#line %d \"%s\"\n", NR, source_name
    }
    on { print }
    on && /^ngx_http_cache_turbo_shm_bg_init_process\(/ { last = 1 }
    last && $0 == "}" { exit }
' "$SRC" >"$OUT"

for name in publish reap reap_due full find acquire release forget init_process; do
	if ! grep -q "^ngx_http_cache_turbo_shm_bg_${name}(" "$OUT"; then
		echo "✗ failed to extract bg_${name} from $SRC" >&2
		rm -f "$OUT" "$TYPES"
		exit 1
	fi
done
if ! grep -qF '} ngx_http_cache_turbo_bg_owner_t;' "$TYPES"; then
	echo "✗ failed to extract bg_owner_t from $HDR" >&2
	rm -f "$OUT" "$TYPES"
	exit 1
fi

echo "✓ extracted refresh slot table → $(basename "$OUT")"
