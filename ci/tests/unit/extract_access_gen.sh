#!/usr/bin/env bash
# Slice the access prologue, the warm-generation helper and the lookup-less
# purge-generation resolver, so their digest-failure arms are executable.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACCESS_SRC="$(realpath "$DIR/../../../src/ngx_http_cache_turbo_access.c")"
VARY_SRC="$(realpath "$DIR/../../../src/ngx_http_cache_turbo_vary.c")"
OUT="$DIR/generated_access_gen.inc"

extract_function() {
	awk -v source_name="$1" -v type="$2" -v name="$3" '
        $0 == type { pending = 1; start = NR; buf = $0 ORS; next }
        pending && $0 ~ "^" name "\\(" {
            capture = 1
            pending = 0
            printf "#line %d \"%s\"\n", start, source_name
            printf "%s", buf
            print
            next
        }
        pending { pending = 0; buf = "" }
        capture {
            print
            if ($0 == "}") { capture = 0; print ""; exit }
        }
    ' "$1"
}

{
	extract_function "$VARY_SRC" 'ngx_int_t' \
		'ngx_http_cache_turbo_vary_prepare'
	extract_function "$VARY_SRC" 'ngx_int_t' \
		'ngx_http_cache_turbo_vary_local_gen'
	extract_function "$ACCESS_SRC" 'static void' \
		'ngx_http_cache_turbo_access_warm_gen'
	extract_function "$ACCESS_SRC" 'static ngx_int_t' \
		'ngx_http_cache_turbo_access_prologue'
} >"$OUT"

for fn in vary_prepare vary_local_gen access_warm_gen access_prologue; do
	if ! grep -q "^ngx_http_cache_turbo_$fn(" "$OUT"; then
		echo "✗ failed to extract ngx_http_cache_turbo_$fn" >&2
		rm -f "$OUT"
		exit 1
	fi
done

echo "✓ extracted purge-generation callers → $(basename "$OUT")"
