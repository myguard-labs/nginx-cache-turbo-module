#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Slice the shipped sitemap <loc> extractor out of
# ../../src/ngx_http_cache_turbo_sitemap.c into generated_sitemap.inc.
#
# The file is self-contained by design (WS-EXTRACTOR: no nginx runtime, only
# core types), so the slice is the WHOLE file minus its three #include lines;
# ngx_shim_sitemap.h supplies the core types and includes the shipped header.
# No hand-maintained copy. Fails closed (and removes the .inc) when:
#   - the three expected #include lines are not each present exactly once,
#   - any other #include appears (a new dependency the shim does not provide),
#   - a function named in FUNCS is not defined exactly once at column 1
#     (nginx style: return type on the line above, name at column 1).

set -euo pipefail

FUZZ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$FUZZ_DIR/../../src/ngx_http_cache_turbo_sitemap.c"
OUT="$FUZZ_DIR/generated_sitemap.inc"
# shellcheck source=ci/fuzz/atomic_out.sh
. "$FUZZ_DIR/atomic_out.sh"
FUNCS=(parse scan loc finish put entity host_ok dtd find starts tag_end name_len)

if [ ! -f "$SRC" ]; then
    echo "✗ cannot find $SRC" >&2
    exit 1
fi

fail() {
    echo "✗ failed to extract the sitemap extractor from $SRC" >&2
    echo "  ($1; source layout changed? update extract_sitemap.sh)" >&2
    rm -f "$OUT"
    exit 1
}

fuzz_atomic_begin
awk '
    $0 == "#include <ngx_config.h>" { a++; next }
    $0 == "#include <ngx_core.h>" { b++; next }
    $0 == "#include \"ngx_http_cache_turbo_sitemap.h\"" { c++; next }
    /^[ \t]*#[ \t]*include/ { bad = 1 }
    { print }
    END { if (a != 1 || b != 1 || c != 1 || bad) exit 3 }
' "$SRC" > "$TMP_PART" || fail "expected exactly the three core #include lines and no other #include"

for f in "${FUNCS[@]}"; do
    n=$(grep -c "^ngx_http_cache_turbo_sitemap_${f}(" "$TMP_PART" || true)
    if [ "$n" -ne 1 ]; then
        fail "ngx_http_cache_turbo_sitemap_${f}: expected exactly one definition, got $n"
    fi
done
cat "$TMP_PART" > "$TMP_OUT"

LINES=$(wc -l < "$TMP_OUT")
fuzz_atomic_publish
echo "✓ extracted sitemap <loc> extractor — $LINES lines -> $OUT"
