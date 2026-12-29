#!/usr/bin/env bash
# Digest-derived keys are an integrity boundary.  GCC/Clang's
# warn_unused_result catches a bare discarded call; this gate pins those
# annotations and rejects the explicit `(void)` escape hatch too.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$DIR/../../.." && pwd)"
MODULE_H="$REPO/src/ngx_http_cache_turbo_module.h"
INTERNAL_H="$REPO/src/ngx_http_cache_turbo_internal.h"

if ! grep -qF '#define NGX_HTTP_CACHE_TURBO_MUST_CHECK  __attribute__((warn_unused_result))' \
	"$MODULE_H"; then
	echo "✗ NGX_HTTP_CACHE_TURBO_MUST_CHECK lost warn_unused_result" >&2
	exit 1
fi

check_decl() {
	fn="$1"
	header="$2"

	if ! grep -qF 'NGX_HTTP_CACHE_TURBO_MUST_CHECK' \
		<<<"$(sed -n "/ngx_int_t ${fn}(/,/;/p" "$header")"; then
		echo "✗ $fn lost its must-check result contract" >&2
		exit 1
	fi
}

check_decl ngx_http_cache_turbo_digest "$MODULE_H"
for fn in \
	ngx_http_cache_turbo_digest_final \
	ngx_http_cache_turbo_vary_prepare \
	ngx_http_cache_turbo_vary_apply \
	ngx_http_cache_turbo_variant_hash \
	ngx_http_cache_turbo_marker_hash \
	ngx_http_cache_turbo_marker_store_key \
	ngx_http_cache_turbo_marker_store \
	ngx_http_cache_turbo_variant_index_name; do
	check_decl "$fn" "$INTERNAL_H"
done

if ! grep -qF 'NGX_HTTP_CACHE_TURBO_MUST_CHECK' \
	<<<"$(grep -B1 -F 'ngx_http_cache_turbo_vary_prepare_lazy(' "$INTERNAL_H")"; then
	echo "✗ ngx_http_cache_turbo_vary_prepare_lazy lost its must-check contract" >&2
	exit 1
fi

# Read complete files so C whitespace between the cast and call can span lines.
# The self-test keeps the scanner's positive, negative and error cases in this gate.
python3 - "$REPO/src" <<'PYTHON'
import contextlib
import io
import os
from pathlib import Path
import re
import sys
import tempfile

pattern = re.compile(
    rb"\(void\)[ \t\n\r\v\f]*ngx_http_cache_turbo_"
    rb"(?:digest|digest_final|vary_prepare(?:_lazy)?|vary_apply|variant_hash|"
    rb"marker_hash|marker_store(?:_key)?|variant_index_name)\("
)


def scan(root):
    found = False

    def fail(error):
        raise error

    for directory, _, filenames in os.walk(root, onerror=fail):
        for name in sorted(filenames):
            if not name.endswith((".c", ".h")):
                continue
            path = Path(directory) / name
            data = path.read_bytes()
            for match in pattern.finditer(data):
                line = data.count(b"\n", 0, match.start()) + 1
                print(f"{path}:{line}: {match.group().decode('ascii')!r}")
                found = True
    return found


def self_test():
    with tempfile.TemporaryDirectory() as directory:
        fixture = Path(directory) / "fixture.c"
        output = io.StringIO()
        fixture.write_bytes(b"first line\n(void)\n\tngx_http_cache_turbo_digest(x);\n"
                            b"(void) ngx_http_cache_turbo_marker_store_key(x);\n")
        with contextlib.redirect_stdout(output):
            found = scan(directory)
        lines = output.getvalue().splitlines()
        if not found or len(lines) != 2 or f"{fixture}:2:" not in lines[0] or f"{fixture}:4:" not in lines[1]:
            raise AssertionError("scanner missed a discarded-result fixture")
        fixture.write_bytes(b"ngx_http_cache_turbo_digest(x);\n"
                            b"(void) ngx_http_cache_turbo_digest_other(x);\n")
        if scan(directory):
            raise AssertionError("scanner rejected an accepted fixture")
        try:
            scan(Path(directory) / "missing")
        except OSError:
            pass
        else:
            raise AssertionError("scanner accepted an unreadable root")


try:
    self_test()
    if scan(sys.argv[1]):
        print("✗ digest-derived return explicitly discarded; propagate failure", file=sys.stderr)
        sys.exit(1)
except (OSError, AssertionError) as error:
    print(f"✗ discarded-result scan failed: {error}", file=sys.stderr)
    sys.exit(1)
PYTHON

echo "✓ digest-derived key results are must-check and never void-discarded"
