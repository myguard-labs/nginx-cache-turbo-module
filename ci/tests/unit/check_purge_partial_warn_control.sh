#!/usr/bin/env bash
# Prove a post-delete generation-store failure remains operator-visible.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CC="${CC:-cc}"
TMP_DIR="$(mktemp -d)"
OUT="$TMP_DIR/control.out"
BIN="$TMP_DIR/test_purge_digest_order"

restore() {
	CTRL_PURGE_NO_PARTIAL_WARN=0 CTRL_PURGE_IGNORE_MARKER_SET=0 \
		CTRL_PURGE_VARY_FIRST_PAGE_503=0 \
		bash "$DIR/extract_purge_digest_order.sh" >/dev/null
	rm -rf "${TMP_DIR:?}"
}
trap restore EXIT

check_mutation() {
	local control="$1" expected="$2" status=0
	local -a build=("$CC" -g -O0 -Wall -Wextra -Werror -Wno-unused-parameter
		"$DIR/test_purge_digest_order.c" -o "$BIN")

	env "$control=1" bash "$DIR/extract_purge_digest_order.sh" >/dev/null
	"${build[@]}"
	printf 'Build:'
	printf ' %q' "${build[@]}"
	printf '\n'
	stat -c '%n: %s bytes, mtime %y' "$BIN"
	"$BIN" >"$OUT" 2>&1 || status=$?
	if [ "$status" -ne 1 ] || ! grep -F "$expected" "$OUT"; then
		echo "✗ $control missed its exact assertion (exit $status)" >&2
		tail -20 "$OUT" >&2
		exit 1
	fi
	echo "✓ $control failed its exact assertion"
}

check_mutation CTRL_PURGE_NO_PARTIAL_WARN \
	"partial purge failure must emit exactly one warning"
check_mutation CTRL_PURGE_IGNORE_MARKER_SET \
	"failed generation SET must report HTTP 500 and l2 incomplete"
check_mutation CTRL_PURGE_VARY_FIRST_PAGE_503 \
	"initial auto-Vary walk failure must answer 500 incomplete even when the base delete failed"
