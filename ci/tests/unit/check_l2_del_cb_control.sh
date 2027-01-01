#!/usr/bin/env bash
# Break one promise of del_cb at a time in a copy of the sliced drivers and
# require test_l2_del_cb.c to fail in the case that covers it.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CC="${CC:-cc}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR:?}"' EXIT

cp "$DIR/test_l2_del_cb.c" "$DIR/ngx_shim_l2_del_cb.h" \
	"$DIR/ngx_shim_l2_del_cb_ops.h" "$TMP_DIR/"

# mutant LABEL EXPECTED-TEXT SED-EXPRESSION
mutant() {
	sed "$3" "$DIR/generated_l2_del_cb.inc" >"$TMP_DIR/generated_l2_del_cb.inc"
	if cmp -s "$DIR/generated_l2_del_cb.inc" "$TMP_DIR/generated_l2_del_cb.inc"; then
		echo "✗ $1: the mutation changed nothing" >&2
		exit 1
	fi
	"$CC" -g -O0 -Wall -Wextra "$TMP_DIR/test_l2_del_cb.c" \
		-o "$TMP_DIR/test" 2>"$TMP_DIR/cc.out" || {
		cat "$TMP_DIR/cc.out" >&2
		exit 1
	}
	if "$TMP_DIR/test" >"$TMP_DIR/out" 2>&1; then
		echo "✗ $1: the mutation survived" >&2
		exit 1
	fi
	if ! grep -qF "$2" "$TMP_DIR/out"; then
		echo "✗ $1: failed elsewhere, expected: $2" >&2
		cat "$TMP_DIR/out" >&2
		exit 1
	fi
	echo "✓ $1 mutation fails its case"
}

mutant 'Redis waits for one reply' '[redis: both :1,' \
	's/op->expected_replies = 2;/op->expected_replies = 1;/'
mutant 'Redis ignores a refusal' '[redis: first refused,' \
	's/(op->clean && !op->drain_failed)/op->clean/'
mutant 'Redis takes a lost connection for success' '[redis: first error over' \
	's/(op->clean && !op->drain_failed)/!op->drain_failed/'
mutant 'Redis accepts any framed answer to DEL' '[redis: first :bad,' \
	's/op->drain_integers = 1;/op->drain_integers = 0;/'
mutant 'Redis accepts any framed answer to UNLINK' '[redis UNLINK: :bad,' \
	's/op->drain_integers = (done != NULL && !keep_empty);/op->drain_integers = 0;/'
mutant 'Redis wants a count from SREM' '[redis SREM: +OK,' \
	's/(done != NULL && !keep_empty)/(done != NULL)/'
mutant 'Redis wants a count nobody waits for' '[redis UNLINK: no callback]' \
	's/(done != NULL && !keep_empty)/!keep_empty/'
mutant 'Redis does not read the digits' '[redis: first :bad,' \
	's/next - 2, &count) != NGX_OK)))/next - 2, \&count) == NGX_AGAIN)))/'
mutant 'memcached reports every end as success' '[memcached: SERVER_ERROR,' \
	's/op->clean && !op->drain_failed ? NGX_OK : NGX_ERROR/NGX_OK/'
mutant 'memcached fires twice' '[memcached: DELETED,' \
	'/^[[:space:]]*op->drain_cb(op->drain_data,$/{N;p;}'
mutant 'memcached refuses NOT_FOUND' '[memcached: NOT_FOUND,' \
	's/"NOT_FOUND\\r\\n", line) == 0/"NOT_FOUND\\r\\n", line) != 0/'
mutant 'the caller gets no data' '[redis: both :1,' \
	's/\*done_data = op->drain_data;/*done_data = NULL;/'
