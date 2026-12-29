#!/usr/bin/env bash
# Extract the real PURGE request path (the wait for the L2 delete, the auto-Vary
# helper, the reply) so it is tested against production code rather than a
# mirrored state machine. Its private types come along with it.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$DIR/../../../src/ngx_http_cache_turbo_purge.c"
OUT="$DIR/generated_purge_digest_order.inc"

awk '
    /^\/\* Decode len hex chars/ { exit }
    capture { print }
    /^#pragma GCC visibility push\(hidden\)$/ { capture = 1 }
' "$SRC" >"$OUT"

# The end of the variant walk: the terminal half of tag_purge_complete, which
# builds the reply. Its page half needs the whole walk and stays out.
{
	printf '%s\n' 'static ngx_int_t' \
		'ngx_http_cache_turbo_tag_purge_terminal(ngx_http_request_t *r,' \
		'    ngx_http_cache_turbo_tagpurge_t *tp,' \
		'    const ngx_http_cache_turbo_redis_walk_t *walk)' \
		'{' '    u_char     *p;' '    ngx_str_t   body;' ''
	awk '
        /^ngx_http_cache_turbo_tag_purge_complete\(/ { fn = 1 }
        fn && /\/\* ---- terminal ---- \*\// { emit = 1 }
        emit { print }
        emit && /^}/ { exit }
    ' "$SRC"
} >>"$OUT"
if ! grep -q 'tp->base_failed' "$OUT"; then
	echo "✗ failed to extract the walk terminal from $SRC" >&2
	rm -f "$OUT"
	exit 1
fi

for fn in ngx_http_cache_turbo_l2_del_gone \
	ngx_http_cache_turbo_l2_del_done \
	ngx_http_cache_turbo_l2_del_wait \
	ngx_http_cache_turbo_l2_del_error \
	ngx_http_cache_turbo_purge_auto_vary \
	ngx_http_cache_turbo_purge_finish \
	ngx_http_cache_turbo_purge_request; do
	if ! grep -q "^$fn(" "$OUT"; then
		echo "✗ failed to extract $fn from $SRC" >&2
		rm -f "$OUT"
		exit 1
	fi
done

# Falsifiable partial-purge diagnostic control: the generation-store failure
# occurs after the base delete, so suppressing only its warning must trip the
# exact operator-visible contract assertion.
if [ "${CTRL_PURGE_NO_PARTIAL_WARN:-0}" = 1 ]; then
	warn_line='        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,'
	if [ "$(grep -cF "$warn_line" "$OUT")" -ne 1 ]; then
		echo "✗ partial-purge warning mutation could not find its production log" >&2
		rm -f "$OUT"
		exit 1
	fi
	sed -i \
		's/        ngx_log_error(NGX_LOG_WARN/        if (0) ngx_log_error(NGX_LOG_WARN/' \
		"$OUT"
fi

# Restore the former success acknowledgement for a generation SET that failed
# to launch. The warm Memcached regression must reject it.
if [ "${CTRL_PURGE_IGNORE_MARKER_SET:-0}" = 1 ]; then
	result='return rc == NGX_DECLINED ? NGX_HTTP_INTERNAL_SERVER_ERROR : NGX_ERROR;'
	if [ "$(grep -cF "$result" "$OUT")" -ne 1 ]; then
		echo "✗ marker-SET mutation could not find the production result" >&2
		rm -f "$OUT"
		exit 1
	fi
	sed -i "s/$result/return rc == NGX_DECLINED ? NGX_OK : NGX_ERROR;/" "$OUT"
fi

# Confusing an initial auto-Vary walk failure with a tag walk's unavailable
# backend changes 500/incomplete into 503/unavailable. The initial-page cases
# must reject that acknowledgement even when the base DEL also failed.
if [ "${CTRL_PURGE_VARY_FIRST_PAGE_503:-0}" = 1 ]; then
	guard='ngx_uint_t  down = !tp->is_auto_vary'
	if [ "$(grep -cF "$guard" "$OUT")" -ne 1 ]; then
		echo "✗ initial-walk mutation could not find the auto-Vary guard" >&2
		rm -f "$OUT"
		exit 1
	fi
	sed -i 's/!tp->is_auto_vary/1/' "$OUT"
fi

echo "✓ extracted PURGE digest-order path → $(basename "$OUT")"
