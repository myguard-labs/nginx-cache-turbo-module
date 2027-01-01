#!/usr/bin/env bash
# Extract real terminal-error compositions from admin, memcached, and Redis.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$(realpath "$DIR/../../../src")"
ADMIN_SRC="$SRC_DIR/ngx_http_cache_turbo_admin.c"
MC_SRC="$SRC_DIR/ngx_http_cache_turbo_memcached.c"
REDIS_SRC="$SRC_DIR/ngx_http_cache_turbo_redis.c"
PURGE_SRC="$SRC_DIR/ngx_http_cache_turbo_purge.c"
SHM_SRC="$SRC_DIR/ngx_http_cache_turbo_shm.c"
FILTER_SRC="$SRC_DIR/ngx_http_cache_turbo_filters.c"
BLOB_SRC="$SRC_DIR/ngx_http_cache_turbo_blob.c"
HDR_SRC="$SRC_DIR/ngx_http_cache_turbo_module.h"
HDR_INT="$SRC_DIR/ngx_http_cache_turbo_internal.h"
OUT="$DIR/generated_error_helpers.inc"

extract_function() {
	file="$1"
	type="$2"
	name="$3"

	awk -v source_name="$file" -v fixture_name="$OUT" -v fixture_line="${4:-0}" \
		-v type="$type" -v name="$name" '
        $0 == type { pending = 1; start = NR; buf = $0 ORS; next }
        pending && $0 ~ "^" name "\\(" {
            capture = 1
            pending = 0
            printf "#line %d \"%s\"\n", (fixture_line ? fixture_line : start),
                (fixture_line ? fixture_name : source_name)
            printf "%s", buf
            print
            next
        }
        pending { pending = 0; buf = "" }
        capture {
            print
            if ($0 == "}") { capture = 0; exit }
        }
    ' "$file"
}

# CT-SSCAN-TERMINATE-LEAK: lift a struct definition VERBATIM out of the real
# header, rather than hand-copying its fields into the shim. The completion
# under test reads the await token and the tagpurge, and a hand-copied struct
# that drifts from the real one is precisely the divergence these extractions
# exist to rule out.
extract_struct() {
	file="$1"
	end="$2"

	awk -v source_name="$file" -v end="$end" '
        /^typedef struct/ { start = NR; buf = $0 ORS; next }
        start { buf = buf $0 ORS }
        $0 ~ ("^\\} " end ";$") {
            printf "#line %d \"%s\"\n", start, source_name
            printf "%s", buf
            exit
        }
    ' "$file"
}

# GET-WRONG-KEY: lift the L2 key-binding envelope defines VERBATIM out of the
# real header, so the extracted get_finish strips exactly the shipped layout.
extract_l2env_defines() {
	awk -v source_name="$HDR_INT" '
        /^#define NGX_HTTP_CACHE_TURBO_(L2ENV_(MAGIC|MAGIC_LEN|LEN)|PUBLICATION_(MAGIC|LEN)|BLOBF_(HDRS_VETTED|COMPRESSIBLE))[[:space:]]/ {
            printf "#line %d \"%s\"\n", NR, source_name
            print
        }
    ' "$HDR_INT"
}

{
	# GET-WRONG-KEY: both get_finish twins call l2env_strip, so it and its
	# defines must precede them.
	extract_l2env_defines
	printf '\n'
	extract_function "$HDR_INT" 'static ngx_inline u_char *' \
		ngx_http_cache_turbo_l2env_write
	printf '\n'
	extract_function "$REDIS_SRC" 'size_t' ngx_http_cache_turbo_redis_key
	printf '\n'
	extract_function "$HDR_INT" 'static ngx_inline ngx_int_t' \
		ngx_http_cache_turbo_l2env_strip
	printf '\n'
	extract_function "$ADMIN_SRC" 'static ngx_int_t' \
		'ngx_http_cache_turbo_warm_file_prereq_error'
	printf '\n'
	extract_function "$ADMIN_SRC" 'static ngx_int_t' \
		'ngx_http_cache_turbo_warm_file_schedule_error'
	printf '\n'
	extract_function "$ADMIN_SRC" 'static ngx_int_t' \
		'ngx_http_cache_turbo_warm_file_disabled_error'
	printf '\n'
	# CT-STATS-OUTCOMES: the memcached failure-reason split shared by the
	# GET reader and the SET/DELETE drain (framed error line or failure
	# status = other, anything else = protocol), tested directly. It must
	# precede read_drain, which calls it.
	extract_function "$MC_SRC" 'static ngx_uint_t' \
		ngx_http_cache_turbo_mc_error_reason
	printf '\n'
	for fn in \
		ngx_http_cache_turbo_mc_backoff_fail \
		ngx_http_cache_turbo_mc_write \
		ngx_http_cache_turbo_mc_read_drain \
		ngx_http_cache_turbo_mc_get_finish \
		ngx_http_cache_turbo_mc_op_fail \
		ngx_http_cache_turbo_mc_l2_account; do
		extract_function "$MC_SRC" 'static void' "$fn"
		printf '\n'
	done
	awk -v source_name="$MC_SRC" '
        /^#define NGX_HTTP_CACHE_TURBO_MC_(MAX_VALUE|MAX_REPLY|RETIRED)[[:space:]]/ {
            printf "#line %d \"%s\"\n", NR, source_name
            emit = 1
        }
        emit { print; emit = /\\$/ }
    ' "$MC_SRC"
	printf '\n'
	extract_function "$MC_SRC" 'static ngx_int_t' ngx_http_cache_turbo_mc_fill
	printf '\n'
	# CT-SSCAN-TERMINATE-LEAK: the real tagpurge and await-token definitions,
	# lifted verbatim from the header. The awaited UNLINK's completion in
	# purge.c is extracted below and reads both; copying their fields by hand
	# would let the mock drift from production silently.
	extract_struct "$HDR_SRC" 'ngx_http_cache_turbo_tagpurge_t'
	printf '\n'
	extract_struct "$HDR_SRC" 'ngx_http_cache_turbo_tagpurge_await_t'
	printf '\n'
	# TODO-UNLINK-REPLY-WINDOW: walk_suspend is the API a page callback uses to
	# park its walk, and the suspension assertions drive read_sscan through it.
	# Non-static and ngx_int_t, so it needs its own extraction.
	extract_function "$REDIS_SRC" 'ngx_int_t' \
		ngx_http_cache_turbo_redis_walk_suspend
	printf '\n'
	# CT-SSCAN-TERMINATE-LEAK: the shared connection disarm. static ngx_int_t,
	# so it needs its own extraction, and it must precede walk_detach and
	# walk_finish, both of which call it.
	extract_function "$REDIS_SRC" 'static ngx_int_t' \
		ngx_http_cache_turbo_redis_walk_disarm_conn
	printf '\n'
	# CT-STATS-OUTCOMES: the Redis refused-reply reason (one complete error
	# line = other, anything else = protocol); read_sscan calls it.
	extract_function "$REDIS_SRC" 'static ngx_uint_t' \
		ngx_http_cache_turbo_redis_error_reason
	printf '\n'
	# error_line_ready delegates to line_end (CT-REDIS-ERROR-LINE-READY-DEDUP).
	extract_function "$REDIS_SRC" 'static ngx_int_t' \
		ngx_http_cache_turbo_redis_line_end
	printf '\n'
	# The error-line wait read_drain consults when frame() asks for more
	# bytes: a bad ending already buffered is refused, not waited on.
	extract_function "$REDIS_SRC" 'static ngx_int_t' \
		ngx_http_cache_turbo_redis_error_line_ready
	printf '\n'
	# Keep the existing SSCAN reader tests in control of the fill result.
	printf '#define ngx_http_cache_turbo_redis_fill ngx_test_redis_fill\n'
	for fn in \
		ngx_http_cache_turbo_redis_backoff_fail \
		ngx_http_cache_turbo_redis_read_drain \
		ngx_http_cache_turbo_redis_walk_detach \
		ngx_http_cache_turbo_redis_sscan_advance \
		ngx_http_cache_turbo_redis_sscan_resume \
		ngx_http_cache_turbo_redis_read_sscan \
		ngx_http_cache_turbo_redis_walk_finish \
		ngx_http_cache_turbo_redis_get_finish \
		ngx_http_cache_turbo_redis_lock_finish \
		ngx_http_cache_turbo_redis_op_fail \
		ngx_http_cache_turbo_redis_l2_account; do
		extract_function "$REDIS_SRC" 'static void' "$fn"
		printf '\n'
	done
	printf '#undef ngx_http_cache_turbo_redis_fill\n'
	extract_function "$REDIS_SRC" 'static ngx_int_t' ngx_http_cache_turbo_redis_fill
	printf '\n'
	# CT-SCANDEL-TERMINATE-LEAK: the SCAN-del walk's entry point. Non-static
	# and ngx_int_t, so it needs its own extraction, and it must follow
	# walk_detach, whose address it registers. Extracting it rather than
	# hand-modelling the registration is the whole point: a hand-written
	# "does scan_del register a cleanup?" assertion would pass forever
	# regardless of what production does.
	extract_function "$REDIS_SRC" 'ngx_int_t' \
		ngx_http_cache_turbo_redis_scan_del
	printf '\n'
	# CT-STATS-OUTCOMES-L2: both drivers' object/marker GET launchers, so the
	# test pins which ctx bit each NGX_DECLINED sets (l2_launch_failed for
	# every post-enable allocation, encode, attach or launch failure,
	# l2_backoff_skipped for the backoff window, neither when L2 is off).
	# req_attach must follow walk_detach, whose address it registers.
	extract_function "$REDIS_SRC" 'static ngx_int_t' \
		ngx_http_cache_turbo_redis_req_attach
	printf '\n'
	extract_function "$REDIS_SRC" 'ngx_int_t' \
		ngx_http_cache_turbo_redis_get
	printf '\n'
	extract_function "$MC_SRC" 'static ngx_int_t' \
		ngx_http_cache_turbo_memcached_get
	printf '\n'
	# CT-SSCAN-TERMINATE-LEAK: the awaited UNLINK's completion and the r->pool
	# cleanup that neutralizes it. Extracted AFTER sscan_resume, which the
	# completion's request-is-gone arm now calls through the token's mirrored
	# continuation -- the deferred teardown walk_detach hands off to.
	#
	# page_settle is NOT extracted: it walks the member array and issues the
	# SREM, needing the whole L2 surface, and the arm under test returns
	# before reaching it. The test file supplies a counting stub instead.
	for fn in \
		ngx_http_cache_turbo_tag_purge_page_unlinked \
		ngx_http_cache_turbo_tag_purge_await_gone; do
		extract_function "$PURGE_SRC" 'static void' "$fn"
		printf '\n'
	done
	printf '#pragma GCC diagnostic push\n#pragma GCC diagnostic ignored "-Wunused-parameter"\n#define NGX_HTTP_CACHE_TURBO_TEST_FAULTS 1\n'
	extract_function "$REDIS_SRC" 'static ngx_int_t' ngx_http_cache_turbo_redis_check_backoff
	printf '\n'
	extract_struct "$HDR_SRC" ngx_http_cache_turbo_l2_store_ack_t
	extract_function "$FILTER_SRC" ngx_int_t ngx_http_cache_turbo_l2_track_store
	extract_function "$REDIS_SRC" 'ngx_int_t' ngx_http_cache_turbo_redis_set
	printf '\n'
	extract_function "$MC_SRC" 'static ngx_int_t' ngx_http_cache_turbo_mc_check_backoff
	printf '\n'
	extract_function "$MC_SRC" 'static ngx_int_t' ngx_http_cache_turbo_memcached_set
	printf '\n#undef NGX_HTTP_CACHE_TURBO_TEST_FAULTS\n#pragma GCC diagnostic pop\n'
	extract_function "$SHM_SRC" 'ngx_uint_t' ngx_http_cache_turbo_marker_gen_newer
	printf '\n'
	extract_function "$MC_SRC" 'static ngx_uint_t' ngx_http_cache_turbo_mc_marker_newer
	printf '\n'
} >"$OUT"

# UBSan instruments the signed promotion in this duplicate reader. Keep
# those fixture-only branches off the native blob coverage report.
fixture_line="$(( $(wc -l < "$OUT") + 2 ))"
extract_function "$BLOB_SRC" uint16_t ngx_http_cache_turbo_get_u16 \
	"$fixture_line" >>"$OUT"

{
	extract_function "$BLOB_SRC" uint32_t ngx_http_cache_turbo_get_u32
	extract_function "$HDR_INT" 'static ngx_inline const u_char *' ngx_http_cache_turbo_publication
	extract_function "$MC_SRC" 'static ngx_int_t' ngx_http_cache_turbo_mc_retire_matches
	extract_function "$MC_SRC" 'static ngx_int_t' ngx_http_cache_turbo_mc_cas_token
	printf '\n'
	extract_function "$MC_SRC" 'static void' ngx_http_cache_turbo_mc_store_marker
	printf '\n#undef ngx_log_error\n#define ngx_log_error ngx_test_marker_log_error\n'
	extract_function "$MC_SRC" 'static void' ngx_http_cache_turbo_mc_read_marker
	printf '\n#undef ngx_log_error\n#define ngx_log_error ngx_test_log_error\n'
	extract_function "$MC_SRC" 'ngx_int_t' ngx_http_cache_turbo_memcached_set_marker
	printf '\n'
	printf '#line 1 "%s"\n' "$DIR/test_error_helpers.c"
} >>"$OUT"

for define_name in \
	NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC \
	NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC_LEN \
	NGX_HTTP_CACHE_TURBO_L2ENV_LEN; do
	if ! grep -qE "^#define ${define_name}[[:space:]]" "$OUT"; then
		echo "✗ failed to extract define $define_name" >&2
		rm -f "$OUT"
		exit 1
	fi
done

for symbol in \
	ngx_http_cache_turbo_l2env_strip \
	ngx_http_cache_turbo_warm_file_prereq_error \
	ngx_http_cache_turbo_warm_file_schedule_error \
	ngx_http_cache_turbo_warm_file_disabled_error \
	ngx_http_cache_turbo_mc_error_reason \
	ngx_http_cache_turbo_mc_backoff_fail \
	ngx_http_cache_turbo_mc_write \
	ngx_http_cache_turbo_mc_read_drain \
	ngx_http_cache_turbo_mc_fill \
	ngx_http_cache_turbo_mc_get_finish \
	ngx_http_cache_turbo_mc_op_fail \
	ngx_http_cache_turbo_mc_l2_account \
	ngx_http_cache_turbo_marker_gen_newer \
	ngx_http_cache_turbo_mc_marker_newer \
	ngx_http_cache_turbo_mc_cas_token \
	ngx_http_cache_turbo_mc_store_marker \
	ngx_http_cache_turbo_mc_read_marker \
	ngx_http_cache_turbo_memcached_set_marker \
	ngx_http_cache_turbo_redis_backoff_fail \
	ngx_http_cache_turbo_redis_read_drain \
	ngx_http_cache_turbo_redis_fill \
	ngx_http_cache_turbo_redis_walk_detach \
	ngx_http_cache_turbo_redis_walk_disarm_conn \
	ngx_http_cache_turbo_redis_error_reason \
	ngx_http_cache_turbo_redis_line_end \
	ngx_http_cache_turbo_redis_error_line_ready \
	ngx_http_cache_turbo_redis_sscan_advance \
	ngx_http_cache_turbo_redis_sscan_resume \
	ngx_http_cache_turbo_redis_walk_suspend \
	ngx_http_cache_turbo_redis_read_sscan \
	ngx_http_cache_turbo_redis_walk_finish \
	ngx_http_cache_turbo_redis_get_finish \
	ngx_http_cache_turbo_redis_lock_finish \
	ngx_http_cache_turbo_redis_op_fail \
	ngx_http_cache_turbo_redis_l2_account \
	ngx_http_cache_turbo_redis_scan_del \
	ngx_http_cache_turbo_redis_req_attach \
	ngx_http_cache_turbo_redis_get \
	ngx_http_cache_turbo_memcached_get \
	ngx_http_cache_turbo_tag_purge_page_unlinked \
	ngx_http_cache_turbo_tag_purge_await_gone; do
	if ! grep -qF "$symbol(" "$OUT"; then
		echo "✗ failed to extract $symbol" >&2
		rm -f "$OUT"
		exit 1
	fi
done

for struct_name in \
	ngx_http_cache_turbo_tagpurge_t \
	ngx_http_cache_turbo_tagpurge_await_t; do
	if ! grep -qF "} $struct_name;" "$OUT"; then
		echo "✗ failed to extract struct $struct_name" >&2
		rm -f "$OUT"
		exit 1
	fi
done

# CT-STATS-VHOST-BACKEND drift guard. The shim mirrors the L2 reason enum, the
# first-wins setter macro and the two vhost counter structs VERBATIM from the
# real headers (the sliced bodies compile against the shim, not internal.h or
# module.h). Compare them here so a renumbered reason, an added counter or a
# changed first-wins rule fails the extraction instead of testing a stale copy.
SHIM="$DIR/ngx_shim_error_helpers.h"

l2_reason_text() {
	awk '
        /^enum \{$/ { buf = $0 ORS; inblk = 1; next }
        inblk { buf = buf $0 ORS
                if ($0 == "};") { if (buf ~ /L2_REASON_NONE/) printf "%s", buf
                                  inblk = 0; buf = "" } }
    ' "$1"
	awk '
        /^#define ngx_http_cache_turbo_l2_reason\(/ { p = 1 }
        p { print }
        p && /while \(0\)$/ { exit }
    ' "$1"
}

check_mirror() {
	label="$1"
	real="$2"
	mirror="$3"
	if [ -z "$real" ]; then
		echo "✗ $label not found in the real header" >&2
		rm -f "$OUT"
		exit 1
	fi
	if [ "$real" != "$mirror" ]; then
		echo "✗ $label drifted between the real header and $SHIM" >&2
		rm -f "$OUT"
		exit 1
	fi
}

check_mirror 'L2 reason enum and first-wins macro' \
	"$(l2_reason_text "$HDR_INT")" "$(l2_reason_text "$SHIM")"
for struct_name in \
	ngx_http_cache_turbo_vhost_backend_t \
	ngx_http_cache_turbo_reach_event_t \
	ngx_http_cache_turbo_vhost_reach_t \
	ngx_http_cache_turbo_vhost_slot_t; do
	check_mirror "$struct_name" \
		"$(extract_struct "$HDR_SRC" "$struct_name" | tail -n +2)" \
		"$(extract_struct "$SHIM" "$struct_name" | tail -n +2)"
done
# CT-STATS-REACHABILITY-LOG: backend indices and the bucket queue's size.
reach_defines='^#define NGX_HTTP_CACHE_TURBO_REACH_(REDIS|MEMCACHED|ORIGIN|BACKENDS|QUEUE|TRANSPORT) '
check_mirror 'reachability backend indices and queue capacity' \
	"$(grep -E "$reach_defines" "$HDR_SRC")" \
	"$(grep -E "$reach_defines" "$SHIM")"

mutate_exact() {
	from="$1"
	to="$2"
	label="$3"
	escaped_to="${to//&/\\&}"

	if [ "$(grep -cF "$from" "$OUT")" -ne 1 ]; then
		echo "✗ $label mutation did not find exactly one production site" >&2
		rm -f "$OUT"
		exit 1
	fi
	sed -i "s|$from|$escaped_to|" "$OUT"
}

mutate_function_exact() {
	name="$1"
	from="$2"
	to="$3"
	label="$4"
	escaped_to="${to//&/\\&}"
	body=$(sed -n "/^${name}(/,/^}/p" "$OUT")

	if [ "$(grep -cF "$from" <<<"$body")" -ne 1 ]; then
		echo "✗ $label mutation did not find exactly one site in $name" >&2
		rm -f "$OUT"
		exit 1
	fi
	sed -i "/^${name}(/,/^}/ s|$from|$escaped_to|" "$OUT"
}

mutate_function_block_exact() {
	name="$1"
	marker="$2"
	from="$3"
	to="$4"
	label="$5"
	escaped_to="${to//&/\\&}"
	body=$(sed -n "/^${name}(/,/^}/p" "$OUT")
	block=$(sed -n "/$marker/,/return;/p" <<<"$body")

	if [ "$(grep -cF "$from" <<<"$block")" -ne 1 ]; then
		echo "✗ $label mutation did not find exactly one site" >&2
		rm -f "$OUT"
		exit 1
	fi
	sed -i "/^${name}(/,/^}/ { /$marker/,/return;/ s|$from|$escaped_to|; }" \
		"$OUT"
}

if [ "${CTRL_ERROR_HELPERS_WARM_STATUS:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_warm_file_prereq_error \
		'ngx_http_cache_turbo_send_json(r, NGX_HTTP_INTERNAL_SERVER_ERROR,' \
		'ngx_http_cache_turbo_send_json(r, NGX_HTTP_OK,' 'warm status'
fi

if [ "${CTRL_ERROR_HELPERS_WARM_DISABLED_STATUS:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_warm_file_disabled_error \
		'ngx_http_cache_turbo_send_json(r, NGX_HTTP_FORBIDDEN,' \
		'ngx_http_cache_turbo_send_json(r, NGX_HTTP_OK,' \
		'warm disabled status'
fi

if [ "${CTRL_ERROR_HELPERS_WARM_BODY:-0}" = 1 ]; then
	mutate_exact 'and have an available/default thread pool' \
		'or have an available/default thread pool' 'warm body'
fi

if [ "${CTRL_ERROR_HELPERS_MC_CONSUME:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_mc_backoff_fail \
		'op->unconnected = 0;' 'op->unconnected = 1;' \
		'memcached consume-once'
fi

if [ "${CTRL_ERROR_HELPERS_MC_WRITE_PREARM:-0}" = 1 ]; then
	target='                      "cache_turbo: memcached write timed out");'
	if [ "$(grep -cF "$target" "$OUT")" -ne 1 ]; then
		echo '✗ memcached write-prearm mutation lost its timeout site' >&2
		exit 1
	fi
	sed -i "/cache_turbo: memcached write timed out/a\\
        ngx_http_cache_turbo_mc_backoff_arm(\&op->clcf->redis_addr,\\
            op->clcf->redis_connect_backoff);" "$OUT"
fi

if [ "${CTRL_ERROR_HELPERS_MC_RESULT:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_mc_op_fail \
		'ngx_http_cache_turbo_mc_get_finish(op, NGX_ERROR, NULL, 0);' \
		'ngx_http_cache_turbo_mc_get_finish(op, NGX_OK, NULL, 0);' \
		'memcached GET result'
fi

if [ "${CTRL_ERROR_HELPERS_MC_CALLBACK:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_mc_op_fail \
		'if (op->request)' 'if (0 && op->request)' \
		'memcached completion callback'
fi

if [ "${CTRL_ERROR_HELPERS_MC_DRAIN_FAIL:-0}" = 1 ]; then
	mutate_function_block_exact ngx_http_cache_turbo_mc_read_drain \
		'if (n == NGX_ERROR || n == 0) {' \
		'ngx_http_cache_turbo_mc_backoff_fail(op);' '(void) op;' \
		'memcached read-drain failure ownership'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_CONSUME:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_backoff_fail \
		'op->unconnected = 0;' 'op->unconnected = 1;' 'Redis consume-once'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_SMEMBERS_FAIL:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_walk_finish \
		'ngx_http_cache_turbo_redis_backoff_fail(op);' '(void) op;' \
		'Redis walk-finish zero-byte failure'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_DRAIN_CLEAR:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_read_drain \
		'op->unconnected = 0;' 'op->unconnected = 1;' \
		'Redis drain first-byte clear'
fi

# CT-SSCAN-TERMINATE-LEAK controls. The detached teardown is a GUARD with five
# distinct exits, and each gets its own mutation: covering only the primary one
# is not coverage of the guard.
#
#   DETACH_REQUEST  - walk_detach must CLEAR op->request (the dangling pointer)
#   DETACH_TEARDOWN - walk_detach's unsuspended arm must reach op_done
#   DETACH_DEFER    - walk_detach's SUSPENDED arm must NOT tear down inline
#   FINISH_DETACHED - walk_finish's detached guard must skip cb + finalize
#   RESUME_DETACHED - sscan_resume's detached arm must op_done, not walk_finish
#
# Mutations compile the whole guard OFF (`0 &&`) or neutralize the statement,
# rather than substituting a constant, so no variable becomes unused and
# -Werror stays satisfied.
if [ "${CTRL_ERROR_HELPERS_REDIS_DETACH_REQUEST:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_walk_detach \
		'op->request = NULL;' '(void) 0;' 'Redis detach clears op->request'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_DETACH_TEARDOWN:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_walk_detach \
		'ngx_http_cache_turbo_redis_op_done(op);' '(void) op;' \
		'Redis detach unsuspended teardown'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_DETACH_DEFER:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_walk_detach \
		'if (op->suspended) {' 'if (0 && op->suspended) {' \
		'Redis detach defers a suspended walk'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_FINISH_DETACHED:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_walk_finish \
		'if (op->detached) {' 'if (0 && op->detached) {' \
		'Redis walk-finish detached guard'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_RESUME_DETACHED:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_sscan_resume \
		'if (op->detached) {' 'if (0 && op->detached) {' \
		'Redis sscan-resume detached arm'
fi

# GRIND-C7 controls. read_sscan's `suspended` entry guard is what makes a
# stray event on an UNDISARMABLE suspended connection inert. It has three
# distinct behaviours and each gets its own mutation:
#
#   SUSPENDED_GUARD   - the guard must exist at all: without it a stray read
#                       event falls into walk_finish, which destroys op->pool
#                       under the in-flight UNLINK completion
#   SUSPENDED_TIMEOUT - the guard's timeout arm must CONSUME rev->timedout and
#                       record resume_doomed, not drop the timeout silently
#   SUSPENDED_DOOM    - the guard's timeout arm must DOOM the walk: an expired
#                       read deadline must not let the resume advance
#
# Mutations compile the guard (or its arm) OFF rather than substituting a
# constant, so no variable becomes unused and -Werror stays satisfied.
if [ "${CTRL_ERROR_HELPERS_REDIS_SUSPENDED_GUARD:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_read_sscan \
		'if (op->suspended) {' 'if (0 && op->suspended) {' \
		'Redis SSCAN suspended-walk entry guard'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_SUSPENDED_TIMEOUT:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_read_sscan \
		'rev->timedout = 0;' '(void) rev;' \
		'Redis SSCAN suspended-walk timeout consume'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_SUSPENDED_DOOM:-0}" = 1 ]; then
	mutate_function_block_exact ngx_http_cache_turbo_redis_read_sscan \
		'if (op->suspended) {' \
		'op->resume_doomed = 1;' '(void) op;' \
		'Redis SSCAN suspended-walk timeout doom'
fi

# CT-SSCAN-TERMINATE-LEAK (round 3) controls. walk_detach's SUSPENDED arm tears
# down nothing and defers the walk's whole teardown to its continuation, which
# a terminated request can only reach through the mirror in the await token.
# That mirror is a THREE-part contract and each part gets its own mutation:
#
#   AWAIT_RESUME  - the !alive arm must RUN the mirrored continuation. Without
#                   it the deferred op_done never happens: the leak, back in
#                   full, living inside the fix for it.
#   AWAIT_CONSUME - the !alive arm must CONSUME the mirror. Leaving it set is a
#                   second op_done, double-destroying the walk op's pool.
#   AWAIT_LIVE    - the LIVE arm must consume the mirror too. The two arms are
#                   mutually exclusive and exactly one teardown may survive.
#   AWAIT_DEREG   - the LIVE arm must DEREGISTER the r->pool cleanup. Left
#                   armed, the request's later teardown runs the handler and
#                   clears `alive` through a token whose op pool the
#                   completion's continuation has already destroyed.
#
# Mutations neutralize the statement or compile the call out rather than
# substituting a constant, so no variable becomes unused and -Werror stays
# satisfied.
if [ "${CTRL_ERROR_HELPERS_AWAIT_RESUME:-0}" = 1 ]; then
	mutate_function_block_exact ngx_http_cache_turbo_tag_purge_page_unlinked \
		'if (!aw->alive) {' \
		'resume(rdata, NGX_ERROR);' '(void) rdata;' \
		'terminated await runs the deferred teardown'
fi

if [ "${CTRL_ERROR_HELPERS_AWAIT_CONSUME:-0}" = 1 ]; then
	mutate_function_block_exact ngx_http_cache_turbo_tag_purge_page_unlinked \
		'if (!aw->alive) {' \
		'aw->resume = NULL;' '(void) 0;' \
		'terminated await consumes its continuation mirror'
fi

if [ "${CTRL_ERROR_HELPERS_AWAIT_LIVE:-0}" = 1 ]; then
	# The live arm is delimited by its own unique marker (tp = aw->tp, which
	# only that arm can execute) through the settle call, so the mutation
	# cannot land on the !alive arm's identically-spelled statement.
	mutate_function_block_exact ngx_http_cache_turbo_tag_purge_page_unlinked \
		'tp = aw->tp;' \
		'aw->resume = NULL;' '(void) 0;' \
		'live await consumes its continuation mirror'
fi

if [ "${CTRL_ERROR_HELPERS_AWAIT_DEREG:-0}" = 1 ]; then
	# Same delimiting trick as AWAIT_LIVE: `tp = aw->tp;` is reachable only
	# from the live arm, so the mutation cannot land elsewhere.
	mutate_function_block_exact ngx_http_cache_turbo_tag_purge_page_unlinked \
		'if (aw->cln) {' \
		'aw->cln->handler = NULL;' '(void) 0;' \
		'live await deregisters its r->pool cleanup'
fi

# GRIND-C7 (re-arm) controls. A resumed walk has to put its read event back on
# the poller, and ngx_handle_read_event will NOT do it by itself: it calls
# ngx_add_event only when `!active && !ready`, and the suspension leaves
# active == 0 with a STALE ready == 1 from the reply it already consumed. Two
# distinct obligations, one mutation each:
#
#   RESUME_READY_CLEAR - sscan_advance must CLEAR c->read->ready before
#                        re-arming. Without it ngx_handle_read_event registers
#                        nothing, the next page's reply is never noticed and
#                        the purge stalls until its read timer expires.
#   RESUME_REARM       - the re-arm call must happen at all. Neutralizing the
#                        clear alone cannot catch a deleted ngx_handle_read_event.
#
# Mutations neutralize the statement or compile the call out rather than
# substituting a constant, so no variable becomes unused and -Werror stays
# satisfied.
if [ "${CTRL_ERROR_HELPERS_REDIS_RESUME_READY_CLEAR:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_sscan_advance \
		'c->read->ready = 0;' '(void) c;' \
		'Redis sscan-advance clears stale read readiness'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_RESUME_REARM:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_sscan_advance \
		'if (ngx_handle_read_event(c->read, 0) != NGX_OK) {' \
		'if (0 && ngx_handle_read_event(c->read, 0) != NGX_OK) {' \
		'Redis sscan-advance re-arms the read event'
fi

# CT-SCANDEL-TERMINATE-LEAK controls. The SCAN-del walk parks its request with
# r->main->count++ out of a pool that is NOT a child of r->pool, so a TERMINATE
# frees the request under a live walk. The registration that closes it is a
# THREE-part contract, one mutation each:
#
#   SCANDEL_REGISTER - scan_del must CALL ngx_pool_cleanup_add at all. Without
#                      it op->request dangles and walk_finish drives cb() plus
#                      ngx_http_finalize_request on the freed request.
#   SCANDEL_HANDLER  - the record must carry walk_detach. A record registered
#                      with a NULL handler is not a detach; nginx skips it.
#   SCANDEL_CANCEL   - the launch-failure arm must NEUTRALIZE the record it
#                      just registered. Left armed, the request's later
#                      teardown runs walk_detach against an op whose pool this
#                      arm has already destroyed.
#
# Mutations compile the call out or neutralize the statement rather than
# substituting a constant, so no variable becomes unused and -Werror stays
# satisfied.
if [ "${CTRL_ERROR_HELPERS_REDIS_SCANDEL_REGISTER:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_scan_del \
		'cln = ngx_pool_cleanup_add(r->pool, 0);' \
		'cln = ngx_test_cleanup_add_fails ? NULL : &ngx_test_cleanups[3];' \
		'Redis scan_del registers the request-teardown detach'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_SCANDEL_HANDLER:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_scan_del \
		'cln->handler = ngx_http_cache_turbo_redis_walk_detach;' '(void) 0;' \
		'Redis scan_del arms the record with walk_detach'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_SCANDEL_CANCEL:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_scan_del \
		'cln->handler = NULL;' '(void) 0;' \
		'Redis scan_del cancels its record on a failed launch'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_EXACT_FRAME:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_read_sscan \
		'next != op->rbuf + op->rlen' '0' \
		'Redis SSCAN exact-frame gate'
fi

# GET-WRONG-KEY controls. The L2 key-binding envelope is a FOUR-part gate in
# l2env_strip plus one routing decision in each get_finish, one mutation each:
#
#   L2ENV_DIGEST0  - the digest compare must run at all (compare 0 bytes)
#   L2ENV_DIGEST31 - the digest compare must cover all 32 bytes, not 31
#   L2ENV_MAGIC    - the magic compare must run at all
#   L2ENV_SHORT    - the length gate must run BEFORE any byte is read
#   L2ENV_EMPTY    - an envelope with no payload is refused (<=, not <)
#   MC_L2ENV_REJECT / REDIS_L2ENV_REJECT - a refused value must drop the blob
#
# Mutations shrink a compare length, compile a gate off (`&& 0`) or neutralize
# the statement, so no variable becomes unused and -Werror stays satisfied.
if [ "${CTRL_ERROR_HELPERS_L2ENV_DIGEST0:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_l2env_strip \
		'key_hash, 32)' 'key_hash, 0)' 'L2 envelope digest compare runs'
fi

if [ "${CTRL_ERROR_HELPERS_L2ENV_DIGEST31:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_l2env_strip \
		'key_hash, 32)' 'key_hash, 31)' 'L2 envelope digest compare width'
fi

if [ "${CTRL_ERROR_HELPERS_L2ENV_MAGIC:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_l2env_strip \
		'NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC_LEN) != 0' '0) != 0' \
		'L2 envelope magic compare runs'
fi

if [ "${CTRL_ERROR_HELPERS_L2ENV_SHORT:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_l2env_strip \
		'len <= NGX_HTTP_CACHE_TURBO_L2ENV_LEN)' \
		'len <= NGX_HTTP_CACHE_TURBO_L2ENV_LEN && 0)' \
		'L2 envelope length gate runs'
fi

if [ "${CTRL_ERROR_HELPERS_L2ENV_EMPTY:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_l2env_strip \
		'len <= NGX_HTTP_CACHE_TURBO_L2ENV_LEN)' \
		'len < NGX_HTTP_CACHE_TURBO_L2ENV_LEN)' \
		'L2 envelope refuses an empty payload'
fi

if [ "${CTRL_ERROR_HELPERS_MC_L2ENV_REJECT:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_mc_get_finish \
		'blob_len = 0;' '(void) 0;' 'memcached refused L2 value drops the blob'
fi

if [ "${CTRL_ERROR_HELPERS_REDIS_L2ENV_REJECT:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_redis_get_finish \
		'blob_len = 0;' '(void) 0;' 'Redis refused L2 value drops the blob'
fi

# CT-STATS-VHOST-BACKEND controls. l2_account is the one place a reason becomes
# a counter, and op_done / launch failure both call it, so each leg of the
# contract gets its own mutation:
#
#   L2_OMIT   - the increment must happen at all
#   L2_DOUBLE - the `accounted` latch must stop a second count
#   L2_WRONG  - a reason must land in ITS counter (timeout, not connect)
#   L2_TAG    - the drain's timer expiry must be tagged TIMEOUT (not CONNECT),
#               so a connect timeout is still a timeout
#
# Mutations neutralize the statement, compile the guard off or swap one
# operand, so no variable becomes unused and -Werror stays satisfied.
if [ "${CTRL_ERROR_HELPERS_L2_OMIT:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_mc_l2_account \
		'(void) ngx_atomic_fetch_add(n, 1);' '(void) n;' \
		'memcached l2_account increments'
	mutate_function_exact ngx_http_cache_turbo_redis_l2_account \
		'(void) ngx_atomic_fetch_add(n, 1);' '(void) n;' \
		'Redis l2_account increments'
fi

if [ "${CTRL_ERROR_HELPERS_L2_DOUBLE:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_mc_l2_account \
		'if (op->accounted) {' 'if (0 && op->accounted) {' \
		'memcached l2_account accounted guard'
	mutate_function_exact ngx_http_cache_turbo_redis_l2_account \
		'if (op->accounted) {' 'if (0 && op->accounted) {' \
		'Redis l2_account accounted guard'
fi

if [ "${CTRL_ERROR_HELPERS_L2_WRONG:-0}" = 1 ]; then
	mutate_function_exact ngx_http_cache_turbo_mc_l2_account \
		'n = &b->timeout;' 'n = &b->connect;' \
		'memcached timeout reason lands in connect'
	mutate_function_exact ngx_http_cache_turbo_redis_l2_account \
		'n = &b->timeout;' 'n = &b->connect;' \
		'Redis timeout reason lands in connect'
fi

if [ "${CTRL_ERROR_HELPERS_L2_TAG:-0}" = 1 ]; then
	mutate_function_block_exact ngx_http_cache_turbo_redis_read_drain \
		'if (rev->timedout) {' \
		'NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT' \
		'NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER' \
		'Redis drain timer expiry tag'
fi

echo "✓ extracted terminal error compositions → $(basename "$OUT")"
