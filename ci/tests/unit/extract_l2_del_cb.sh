#!/usr/bin/env bash
# Slice both L2 drivers' del_cb, the Redis del_many_cb and everything their
# operation runs through:
# building the command, the write handler, the reply reader and the teardown
# that calls `done`. The op structs come from the drivers too.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$(realpath "$DIR/../../../src")"
REDIS_SRC="$SRC_DIR/ngx_http_cache_turbo_redis.c"
MC_SRC="$SRC_DIR/ngx_http_cache_turbo_memcached.c"
HDR_INT="$SRC_DIR/ngx_http_cache_turbo_internal.h"
OUT="$DIR/generated_l2_del_cb.inc"
TMP="$(mktemp "$OUT.XXXXXX")"
trap 'rm -f "$TMP"' EXIT

die() {
	echo "✗ extract_l2_del_cb: $1" >&2
	rm -f "$OUT"
	exit 1
}

# One definition: the line before `name(` is its return type, the end is the
# first `}` in column 0.
fn() {
	awk -v file="$1" -v name="$2" '
        index($0, name "(") == 1 && prev ~ /^(static )?[a-z_]+( \*)?$/ {
            printf "#line %d \"%s\"\n%s\n", NR - 1, file, prev
            capture = 1
        }
        capture { print }
        capture && $0 == "}" { found = 1; print ""; exit }
        { prev = $0 }
        END { exit !found }
    ' "$1" >>"$TMP" || die "$2 not found in $1"
}

op_struct() {
	awk -v file="$1" -v end="} $2;" '
        /^typedef struct/ { start = NR; buf = "" }
        start { buf = buf $0 ORS }
        start && $0 == end {
            printf "#line %d \"%s\"\n%s\n", start, file, buf
            found = 1
            exit
        }
        /^}/ { start = 0 }
        END { exit !found }
    ' "$1" >>"$TMP" || die "struct $2 not found in $1"
}

# The failure reasons and the first-wins setter.
awk '
    /^enum \{$/ { buf = ""; inblk = 1 }
    inblk { buf = buf $0 ORS }
    inblk && $0 == "};" {
        if (buf ~ /L2_REASON_NONE/) { printf "%s\n", buf; enums++ }
        inblk = 0
    }
    /^#define ngx_http_cache_turbo_l2_reason\(/ { inmac = 1 }
    inmac { print }
    inmac && /while \(0\)$/ { inmac = 0; macros++ }
    END { exit !(enums == 1 && macros == 1) }
' "$HDR_INT" >>"$TMP" || die "L2 reason enum or macro not found in $HDR_INT"

awk '
    /^#define NGX_HTTP_CACHE_TURBO_REDIS_(FRAME_MAX_DEPTH|MAX_MEMBERS|MAX_VALUE|GET_FRAMING_MAX|MAX_REPLY)[ \t]/ {
        inmac = 1; n++
    }
    inmac { print; inmac = /\\$/ }
    END { exit n != 5 }
' "$REDIS_SRC" >>"$TMP" ||
	die "Redis frame limits not found in $REDIS_SRC"

awk '/^#define NGX_HTTP_CACHE_TURBO_REDIS_DEL_CHUNK[ \t]/ { print; n++ }
    END { exit n != 1 }' "$REDIS_SRC" >>"$TMP" ||
	die "UNLINK chunk size not found in $REDIS_SRC"

awk '/^#define NGX_HTTP_CACHE_TURBO_L2ENV_/ { print; n++ }
    END { exit !n }' "$HDR_INT" >>"$TMP" ||
	die "L2 envelope defines not found in $HDR_INT"

op_struct "$REDIS_SRC" ngx_http_cache_turbo_redis_op_t
op_struct "$MC_SRC" ngx_http_cache_turbo_mc_op_t

# The transport and the callees that belong to other operations.
printf '#include "ngx_shim_l2_del_cb_ops.h"\n\n' >>"$TMP"

for name in key lockkey encode_len encode_into resp_len resp_len_line \
	error_reason line_end error_line_ready frame op_done op_fail \
	read_drain write del_cb cmd_many del_many_cb; do
	fn "$REDIS_SRC" "ngx_http_cache_turbo_redis_$name"
done
for name in mc_error_reason mc_op_done mc_op_fail mc_read_drain mc_write \
	memcached_del_cb; do
	fn "$MC_SRC" "ngx_http_cache_turbo_$name"
done

mv "$TMP" "$OUT"
echo "✓ extracted both del_cb operations → $(basename "$OUT")"
