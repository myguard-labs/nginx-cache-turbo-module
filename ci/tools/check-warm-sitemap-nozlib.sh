#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/check-warm-sitemap-nozlib.sh -- WS-GZIP-NOZLIB-CI.
#
# Proves, with real dynamic-module builds and `nginx -t`, how a gzip
# cache_turbo_warm_sitemap behaves per zlib flavour of the host nginx:
#
#   nozlib    nginx without zlib (NGX_ZLIB unset): module has no inflate*,
#             load_module + plain config OK, a .gz sitemap is refused.
#   nogunzip  nginx --with-zlib=<source> without http_gunzip_module (the
#             binary keeps only the zlib objects it calls, so no inflate*):
#             the config defines NGX_HTTP_CACHE_TURBO_NO_GUNZIP, the .so has
#             0 undefined inflate*, load_module + plain config OK, a .gz
#             sitemap is refused.
#   gunzip    control: nginx with system zlib (http_gzip), module keeps its
#             inflate* references (so the nm assertion above is not vacuous)
#             and a .gz sitemap is accepted.
#
# Why a bundled zlib and not just "no zlib": libcrypto pulls libz.so, which
# hides a missing inflate at load time on Debian/Ubuntu (lessons c1258);
# only a --with-zlib=<source> nginx without gunzip reproduces it.
#
# usage: check-warm-sitemap-nozlib.sh [stage...]   (default: nozlib nogunzip gunzip)
# env:   NOZLIB_WORK  scratch dir (default: mktemp -d, removed on exit)
#        MODULE_DIR   module checkout (default: $PWD)
#        NOZLIB_PORT  listen port in the test configs (default 28911, must
#                     stay outside the CI range 18870-18999)

set -euo pipefail

MODULE_DIR="$(realpath -- "${MODULE_DIR:-$PWD}")"
# shellcheck source=ci/tools/versions-env.sh
. "$MODULE_DIR/ci/tools/versions-env.sh"
load_versions_env "$MODULE_DIR/.github/versions.env"
PORT="${NOZLIB_PORT:-28911}"
ZLIB_VERSION=1.3.1

if [ -n "${NOZLIB_WORK:-}" ]; then
    WORK=$(realpath -m -- "$NOZLIB_WORK")
    mkdir -p "$WORK"
else
    WORK=$(mktemp -d)
    trap 'rm -rf "${WORK:?}"' EXIT
fi

fail() { echo "FAIL: $*" >&2; exit 1; }

# nginx source + zlib source, both digest-pinned.
NGX_TGZ="$WORK/nginx-${NGINX_VERSION}.tar.gz"
bash "$MODULE_DIR/.github/scripts/fetch-verify.sh" \
    "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
    "$NGINX_VERSION_SHA256" "$NGX_TGZ"
ZLIB_TGZ="$WORK/zlib-${ZLIB_VERSION}.tar.gz"
curl -fSL --retry 3 --retry-delay 2 --connect-timeout 30 --max-time 300 \
    -o "$ZLIB_TGZ" "https://zlib.net/fossils/zlib-${ZLIB_VERSION}.tar.gz"
bash "$MODULE_DIR/ci/tools/verify-download.sh" "$ZLIB_TGZ"
tar -xzf "$ZLIB_TGZ" -C "$WORK"

build() { # stage configure-args...
    local stage=$1 b
    shift
    b="$WORK/b-$stage"
    rm -rf "${b:?}"
    mkdir -p "$b"
    tar -xzf "$NGX_TGZ" -C "$b"
    (
        cd "$b/nginx-${NGINX_VERSION}"
        ./configure --prefix="$b/prefix" --with-threads --with-compat \
            --without-http_rewrite_module \
            --add-dynamic-module="$MODULE_DIR" "$@" >"$b/configure.log" 2>&1 \
            || { tail -20 "$b/configure.log" >&2; exit 1; }
        make -j"$(nproc)" >"$b/build.log" 2>&1 \
            || { tail -30 "$b/build.log" >&2; exit 1; }
    ) || fail "$stage: nginx build"
}

und_inflate() { # so -> count of undefined inflate* symbols
    local syms
    syms=$(nm -D --undefined-only "$1") || return 1
    printf '%s\n' "$syms" | grep -c ' inflate' || true
}

check() { # stage expect: nozlib|nogunzip|gunzip
    local stage=$1 b p so n out
    b="$WORK/b-$stage/nginx-${NGINX_VERSION}"
    p="$WORK/b-$stage/prefix"
    so="$b/objs/ngx_http_cache_turbo_module.so"
    mkdir -p "$p/logs" "$p/conf" "$p/warm"
    [ -f "$so" ] || fail "$stage: no module .so"

    n=$(und_inflate "$so") || fail "$stage: nm failed on module .so"
    echo "$stage: undefined inflate* in .so = $n"
    case "$stage" in
        gunzip) [ "$n" -gt 0 ] || fail "$stage: control has no inflate* (nm assertion is vacuous)" ;;
        *) [ "$n" -eq 0 ] || fail "$stage: .so still references $n inflate* symbol(s)" ;;
    esac

    cat >"$p/conf/plain.conf" <<C
load_module $so;
error_log $p/logs/error.log;
pid $p/logs/nginx.pid;
events {}
http { server { listen 127.0.0.1:$PORT; server_name a.test; location / { } } }
C
    cat >"$p/conf/gz.conf" <<C
load_module $so;
error_log $p/logs/error.log;
pid $p/logs/nginx.pid;
events {}
http { server { listen 127.0.0.1:$PORT; server_name a.test;
  cache_turbo_warm_dir $p/warm;
  location / { cache_turbo_warm_sitemap sitemap.xml.gz; } } }
C
    T_RC=0
    out=$("$b/objs/nginx" -p "$p" -t -c "$p/conf/plain.conf" 2>&1) || T_RC=$?
    echo "$out"
    [ "$T_RC" -eq 0 ] || fail "$stage: load_module + plain config rc=$T_RC"

    T_RC=0
    out=$("$b/objs/nginx" -p "$p" -t -c "$p/conf/gz.conf" 2>&1) || T_RC=$?
    echo "$out"
    if [ "$stage" = gunzip ]; then
        [ "$T_RC" -eq 0 ] || fail "$stage: .gz sitemap refused by a gunzip build (rc=$T_RC)"
    else
        [ "$T_RC" -ne 0 ] || fail "$stage: .gz sitemap accepted without inflate support"
        grep -q 'is a gzip sitemap, but this module was built without zlib inflate support' <<<"$out" \
            || fail "$stage: .gz refusal lacks the expected config error"
    fi
    echo "OK $stage"
}

stages=("$@")
[ "${#stages[@]}" -gt 0 ] || stages=(nozlib nogunzip gunzip)

for s in "${stages[@]}"; do
    case "$s" in
        nozlib)   build nozlib --without-http_gzip_module ;;
        nogunzip) build nogunzip --with-zlib="$WORK/zlib-${ZLIB_VERSION}" ;;
        gunzip)   build gunzip ;;
        *) fail "unknown stage $s" ;;
    esac
    check "$s"
done
echo "check-warm-sitemap-nozlib: all stages passed (${stages[*]})"
