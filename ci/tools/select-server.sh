#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/select-server.sh KEY -- turn a key of .github/versions.env into the
# arguments of ci-build.sh and the paths of what it builds.
#
#   ci/tools/select-server.sh ANGIE_VERSION
#
# Prints FLAVOR, VERSION, SERVER_BINARY and SERVER_MODULE (both below
# ${BUILD_ROOT:-.build}), and adds them to $GITHUB_ENV when that is set.
# Env: the keys themselves (.github/scripts/load-versions.sh).
# Exit: 0 decided, 2 unknown key or a key without a value.
set -euo pipefail

key="${1:?usage: select-server.sh KEY}"
case "$key" in
    ANGIE_VERSION) flavor=angie ;;
    NGINX_VERSION | NGINX_STABLE | LEGACY_NGINX_VERSION | OLDSTABLE_NGINX_VERSION) flavor=nginx ;;
    *)
        echo "::error::unknown server $key" >&2
        exit 2
        ;;
esac
version="${!key:-}"
[ -n "$version" ] || {
    echo "::error::$key is not in the environment, load .github/versions.env first" >&2
    exit 2
}

objs="${BUILD_ROOT:-$PWD/.build}/$flavor-$version/objs"
out="$(printf '%s\n' "FLAVOR=$flavor" "VERSION=$version" "SERVER_BINARY=$objs/$flavor" \
    "SERVER_MODULE=$objs/ngx_http_cache_turbo_module.so")"
echo "$out"
[ -z "${GITHUB_ENV:-}" ] || echo "$out" >>"$GITHUB_ENV"
