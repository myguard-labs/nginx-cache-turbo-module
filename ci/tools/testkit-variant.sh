#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/testkit-variant.sh plain|sanitizer|valgrind|angie -- build the module and
# the probe of nginx-module-testkit into one server and run the scenarios of that
# variant (ci/tools/testkit-scenarios.sh).
#
# The scenarios also run on a server that nothing built, where they must skip: a gate
# that answers "pass" there would hide a build that failed.
#
# Env: TESTKIT_ROOT, TEST_BASE_PORT, NGINX_VERSION, NGINX_STABLE, ANGIE_VERSION.
# Exit: 0 all passed, 2 bad usage, otherwise 1.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
: "${TESTKIT_ROOT:?}" "${TEST_BASE_PORT:?}"
# shellcheck source=ci/tools/testkit-scenarios.sh
. ci/tools/testkit-scenarios.sh

variant="${1:-}"
version="${NGINX_VERSION:?}" flags=() absent="" absent_scenarios=()
case "$variant" in
    plain)
        scenarios=("${TESTKIT_SCENARIOS_PLAIN[@]}")
        absent="${NGINX_STABLE:?}" absent_scenarios=("${TESTKIT_SCENARIOS_ALL[@]}")
        ;;
    sanitizer)
        flags=(--sanitizer)
        scenarios=("${TESTKIT_SCENARIOS_SANITIZED[@]}")
        ;;
    valgrind)
        flags=(--valgrind)
        scenarios=("${TESTKIT_SCENARIOS_VALGRIND[@]}")
        absent="${NGINX_STABLE:?}" absent_scenarios=("${TESTKIT_SCENARIOS_ALL[@]}")
        ;;
    angie)
        flags=(--flavor angie)
        version="${ANGIE_VERSION:?}"
        scenarios=("${TESTKIT_SCENARIOS_ANGIE[@]}")
        absent="$version-unstaged" absent_scenarios=("${TESTKIT_SCENARIOS_ANGIE[@]}")
        ;;
    *) echo "usage: testkit-variant.sh plain|sanitizer|valgrind|angie" >&2; exit 2 ;;
esac

ci/tools/testkit-stage.sh "${flags[@]}" --version "$version"
ci/tools/testkit-run.sh "${flags[@]}" --version "$version" -- "${scenarios[@]}"

if [ "$variant" = plain ]; then
    objs="${BUILD_ROOT:-$PWD/.build}/nginx-$version-testkit/objs"
    out="$(mktemp -d)"
    trap 'rm -rf "${out:?}"' EXIT
    for name in test_stats_vhost_registry test_stats_vhost_cache test_stats_endpoint; do
        port=()
        [ "$name" != test_stats_endpoint ] || port=(--port "$TEST_BASE_PORT")
        python3 "ci/tests/$name.py" --nginx-binary "$objs/nginx" \
            --module "$objs/ngx_http_cache_turbo_module.so" \
            --testkit-module "$objs/ngx_http_test_ref_module.so" "${port[@]}" --output "$out/$name"
    done
fi

if [ -n "$absent" ]; then
    ci/tools/testkit-run.sh "${flags[@]}" --expect-skip --version "$absent" -- "${absent_scenarios[@]}"
fi
echo "testkit-variant: $variant passed"
