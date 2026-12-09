#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
# Positive and negative controls for the shared versions.env loader.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=ci/tools/versions-env.sh
. "$ROOT/ci/tools/versions-env.sh"

load_versions_env "$ROOT/.github/versions.env"

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
# shellcheck disable=SC2016  # literal command substitution is the attack input
printf 'NGINX_VERSION=1.2.3\nNGINX_VERSION_SHA256=$(false)\n' > "$TMP"
if load_versions_env "$TMP" >/dev/null 2>&1; then
    echo "versions loader accepted executable shell syntax" >&2
    exit 1
fi

# shellcheck disable=SC2016  # literal unterminated attack input
printf 'NGINX_VERSION=$(false)' > "$TMP"
if load_versions_env "$TMP" >/dev/null 2>&1; then
    echo "versions loader accepted malformed unterminated syntax" >&2
    exit 1
fi

printf 'PATH=.' > "$TMP"
if load_versions_env "$TMP" >/dev/null 2>&1; then
    echo "versions loader accepted an unsupported shell-control name" >&2
    exit 1
fi

printf 'NGINX_VERSION=abc-1.2' > "$TMP"
load_versions_env "$TMP"
[ "$NGINX_VERSION" = 'abc-1.2' ] || {
    echo "versions loader skipped the final unterminated pin" >&2
    exit 1
}

echo "versions loader: valid pins accepted, syntax and names constrained"

# Regression guard: workflows must take nginx/Angie pins from versions.env (via
# .github/scripts/load-versions.sh), never assign a literal to a version key.
# A literal goes stale the moment the bump bot moves the pin and breaks every
# consumer (testkit-stage.sh refuses versions absent from versions.env).
pin_literals() {
    # Matches `KEY: "1.2.3"` / `KEY: 1.2.3` / `KEY=1.2.3` for pin-named keys.
    grep -nEH \
        '^[[:space:]]*(NGINX_(VERSION|MAINLINE|STABLE)|LEGACY_NGINX_VERSION|ANGIE_VERSION)[[:space:]]*[:=][[:space:]]*["'"'"']?[0-9]+\.[0-9]+' \
        "$@" || true
}
if [ -z "${PIN_CHECK_FILES:-}" ]; then
    set -- "$ROOT"/.github/workflows/*.yml
else
    # shellcheck disable=SC2086  # intentional word splitting of a test override
    set -- $PIN_CHECK_FILES
fi
hits="$(pin_literals "$@")"
# Shell defaults that duplicate a pin (`${NGINX_STABLE:-1.30.4}`) are the same
# bug in another spelling: they go stale unnoticed.
dflt="$(grep -nEH '\$\{(NGINX_(VERSION|MAINLINE|STABLE)|LEGACY_NGINX_VERSION|ANGIE_VERSION):-[0-9]' \
    "$@" "$ROOT/ci/tools/testkit-stage.sh" "$ROOT/ci/tools/testkit-run.sh" || true)"
hits="$hits${dflt:+${hits:+$'\n'}$dflt}"
if [ -n "$hits" ]; then
    echo "workflow hardcodes a version pin that .github/versions.env owns:" >&2
    echo "$hits" >&2
    exit 1
fi
echo "workflows: no hardcoded nginx/angie version pins"
