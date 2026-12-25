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
        '^[[:space:]]*(NGINX_(VERSION|MAINLINE|STABLE)|(LEGACY|OLDSTABLE)_NGINX_VERSION|ANGIE_VERSION)[[:space:]]*[:=][[:space:]]*["'"'"']?[0-9]+\.[0-9]+' \
        "$@" || true
}
# Lowercase action inputs (`nginx-version: 1.31.10`, `angie_version: 1.12.6`).
# `nginx-version: ${{ env.NGINX_VERSION }}` has no digit after the colon, so it
# stays legal. The key must name nginx/angie/mainline/stable/legacy, so a tool
# version such as `semgrep-version: 1.169.0` is not a pin this file owns.
input_literals() {
    grep -nEH \
        '^[[:space:]-]*[a-z0-9_-]*(nginx|angie|mainline|stable|legacy)[a-z0-9_-]*version[[:space:]]*:[[:space:]]*["'"'"']?[0-9]+\.[0-9]+' \
        "$@" || true
}
# Literal nginx/Angie versions inside a `matrix:` block, as a mapping value, a
# list item or a flow-list element, including an inline `matrix: { nginx: [..] }`.
# nginx and Angie versions are 1.N.M and the owning key names nginx, angie,
# mainline, stable, legacy or is a bare `version`; a `go-version: [1.24.0]` or
# gcc 14.2.0 matrix is a tool version this file does not own. The matrix block
# ends at the first non-blank line at or left of its key.
# Ownership is indent-scoped: a stack of keys by column, so a list item, a
# nested key or a continuation line belongs to the nearest enclosing key and an
# `include:`/`exclude:` entry never inherits a sibling's `nginx:` key. A flow
# list spanning several lines is covered the same way (its continuation lines
# are indented under the key). Documented limits, each proven by a control:
# YAML anchors/aliases are not resolved (`nginx: *pins` is clean, the literal
# behind `&pins` outside the matrix is not seen; `nginx: &p [1.30.4]` inside the
# matrix is a hit), and a flow list whose continuation lines are not indented
# deeper than their key is not valid block YAML and is not followed.
matrix_literals() {
    local f
    for f in "$@"; do
        awk -v file="$f" -v q="'" '
            function indent(l) { match(l, /^[ ]*/); return RLENGTH }
            function drop_from(pos,   p) {
                for (p in K) if (p + 0 >= pos) delete K[p]
            }
            function owner(   p, best, bk) {
                best = -1; bk = ""
                for (p in K) if (p + 0 > best) { best = p + 0; bk = K[p] }
                return bk
            }
            BEGIN {
                own = "(nginx|angie|mainline|stable|legacy)"
                lit = "(^|[^0-9.])1\\.[0-9]+\\.[0-9]+"
                qc = "[\"" q "]"
                # A mapping key is a bare word followed by `:` and a space, tab,
                # flow-collection opener or end of line, or a matched-pair quoted string (spaces
                # allowed) followed by `:` (JSON style `"k":v` is valid in a
                # flow mapping). A scalar such as `- http://host/x` or
                # `- "a:b"` is not a key and never changes the owner stack. A
                # trailing CR (CRLF file) counts as end of line. Documented
                # limit: a quoted key with an escaped or doubled quote
                # (`"a\"b":` or a key with a doubled apostrophe) or an empty one is not recognised.
                # Documented limit: flow depth is not tracked, so the no-space quoted form
                # (`"a":1.30.4`) is also taken as a key in block context, where it is invalid
                # YAML that GitHub rejects; a pin written that way is not seen.
                bare = "[A-Za-z0-9_-]+"
                dq = "\"[^\"]+\""
                sq = q "[^" q "]+" q
                keyre = "^[ -]*((" bare "[ ]*:([ \t\r[{]|$))|((" dq "|" sq ")[ ]*:))"
                keyonly = "^(" bare "|" dq "|" sq ")"
            }
            /^[[:space:]]*#/ { next }
            /^[[:space:]]*$/ { next }
            {
                ind = indent($0)
                if (inm && ind <= mind) { inm = 0; split("", K) }
                start = 0
                if (!inm && $0 ~ /^[[:space:]]*matrix[[:space:]]*:/) {
                    inm = 1; mind = ind; start = 1; split("", K)
                }
                if (!inm) next
                # Drop only the GitHub expression spans; a literal listed next
                # to one is still a pin.
                line = $0
                gsub(/\$\{\{([^}]|\}[^}])*\}\}/, "", line)
                # Keys deeper than this line belong to an earlier sibling.
                drop_from(ind + 1)
                curkey = ""
                if (match(line, keyre)) {
                    curkey = line
                    sub(/^[ -]*/, "", curkey)
                    kpos = length(line) - length(curkey)
                    if (match(curkey, keyonly)) curkey = substr(curkey, 1, RLENGTH)
                    # Strip only the enclosing quote pair, never one inside.
                    if (curkey ~ ("^" qc) && curkey ~ (qc "$")) curkey = substr(curkey, 2, length(curkey) - 2)
                    if (!start) { drop_from(kpos); K[kpos] = curkey }
                } else if (!start) {
                    curkey = owner()
                }
                if (start) curkey = ""
                if (line !~ lit) next
                inline = (line ~ (own "[A-Za-z0-9_-]*" qc "?[ ]*:[^:}]*1\\.[0-9]+\\.[0-9]+")) ||
                    (line ~ ("[{, ]" qc "?version" qc "?[ ]*:[^:}]*1\\.[0-9]+\\.[0-9]+"))
                # A flow-mapping item (`- { go-version: 1.24.0 }`) names its own
                # keys, which `inline` already checks; the enclosing key is not
                # its owner.
                flowmap = (line ~ /^[ -]*\{/)
                keyed = (!start && !flowmap && (curkey ~ own || curkey == "version"))
                if (inline || keyed) print file ":" NR ":" $0
            }' "$f"
    done
}
# `--version 1.31.10` / `--version=1.31.10` arguments of the testkit stage/run
# scripts (their only consumers, which refuse versions absent from
# versions.env), or of any command naming nginx/angie. The context
# is read over the whole command: a backslash-continued command or a folded
# `run: >` block, so the version argument may
# precede the nginx/angie word on a later continuation line. A
# non-nginx tool (`semgrep --version 1.169.0`) is not a pin this file owns.
# Limits, each pinned by a control: a folded block is treated as one command
# even where YAML keeps newlines (over-approximation, it can only flag a
# literal sitting in the same block as a testkit/nginx/angie word), and a
# command substitution that spans lines without a backslash is not joined.
version_args() {
    local f
    for f in "$@"; do
        awk -v file="$f" -v q="'" '
            BEGIN {
                arg = "--version[ =]+[\"" q "]?1\\.[0-9]+\\.[0-9]+"
                ctx = "(testkit-(stage|run)\\.sh|nginx|angie)"
                fold = -1
            }
            function flush(   i) {
                if (here) for (i = 1; i <= n; i++) print hit[i]
                here = 0; n = 0
            }
            {
                blank = ($0 ~ /^[ ]*$/)
                match($0, /^[ ]*/)
                ind = RLENGTH
                # A folded scalar (`run: >-`) is one command: its lines are
                # joined until a line at or left of the key ends the block.
                if (fold >= 0 && !blank && ind <= fold) { flush(); fold = -1 }
                if (tolower($0) ~ ctx) here = 1
                if ($0 ~ arg) hit[++n] = file ":" NR ":" $0
                if (fold < 0 && $0 ~ /:[ ]*>[0-9+-]*[ ]*(#.*)?$/) {
                    k = $0
                    sub(/^[ -]*/, "", k)
                    fold = length($0) - length(k)
                } else if (fold < 0 && $0 !~ /\\[ ]*$/) flush()
            }
            END { flush() }' "$f"
    done
}
# Shell defaults that duplicate a pin (`${NGINX_STABLE:-1.30.4}`, and the
# positional `${3:-1.31.3}` of the prober `requires` gates) are the same bug in
# another spelling: they go stale unnoticed.
default_literals() {
    grep -nEH \
        '\$\{(NGINX_(VERSION|MAINLINE|STABLE)|(LEGACY|OLDSTABLE)_NGINX_VERSION|ANGIE_VERSION):-[0-9]|\$\{[0-9]+:-1\.[0-9]+\.[0-9]+\}' \
        "$@" || true
}
join_hits() {
    local out="" h
    for h in "$@"; do
        out="$out${h:+${out:+$'\n'}$h}"
    done
    printf '%s' "$out"
}
scan_pins() {
    join_hits "$(pin_literals "$@")" "$(input_literals "$@")" \
        "$(matrix_literals "$@")" "$(version_args "$@")"
}

# Self-controls: each pattern must fire on its broken spelling and stay quiet on
# the sanctioned one, so a regex edit that stops matching turns this red.
ctl="$(mktemp -d)"
trap 'rm -f "$TMP"; rm -rf "$ctl"' EXIT
ctl_expect() { # <name> <want: hit|clean> <function> <content>
    printf '%s\n' "$4" > "$ctl/wf.yml"
    local got
    got="$("$3" "$ctl/wf.yml")"
    if [ "$2" = hit ] && [ -z "$got" ]; then
        echo "pin guard self-control '$1' missed its literal" >&2
        exit 1
    fi
    if [ "$2" = clean ] && [ -n "$got" ]; then
        echo "pin guard self-control '$1' flagged a sanctioned spelling: $got" >&2
        exit 1
    fi
}
# shellcheck disable=SC2016  # the controls are literal YAML/shell text, never expanded
ctl_expect pin-literal-oldstable hit pin_literals '          OLDSTABLE_NGINX_VERSION: 1.26.3'
# shellcheck disable=SC2016  # literal YAML/shell text, never expanded
ctl_expect pin-env-oldstable clean pin_literals '          OLDSTABLE_NGINX_VERSION: ${{ env.OLDSTABLE_NGINX_VERSION }}'
ctl_expect input-literal hit input_literals '        nginx-version: 1.31.10'
ctl_expect input-literal-quoted hit input_literals '          angie_version: "1.12.6"'
# shellcheck disable=SC2016  # literal YAML/shell text, never expanded
ctl_expect input-env clean input_literals '          nginx-version: ${{ env.NGINX_VERSION }}'
ctl_expect input-tool clean input_literals '          semgrep-version: 1.169.0'
ctl_expect matrix-map hit matrix_literals $'    strategy:\n      matrix:\n        nginx: 1.31.10'
ctl_expect matrix-list hit matrix_literals $'      matrix:\n        nginx:\n          - "1.30.4"'
ctl_expect matrix-flow hit matrix_literals $'      matrix:\n        angie: [1.30.4, 1.31.10]'
ctl_expect matrix-inline hit matrix_literals "      matrix: { nginx: ['1.31.10'] }"
# shellcheck disable=SC2016  # literal YAML text, never expanded
ctl_expect matrix-mixed hit matrix_literals $'      matrix:\n        nginx: [\'1.31.3\', \'${{ vars.NGINX_VERSION }}\']'
ctl_expect matrix-inline-version hit matrix_literals "      matrix: { version: ['1.31.3'] }"
ctl_expect matrix-inline-go-version clean matrix_literals "      matrix: { go-version: ['1.24.0'] }"
ctl_expect matrix-inline-sibling clean matrix_literals "      matrix: { nginx: [mainline, stable], go-version: ['1.24.0'] }"
ctl_expect matrix-go clean matrix_literals $'      matrix:\n        go-version: [1.24.0]'
ctl_expect matrix-go-inline clean matrix_literals "      matrix: { go: ['1.24.0'] }"
ctl_expect matrix-env clean matrix_literals $'      matrix:\n        v: ${{ fromJSON(needs.x.outputs.v) }}'
ctl_expect matrix-tool clean matrix_literals $'      matrix:\n        gcc: [14.2.0]'
ctl_expect matrix-after clean matrix_literals $'      matrix:\n        v: [a]\n    steps:\n      - run: x 1.31.10'
ctl_expect matrix-include-item hit matrix_literals $'      matrix:\n        include:\n          - gcc: 14\n            nginx: 1.31.10'
ctl_expect matrix-include-nested hit matrix_literals $'      matrix:\n        include:\n          - nginx:\n              - 1.31.10'
ctl_expect matrix-include-flow-item clean matrix_literals $'      matrix:\n        include:\n          - gcc: 14\n            nginx: mainline\n          - { go-version: 1.24.0 }'
ctl_expect matrix-axis-flow-item clean matrix_literals $'      matrix:\n        nginx:\n          - track: mainline\n          - { go-version: 1.24.0 }'
ctl_expect matrix-axis-flow-item-pin hit matrix_literals $'      matrix:\n        nginx:\n          - track: mainline\n          - { nginx: 1.31.10 }'
ctl_expect matrix-include-scalar-item clean matrix_literals $'      matrix:\n        include:\n          - nginx: mainline\n          - 1.24.0'
ctl_expect matrix-include-sibling-list clean matrix_literals $'      matrix:\n        nginx: [mainline]\n        include:\n          - gcc: 14\n            flags:\n              - 1.31.10'
ctl_expect matrix-list-same-indent hit matrix_literals $'      matrix:\n        nginx:\n        - 1.30.4'
ctl_expect matrix-exclude-item hit matrix_literals $'      matrix:\n        exclude:\n          - angie: 1.30.4'
ctl_expect matrix-multiline-flow hit matrix_literals $'      matrix:\n        nginx: [\n          mainline,\n          1.30.4\n        ]'
ctl_expect matrix-multiline-flow-tool clean matrix_literals $'      matrix:\n        nginx: [mainline]\n        go-version: [\n          1.24.0,\n          1.25.1\n        ]'
ctl_expect matrix-quoted-key-clean clean matrix_literals $'      matrix:\n        nginx:\n          - track: mainline\n        "go-version": [1.24.0]'
ctl_expect matrix-quoted-key hit matrix_literals $'      matrix:\n        "nginx": [1.31.10]'
ctl_expect matrix-quoted-inline hit matrix_literals "      matrix: { 'nginx': ['1.31.10'] }"
# A scalar item or flow element holding a colon is not a key (`http:` must not
# become the owner); a quoted key may contain spaces.
ctl_expect matrix-scalar-colon-multiline hit matrix_literals $'      matrix:\n        nginx:\n          - http://x\n            1.30.4'
ctl_expect matrix-scalar-colon-flow hit matrix_literals $'      matrix:\n        nginx: [\n          http://x,\n          1.30.4 ]'
ctl_expect matrix-scalar-colon-item hit matrix_literals $'      matrix:\n        nginx:\n          - http://x\n          - 1.30.4'
ctl_expect matrix-scalar-quoted-colon hit matrix_literals $'      matrix:\n        nginx:\n          - "a:b"\n          - 1.30.4'
ctl_expect matrix-scalar-colon-clean clean matrix_literals $'      matrix:\n        include:\n          - http://x:1.31.10'
ctl_expect matrix-quoted-space-key hit matrix_literals $'      matrix:\n        "nginx version": [1.31.10]'
ctl_expect matrix-single-quoted-space-key hit matrix_literals $'      matrix:\n        \'angie build\': 1.30.4'
ctl_expect matrix-quoted-space-key-clean clean matrix_literals $'      matrix:\n        nginx:\n          - track: mainline\n        "go tool": [1.24.0]'
ctl_expect matrix-key-tab hit matrix_literals $'      matrix:\n        nginx:\t[1.31.10]'
ctl_expect matrix-quoted-key-nospace-clean clean matrix_literals $'      matrix:\n        nginx: {\n          "go-version":[1.24.0] }'
ctl_expect matrix-bare-key-flow-clean clean matrix_literals $'      matrix:\n        nginx: {\n          go-version:[1.24.0] }'
ctl_expect matrix-key-crlf hit matrix_literals $'      matrix:\r\n        nginx:\r\n          - 1.31.10\r'
ctl_expect matrix-quoted-inner-quote-clean clean matrix_literals $'      matrix:\n        "ng\'inx": [1.31.10]'
ctl_expect matrix-anchor-def hit matrix_literals $'      matrix:\n        nginx: &pins [1.30.4]'
# Documented limit: an alias is not resolved, and the anchored literal outside
# the matrix is not seen. These controls pin that behaviour.
ctl_expect matrix-alias-unresolved clean matrix_literals $'      matrix:\n        nginx: *pins'
# Documented limit: a no-space quoted key in block context is invalid YAML
# (rejected by GitHub), so it is not a runnable pin; the flow form is covered
# elsewhere.
ctl_expect matrix-quoted-nospace-block-limit clean matrix_literals $'      matrix:\n        nginx:\n          "a":1.30.4'
ctl_expect matrix-anchor-outside clean matrix_literals $'    env:\n      pins: &pins [1.30.4]\n    strategy:\n      matrix:\n        nginx: *pins'
ctl_expect version-arg hit version_args '        run: ci/tools/testkit-stage.sh --version 1.31.10'
ctl_expect version-arg-eq hit version_args '        run: ci/tools/testkit-run.sh --version=1.31.10'
ctl_expect version-arg-nginx hit version_args '        run: ./build.sh --flavor nginx --version 1.31.10'
ctl_expect version-arg-continued hit version_args $'        run: |\n          ci/tools/testkit-run.sh --flavor angie \\\n            --version 1.12.6'
ctl_expect version-arg-context-later hit version_args $'        run: |\n          ./build.sh --version 1.31.10 \\\n            --flavor nginx'
ctl_expect version-arg-folded hit version_args $'        run: >-\n          ci/tools/testkit-run.sh --flavor angie\n          --version 1.12.6'
ctl_expect version-arg-folded-after clean version_args $'        - run: >-\n            ci/tools/testkit-run.sh --flavor angie\n          name: x\n          env: some-tool --version 1.24.0'
ctl_expect version-arg-folded-indent hit version_args $'        run: >2-\n          ci/tools/testkit-run.sh --flavor angie\n          --version 1.12.6'
ctl_expect version-arg-folded-comment hit version_args $'        run: >- # testkit call\n          ci/tools/testkit-run.sh --flavor angie\n          --version 1.12.6'
# Documented limit: a multi-line command substitution is not joined.
ctl_expect version-arg-subst-limit clean version_args $'        run: |\n          ci/tools/testkit-run.sh --flavor "$(\n            printf nginx\n          )" --version 1.31.10'
ctl_expect version-arg-tool-continued clean version_args $'        run: |\n          some-tool --version 1.24.0 \\\n            --verbose'
# shellcheck disable=SC2016  # literal YAML/shell text, never expanded
ctl_expect version-arg-env clean version_args '        run: ci/tools/testkit-stage.sh --version "$NGINX_VERSION"'
ctl_expect version-arg-tool clean version_args '        run: some-tool --version 1.24.0'
ctl_expect version-arg-tool-after-testkit clean version_args $'        run: |\n          ci/tools/testkit-run.sh --version "$V"\n          some-tool --version 1.24.0'
# shellcheck disable=SC2016  # literal YAML/shell text, never expanded
ctl_expect positional-port clean default_literals 'PORT="${1:-8080}"'
# shellcheck disable=SC2016  # literal YAML/shell text, never expanded
ctl_expect positional-ip clean default_literals 'HOST="${2:-127.0.0.1}"'
# shellcheck disable=SC2016  # literal YAML/shell text, never expanded
ctl_expect positional-dns clean default_literals 'DNS="${1:-1.1.1.1}"'
# shellcheck disable=SC2016  # literal YAML/shell text, never expanded
ctl_expect positional-default hit default_literals 'VERSION="${3:-1.31.3}"'
# shellcheck disable=SC2016  # literal YAML/shell text, never expanded
ctl_expect positional-fail-closed clean default_literals 'VERSION="${3:?version argument missing}"'

if [ -z "${PIN_CHECK_FILES:-}" ]; then
    set -- "$ROOT"/.github/workflows/*.yml
else
    # shellcheck disable=SC2086  # intentional word splitting of a test override
    set -- $PIN_CHECK_FILES
fi
if [ -z "${PIN_CHECK_REQUIRES:-}" ]; then
    # shellcheck disable=SC2206  # glob expansion is the point
    reqs=("$ROOT"/ci/prober-scenarios/*/requires)
else
    # shellcheck disable=SC2206  # intentional word splitting of a test override
    reqs=($PIN_CHECK_REQUIRES)
fi
hits="$(scan_pins "$@")"
dflt="$(default_literals "$@" "$ROOT/ci/tools/testkit-stage.sh" "$ROOT/ci/tools/testkit-run.sh" "${reqs[@]}")"
hits="$(join_hits "$hits" "$dflt")"
if [ -n "$hits" ]; then
    echo "workflow hardcodes a version pin that .github/versions.env owns:" >&2
    echo "$hits" >&2
    exit 1
fi
echo "workflows: no hardcoded nginx/angie version pins"
