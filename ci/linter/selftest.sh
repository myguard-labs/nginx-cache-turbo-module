#!/usr/bin/env bash
# ci/linter/selftest.sh -- negative controls for the lint gate itself.
#
# The gate is the thing that decides whether everything else is allowed to
# land, so "the gate ran and said clean" has to be distinguishable from "the
# gate ran nothing and said clean". That distinction is not observable from a
# green lint job: a selector typo used to make run-all.sh print
# "== all linters clean ==" and exit 0 having executed zero checkers.
#
# Every case here asserts the FAILING direction -- a check that only ever
# asserts the passing direction cannot detect its own disarming.
#
# Usage:  ci/linter/selftest.sh
# Exit:   0 all controls held, 1 one or more did not.
#
# Runs in about seven seconds. The budget is stated as a ceiling
# on the whole suite, not per case: this is a commit-hook and CI gate, where a
# couple of seconds is immaterial next to the cost of a silent-green linter
# shipping. Controls are added when a class of malformed input is found
# unmodelled; the budget line moves with them rather than the suite being
# trimmed to fit it. The wrapper controls stop before external linters, and the
# three module-specific checker blocks run against generated fixture trees, so
# the suite needs no optional linter installation and stays inside the budget.
#
# Extend: add a case() line. Keep each case asserting a specific exit status,
# and prefer a case where the OLD, broken behaviour would have passed.

set -uo pipefail

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT" || exit 2

# Run as a commit hook (precommit-tests.sh maps ci/linter/* to this file), git
# exports GIT_INDEX_FILE and friends. A fixture repo's `git -C <dir> add` would
# then write into the COMMITTER'S index and the fixture file would land in the
# commit (seen: an empty `src/space and<LF>newline.c`). Scrub every repo-binding
# variable so each fixture repo is only ever its own.
unset GIT_INDEX_FILE GIT_DIR GIT_WORK_TREE GIT_PREFIX GIT_COMMON_DIR

rc=0

# case <expected-exit> <description> -- command...
case_() {
    local want="$1" desc="$2"; shift 2
    local out got
    out="$("$@" 2>&1)"; got=$?
    if [ "$got" -eq "$want" ]; then
        echo "ok   $desc (exit $got)"
    else
        echo "FAIL $desc: expected exit $want, got $got" >&2
        # Parameter expansion rather than sed (SC2001): CI validates this
        # file at the default severity, where style findings are fatal.
        printf '%s\n' "       | ${out//$'\n'/$'\n'       | }" >&2
        rc=1
    fi
}

# finding_case <description> <message-ere> -- command...
# Assert both the finding exit class and its diagnostic. Exit 1 alone is also
# how an awk crash or an unrelated invariant violation presents.
finding_case_() {
    local desc="$1" want_re="$2" out got
    shift 2
    out="$("$@" 2>&1)"; got=$?
    if [ "$got" -eq 1 ] && grep -qE -- "$want_re" <<< "$out"; then
        echo "ok   $desc (intended finding, exit $got)"
    else
        echo "FAIL $desc: expected exit 1 matching /$want_re/, got $got" >&2
        printf '%s\n' "       | ${out//$'\n'/$'\n'       | }" >&2
        rc=1
    fi
}

# The regression itself: an unmatched selector must be "could not run" (2),
# not "clean" (0).
case_ 2 "unknown LINT_ONLY exits 2" \
    env LINT_ONLY=nosuchchecker ci/linter/run-all.sh

# ...including when only SOME of the listed names are bogus in a way that
# leaves nothing selected.
case_ 2 "LINT_ONLY of only-bogus names exits 2" \
    env LINT_ONLY="c-lang shellscript" ci/linter/run-all.sh

# The error names the offending value and the known checkers, or nobody can
# act on it.
# Captured first, not piped into grep: `set -o pipefail` would otherwise hand
# the pipeline run-all.sh's exit 2 and the assertion would read as failed no
# matter what the message said.
msg="$(env LINT_ONLY=nosuchchecker ci/linter/run-all.sh 2>&1)"
if grep -q 'matched no checker; known: .*sh' <<<"$msg"; then
    echo "ok   unmatched-selector message names value and known checkers"
else
    echo "FAIL unmatched-selector message is not actionable" >&2
    rc=1
fi

# Positive control: the selector still selects. --list is used rather than a
# real run so this stays independent of which linters are installed.
case_ 0 "--list works" ci/linter/run-all.sh --list

# ----------------------------------------------------------------------------
# workflow_policy.py -- the red path of each policy check.
#
# Every fixture below encodes a bypass that VALID YAML used to walk straight
# through while the checks parsed workflows by regex. Each was verified in both
# directions when it was written: red on the current parser, green on the
# regex one. They are committed rather than planted in .github/workflows/ at
# runtime so no cleanup failure can leave a probe workflow in the live tree.
#
# Extend: add a fixture directory with its own .github/workflows/ and a README
# stating which bypass it encodes, then a policy_ line here.

policy_() {  # policy_ <expected-exit> <fixture> <subcommand>
    local want="$1" fixture="$2" cmd="$3"
    case_ "$want" "policy $cmd: $fixture" \
        env "WORKFLOW_POLICY_ROOT=ci/linter/fixtures/policy/$fixture" \
        python3 ci/linter/workflow_policy.py "$cmd"
}

# policy_msg_ <fixture> <subcommand> <grep-ere> -- red, and red for the STATED
# reason.
#
# Exit status alone cannot tell a finding from a crash: an uncaught
# AttributeError also exits 1, so a fixture asserting only `1` stays green when
# the branch it covers is replaced by a traceback. That is not hypothetical --
# deleting the `isinstance(spec, dict)` guard in check_secrets() made
# secrets-untyped die on `None.get()` and every exit-1 control still passed.
# Use this wherever the guard under test is what stops a crash.
#
# Captured first, not piped: pipefail would hand the pipeline the checker's
# exit 1 and the assertion would read as failed whatever the message said.
policy_msg_() {
    local fixture="$1" cmd="$2" want_re="$3" out got
    out="$(env "WORKFLOW_POLICY_ROOT=ci/linter/fixtures/policy/$fixture" \
        python3 ci/linter/workflow_policy.py "$cmd" 2>&1)"; got=$?
    if [ "$got" -eq 1 ] && grep -qE "$want_re" <<<"$out"; then
        echo "ok   policy $cmd: $fixture (finding, not a crash)"
    else
        echo "FAIL policy $cmd: $fixture: expected exit 1 matching /$want_re/, got $got" >&2
        printf '%s\n' "$out" | sed 's/^/       | /' >&2
        rc=1
    fi
}

# THE control that makes the rest mean anything: a fixture tree that is simply
# a valid workflow must be GREEN on all three. Without it, a red on any bypass
# fixture could be the fixture shape rather than the bypass.
policy_ 0 clean runners
policy_ 0 clean ports
policy_ 0 clean docs
# Deliberately NO `policy_ 0 clean cadence`: the clean fixture has no
# workflow_call member, so that line would assert green over an empty set --
# vacuous, and indistinguishable from the check being broken. The green control
# for cadence is member-called-only below, which has a member to clear.

# A `.yaml` workflow was invisible to every check: unchecked runner, unchecked
# ports, undocumented gate.
policy_ 1 bypass-yaml-extension runners
policy_msg_ bypass-yaml-extension docs 'probe\.yaml is not named in \.github/CI\.md'

# .github/CI.md: a workflow it does not name. docs/technical-readme.md: a source file
# it does not name, and a file it names that is gone. `clean docs` above is the green control.
policy_msg_ techdoc-no-workflow docs '^[ ]+scan\.yml is not named in \.github/CI\.md'
policy_msg_ techdoc-no-source docs 'ngx_http_cache_turbo_two\.h is not named'
policy_msg_ techdoc-dead-path docs 'names ci/gone\.sh, which does not exist'
policy_msg_ techdoc-dead-path docs 'links to missing contract\.md, which does not exist'
policy_msg_ techdoc-dead-path docs 'links to referenced contract\.md, which does not exist'
policy_msg_ techdoc-dead-path docs 'names retired\.yml, which is not in \.github/workflows/'
finding_case_ "docs drift runs with a deleted linked path as the only argument" \
    'links to \.\./ci/gone\.sh, which does not exist' \
    env LINT_MODE=all WORKFLOW_POLICY_ROOT=ci/linter/fixtures/policy/techdoc-dead-path \
    ci/linter/lint-docs-drift.sh ci/gone.sh
policy_msg_ techdoc-dead-source docs 'names ngx_http_cache_turbo_gone\.c, which is not'
policy_msg_ techdoc-missing docs 'technical-readme\.md is missing'

# The cases below call this helper through finding_case_.
# shellcheck disable=SC2329
staged_docs_control() (
    set -e
    docs_fixture="$(mktemp -d)"
    trap 'rm -rf "$docs_fixture"' EXIT
    cp -R ci/linter/fixtures/policy/clean/. "$docs_fixture/"
    mkdir -p "$docs_fixture/docs/ci"
    printf '# Rollout\n' > "$docs_fixture/docs/ci/rollout+, guide.md"
    ln -s 'rollout+, guide.md' "$docs_fixture/docs/ci/rollout.md"
    ln -s "$docs_fixture/docs/ci/rollout+, guide.md" "$docs_fixture/docs/ci/absolute.md"
    mv "$docs_fixture/docs/technical-readme.md" "$docs_fixture/docs/guide.md"
    ln -s guide.md "$docs_fixture/docs/technical-readme.md"
    # shellcheck disable=SC2016 # Write a literal Markdown code span.
    sed -i '1iThis is the literal token `<!--`.\n' "$docs_fixture/docs/guide.md"
    sed -i '1i<!--\n```markdown\nThis fence is inside a comment.\n-->\n' "$docs_fixture/docs/guide.md"
    cat >> "$docs_fixture/docs/guide.md" <<'MARKDOWN'

[ci/rollout.md](ci/rollout.md#rollout) is in `docs/ci/rollout+, guide.md`.

[Rollout target](<ci/rollout+, guide.md>)

[Absolute symlink within this checkout](ci/absolute.md)

| Example | Type |
| --- | --- |
| example.yml | Config |

```markdown
[Literal `docs/example.md`](missing-example.md)
```

`[Literal](missing-single.md)` and ``[Literal `token`](missing-double.md)``
MARKDOWN
    printf 'Unrelated fixture.\n' > "$docs_fixture/$(printf 'unrelated-\377')"
    ln -s "$ROOT/ci/linter/fixtures/policy/clean/src/ngx_http_cache_turbo_one.h" "$docs_fixture/src/external.h"
    sed -i 's/$/\r/' "$docs_fixture/docs/guide.md"
    git -C "$docs_fixture" init -q
    git -C "$docs_fixture" config core.autocrlf false
    git -C "$docs_fixture" add .
    WORKFLOW_POLICY_ROOT="$docs_fixture" LINT_MODE=all ci/linter/lint-docs-drift.sh || exit 3
    cp "$docs_fixture/.git/index" "$docs_fixture/index.before"
    WORKFLOW_POLICY_ROOT="$docs_fixture" LINT_MODE=staged ci/linter/lint-docs-drift.sh || exit 3
    cmp -s "$docs_fixture/index.before" "$docs_fixture/.git/index" || exit 3
    if [ "$1" = workflow ] || [ "$1" = workflow-file ]; then
        git -C "$docs_fixture" rm --cached -q .github/workflows/ci.yml
        sed -i '/^Workflow:/d' "$docs_fixture/README.md"
        sed -i '/ci\.yml/d' "$docs_fixture/.github/CI.md"
        git -C "$docs_fixture" add README.md .github/CI.md
        if [ "$1" = workflow-file ]; then
            mv "$docs_fixture/.github/workflows" "$docs_fixture/previous-workflows"
            printf 'This is a file.\n' > "$docs_fixture/.github/workflows"
            git -C "$docs_fixture" add .github/workflows
        fi
    elif [ "$1" = link ]; then
        git -C "$docs_fixture" rm --cached -q 'docs/ci/rollout+, guide.md'
    elif [ "$1" = document ]; then
        cp "$docs_fixture/docs/guide.md" "$docs_fixture/guide.before"
        printf '\n[Broken staged link](missing-staged.md)\n' >> "$docs_fixture/docs/guide.md"
        git -C "$docs_fixture" add docs/guide.md
        mv "$docs_fixture/guide.before" "$docs_fixture/docs/guide.md"
    elif [ "$1" = unmatched-code ]; then
        cat >> "$docs_fixture/docs/guide.md" <<'MARKDOWN'

``[Broken link](missing-inline.md)`
MARKDOWN
        git -C "$docs_fixture" add docs/guide.md
    elif [ "$1" = directory ]; then
        printf '\n[Must be a directory](ci/rollout.md/) and [also a directory](ci/rollout.md/.)\n' >> "$docs_fixture/docs/guide.md"
        git -C "$docs_fixture" add docs/guide.md
    elif [ "$1" = punctuation ]; then
        printf '\n[Hyphen](-rollout.md) and [plus][plus].\n\n[plus]: <+rollout.md>\n' >> "$docs_fixture/docs/guide.md"
        git -C "$docs_fixture" add docs/guide.md
    elif [ "$1" = intermediate ]; then
        ln -sfn 'missing/../rollout+, guide.md' "$docs_fixture/docs/ci/rollout.md"
        git -C "$docs_fixture" add docs/ci/rollout.md
    elif [ "$1" = absolute-file ]; then
        ln -sfn "$docs_fixture/docs/ci/rollout+, guide.md/." "$docs_fixture/docs/ci/absolute.md"
        git -C "$docs_fixture" add docs/ci/absolute.md
    elif [ "$1" = dangling-source ]; then
        mv "$docs_fixture/src/ngx_http_cache_turbo_one.h" "$docs_fixture/src/target"
        ln -s target "$docs_fixture/src/ngx_http_cache_turbo_one.h"
        git -C "$docs_fixture" add src/ngx_http_cache_turbo_one.h
        WORKFLOW_POLICY_ROOT="$docs_fixture" LINT_MODE=all ci/linter/lint-docs-drift.sh || exit 3
    else
        mkdir -p "$docs_fixture/src/nested"
        cp "$docs_fixture/src/ngx_http_cache_turbo_one.h" "$docs_fixture/src/nested/"
        if [ "$1" = root-source ]; then
            sed -i 's|ngx_http_cache_turbo_one\.h|nested/ngx_http_cache_turbo_one.h|g' "$docs_fixture/docs/guide.md"
            git -C "$docs_fixture" add docs/guide.md
        fi
        git -C "$docs_fixture" add src/nested
    fi
    WORKFLOW_POLICY_ROOT="$docs_fixture" LINT_MODE=staged ci/linter/lint-docs-drift.sh
)
finding_case_ "docs drift rejects a staged deletion masked by the working tree" \
    'links to ci/rollout\+, guide\.md, which does not exist' staged_docs_control link
finding_case_ "docs drift uses the staged guide even when the working copy repairs its link" \
    'links to missing-staged\.md, which does not exist' staged_docs_control document
finding_case_ "docs drift checks a link between unmatched backtick runs" \
    'links to missing-inline\.md, which does not exist' staged_docs_control unmatched-code
finding_case_ "docs drift keeps the directory requirement on a link" \
    'links to ci/rollout\.md/, which does not exist' staged_docs_control directory
finding_case_ "docs drift keeps the directory requirement after a dot component" \
    'links to ci/rollout\.md/\., which does not exist' staged_docs_control directory
finding_case_ "docs drift checks a relative link starting with a hyphen" \
    'links to -rollout\.md, which does not exist' staged_docs_control punctuation
finding_case_ "docs drift checks a relative reference starting with a plus sign" \
    'links to \+rollout\.md, which does not exist' staged_docs_control punctuation
finding_case_ "docs drift rejects a symlink with a missing intermediate directory" \
    'links to ci/rollout\.md, which does not exist' staged_docs_control intermediate
finding_case_ "docs drift keeps the directory requirement in an absolute symlink" \
    'links to ci/absolute\.md, which does not exist' staged_docs_control absolute-file
finding_case_ "docs drift rejects a source symlink without an indexed target" \
    'ngx_http_cache_turbo_one\.h, which is not in src/' staged_docs_control dangling-source
case_ 2 "docs drift rejects a staged tree without a workflows directory" \
    staged_docs_control workflow
case_ 2 "docs drift rejects a file at the staged workflows directory path" \
    staged_docs_control workflow-file
finding_case_ "docs drift requires a nested source with an already documented basename" \
    'src/nested/ngx_http_cache_turbo_one\.h is not named' staged_docs_control nested
finding_case_ "docs drift requires the root source when only its nested namesake is documented" \
    '^[ ]+ngx_http_cache_turbo_one\.h is not named' staged_docs_control root-source

# `on: [pull_request]` / `on: pull_request` are the same trigger as the mapping
# form; both used to skip the runner-trust check, as did an inline
# pull_request_target.
policy_ 1 bypass-inline-events runners

# `runtime:  # comment` used to yield zero jobs, so a runtime-bearing job with
# no port band reported "no runtime-bearing jobs" and exit 0.
policy_ 1 bypass-commented-job-key ports

# A band verifier placed BELOW the first binder. Declaration, pass-through and
# uniqueness all hold, so the presence checks stay green -- this repo's own
# build-test.yml sat in exactly this shape until 2026-08-02.
policy_ 1 verify-after-bind ports

# A step that runs the suite in N groups owns N 64-port bands. The base ports of
# sharded-overlap differ, so a check that compares bases alone stays green.
policy_ 0 sharded-ok ports
policy_ 1 sharded-overlap ports
policy_msg_ sharded-overlap ports 'ports 19664\.\.19727'
policy_msg_ sharded-narrow-sweep ports 'no step sweeps all 128 ports'
policy_msg_ sharded-narrow-verify ports 'never runs .* 128'
# A verifier of the full width after the first binder guards nothing.
policy_msg_ sharded-late-verify ports 'never runs .* 128'
# A step value that is not a number must not fall back to the job's base.
policy_msg_ sharded-override ports 'literal TEST_BASE_PORT'
policy_msg_ sharded-overlap-indent4 ports 'ports 19664\.\.19727'

# ci/tools/lint-ci-ports.sh reads the same widths.
ports_() {
    local want="$1" fixture="$2" want_re="$3" out got
    out="$(bash ci/tools/lint-ci-ports.sh \
        "ci/linter/fixtures/policy/$fixture/.github/workflows/ci.yml" 2>&1)"; got=$?
    if [ "$got" -eq "$want" ] && grep -qE "$want_re" <<<"$out"; then
        echo "ok   lint-ci-ports: $fixture (exit $want)"
    else
        echo "FAIL lint-ci-ports: $fixture: expected exit $want matching /$want_re/, got $got" >&2
        printf '%s\n' "$out" | sed 's/^/       | /' >&2
        rc=1
    fi
}
ports_ 0 sharded-ok 'OK \(2 distinct port bands'
ports_ 1 sharded-overlap 'overlaps .*19600-19727'
# A job with one band may not sweep the width of another job's groups.
ports_ 1 sharded-foreign-sweep "sweep reaches \\\$TEST_BASE_PORT\\+127"
# Nor may a job with two bands stop after the first.
ports_ 1 sharded-narrow-sweep "128 ports wide \\(expected \\+127\\)"
# Nor the width of another band of its own job.
ports_ 1 sharded-step-sweep "sweep reaches \\\$TEST_BASE_PORT\\+127"
ports_ 1 sharded-overlap-indent4 'overlaps .*19600-19727'
# A literal port between two bands is nobody's band; one inside a band is, also
# when the job names an unrelated port after it.
ports_ 0 sharded-gap-literal 'OK \(2 distinct port bands'
ports_ 1 sharded-band-literal 'hardcodes a port .*19800'
# Every literal of a line counts, not only the first one.
ports_ 1 sharded-line-literal 'hardcodes a port .*19800'
# A sweep range has one accepted form, whole: not another start, not +127+1, not
# a digit after the closing brackets.
ports_ 1 sharded-sweep-upper 'sweep range is not exactly'
ports_ 1 sharded-sweep-sum 'sweep range is not exactly'
ports_ 1 sharded-sweep-tail 'sweep range is not exactly'
# A literal after an arithmetic lower bound is still a literal.
ports_ 1 sharded-sweep-literal 'sweep uses a hardcoded port literal'
# An offset in a comment is not part of the range.
ports_ 0 sharded-sweep-comment 'OK \(2 distinct port bands'

# Every command needs its own expanded port, including shell quoting and
# redirections. The original fixture remains a passing baseline.
port_fixture="$(mktemp)"
port_source=ci/linter/fixtures/policy/sharded-ok/.github/workflows/ci.yml
cp "$port_source" "$port_fixture"
case_ 0 "lint-ci-ports: original command fixture passes" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_syntax_count=0
port_command() {
    if python3 - "$port_source" "$port_fixture" "$1" <<'PYPORTFIXTURE'
from pathlib import Path
import json
import re
import subprocess
import sys
import yaml
s = Path(sys.argv[1]).read_text()
old = '      - run: python3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT"'
assert s.count(old) == 1
script = sys.argv[3] + '\n'
run = '      - run: ' + json.dumps(script, ensure_ascii=False) + '\n'
fixture = s.replace(old, run + old)
decoded = yaml.safe_load(fixture)['jobs']['next']['steps'][-2]['run']
assert decoded == script, 'workflow YAML changed the Bash fixture'
inners = re.findall(r"\b(bash|sh)\s+-c\s+'([^']*)'", decoded)
for shell, shell_script in [('bash', decoded), *inners]:
    result = subprocess.run([shell, '-n'], input=shell_script, text=True, capture_output=True, check=False)
    if result.returncode or result.stderr:
        print(result.stderr, file=sys.stderr)
        raise SystemExit('invalid decoded Bash fixture')
if inners:
    print('ok   lint-ci-ports: inner bash -c syntax')
Path(sys.argv[2]).write_text(fixture)
PYPORTFIXTURE
    then
        port_syntax_count=$((port_syntax_count + 1))
    else
        echo "FAIL lint-ci-ports: invalid decoded Bash fixture" >&2
        rc=1
        return 1
    fi
}
port_command 'python3 ci/tools/test_runtime.py'
finding_case_ "lint-ci-ports: missing command port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "python3 ci/tools/test_runtime.py --port '\$TEST_BASE_PORT'"
finding_case_ "lint-ci-ports: single quoted port is literal" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py --port \$TEST_BASE_PORT'
finding_case_ "lint-ci-ports: escaped port is literal" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py --port $TEST_BASE_PORT'
case_ 0 "lint-ci-ports: unquoted port expands" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py >"runtime;log" --port "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: quoted semicolon and double quoted port" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py 2>&1 --port "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: descriptor redirect before port" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC1003,SC2016 # preserve the trailing backslash and variable
port_command "$(printf '%s\n%s' 'python3 ci/tools/test_runtime.py 2>\' '&1 --port "$TEST_BASE_PORT"')"
case_ 0 "lint-ci-ports: continued descriptor redirect before port" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC1003,SC2016 # preserve the trailing backslash and variable
port_command "$(printf '%s\n%s' 'python3 ci/tools/test_runtime.py 2>\' '&1; echo --port "$TEST_BASE_PORT"')"
finding_case_ "lint-ci-ports: continued redirect keeps following separator" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py 2>&1; echo --port "$TEST_BASE_PORT"'
finding_case_ "lint-ci-ports: redirect does not hide command separator" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT" --port 0'
finding_case_ "lint-ci-ports: last port overrides band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py --port=0 --port="$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: last port restores band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py > --port="$TEST_BASE_PORT"'
finding_case_ "lint-ci-ports: redirect target is not an argument" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py >--port="$TEST_BASE_PORT"'
finding_case_ "lint-ci-ports: adjacent redirect target is not an argument" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'echo test_runtime.py; python3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: printed script is not an invocation" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC1003,SC2016 # preserve the trailing backslash and variable
port_command "$(printf '%s\n%s' 'python3 ci/tools/test_runtime.py --po\' 'rt "$TEST_BASE_PORT"')"
case_ 0 "lint-ci-ports: continuation joins an option word" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC1003,SC2016 # preserve the trailing backslash and variable
port_command "$(printf '%s\n%s' 'python3 ci/tools/test_runtime.py --po\\' 'rt "$TEST_BASE_PORT"')"
finding_case_ "lint-ci-ports: escaped backslash does not continue" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command $'python3 ci/tools/test_runtime.py --"po\\\nrt" "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: double quoted continuation joins word" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command $'python3 ci/tools/test_runtime.py --\x27po\\\nrt\x27 "$TEST_BASE_PORT"'
finding_case_ "lint-ci-ports: single quoted continuation remains literal" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/ci_asan_observation.py run debug bin log -- python3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: observer wrapper passes port" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/ci_asan_observation.py run debug bin log -- python3 ci/tools/test_runtime.py'
finding_case_ "lint-ci-ports: observer wrapper missing port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command "bash ci/tools/ci-hang-guard.sh 10 log -- bash -c 'python3 ci/tools/test_runtime.py --port \"\$TEST_BASE_PORT\"'"
case_ 0 "lint-ci-ports: hang guard shell passes port" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "TEST_BASE_PORT=0 bash -c 'python3 ci/tools/test_runtime.py --port \"\$TEST_BASE_PORT\"'"
case_ 2 "lint-ci-ports: workflow cannot replace the declared band in its script" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash ci/tools/ci-hang-guard.sh 10 log -- bash -c 'python3 ci/tools/test_runtime.py'"
finding_case_ "lint-ci-ports: hang guard shell missing port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 -u ci/tools/test_runtime.py --port "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: Python flag before script" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'python3 -u ci/tools/test_runtime.py'
finding_case_ "lint-ci-ports: Python flag missing port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command './ci/tools/test_runtime.py --port "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: direct executable passes port" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command './ci/tools/test_runtime.py'
finding_case_ "lint-ci-ports: direct executable missing port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command "python3 ci/tools/ci_asan_observation.py run debug bin log bash ci/tools/ci-hang-guard.sh 10 log -- bash -c 'python3 ci/tools/test_runtime.py --port \"\$TEST_BASE_PORT\"'"
case_ 0 "lint-ci-ports: nested observer and hang guard passes port" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "python3 ci/tools/ci_asan_observation.py run debug bin log bash ci/tools/ci-hang-guard.sh 10 log -- bash -c 'python3 ci/tools/test_runtime.py'"
finding_case_ "lint-ci-ports: nested observer and hang guard missing port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 -m py_compile ci/tools/test_runtime.py; python3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: py_compile is not an invocation" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<EOF\npython3 ci/tools/test_runtime.py\nEOF'
case_ 0 "lint-ci-ports: plain heredoc body is data" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <\\\n<EOF\npython3 ci/tools/test_runtime.py\nEOF'
case_ 0 "lint-ci-ports: continued heredoc operator keeps body as data" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'value=$(cat <\\\n<EOF\npython3 ci/tools/test_runtime.py\nEOF\n)'
case_ 0 "lint-ci-ports: nested continued heredoc keeps body as data" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'value=$(cat <\\\n<EOF\npython3 ci/tools/test_runtime.py\nEOF\n)\npython3 ci/tools/test_runtime.py'
finding_case_ "lint-ci-ports: nested continued heredoc resumes checking" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<\x27EOF\x27\npython3 ci/tools/test_runtime.py\nEOF'
case_ 0 "lint-ci-ports: quoted heredoc body is data" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<-EOF\n\tpython3 ci/tools/test_runtime.py\n\tEOF'
case_ 0 "lint-ci-ports: tab stripped heredoc body is data" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<ONE <<-\x27TWO\x27\npython3 ci/tools/test_runtime.py\nONE\n\tpython3 ci/tools/test_runtime.py\n\tTWO\npython3 ci/tools/test_runtime.py'
finding_case_ "lint-ci-ports: command after queued heredocs is checked" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"

# shellcheck disable=SC2016 # preserve the literal workflow command
port_command "printf '%s\\n' \$'don\\'t; python3 ci/tools/test_runtime.py tail'"
case_ 0 "lint-ci-ports: ANSI-C quoted text remains an argument" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal workflow command
port_command "printf '%s\\n' \$'don\\'t; python3 ci/tools/test_runtime.py' tail; python3 ci/tools/test_runtime.py"
finding_case_ "lint-ci-ports: command after ANSI-C quoting needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal workflow command
port_command $'value=$(printf "%s" $\x27don\\\x27t; )\x27 tail; python3 ci/tools/test_runtime.py)'
finding_case_ "lint-ci-ports: ANSI-C quote keeps substitution open" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<EOF\n$(python3 ci/tools/test_runtime.py)\nEOF'
finding_case_ "lint-ci-ports: unquoted heredoc substitution needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<\x27EOF\x27\n$(python3 ci/tools/test_runtime.py)\nEOF'
case_ 0 "lint-ci-ports: quoted heredoc substitution remains data" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<EOF\n\\$(python3 ci/tools/test_runtime.py)\nEOF'
case_ 0 "lint-ci-ports: escaped heredoc substitution remains data" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<EOF\n`python3 ci/tools/test_runtime.py`\nEOF'
finding_case_ "lint-ci-ports: heredoc backtick substitution needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<EOF\n\\`python3 ci/tools/test_runtime.py\\`\nEOF'
case_ 0 "lint-ci-ports: escaped heredoc backticks remain literal" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<OUTER\n$\\\n(cat <<\x27INNER\x27\nordinary text\nINNER\npython3 ci/tools/test_runtime.py\n)\nOUTER'
finding_case_ "lint-ci-ports: a folded nested heredoc substitution needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<EOF\n$((1 + `python3 ci/tools/test_runtime.py`))\nEOF'
finding_case_ "lint-ci-ports: heredoc arithmetic backtick needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal workflow command
port_command $'value=$(cat <<-EOF\n\t$(python3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT")\n\tEOF\n)'
case_ 0 "lint-ci-ports: nested heredoc substitution accepts band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'value=$(cat <<-EOF\n\t$(python3 ci/tools/test_runtime.py)\n\tEOF\n)'
finding_case_ "lint-ci-ports: nested heredoc substitution needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'value=$(cat <<$\x27EOF\x27\n$(python3 ci/tools/test_runtime.py)\nEOF\n)'
case_ 0 "lint-ci-ports: ANSI-C quoted delimiter keeps heredoc body literal" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<$\x27\\xc3\\xa9\x27\n$(python3 ci/tools/test_runtime.py)\n\u00e9'
case_ 0 "lint-ci-ports: ANSI-C delimiter byte escapes match UTF-8 text" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<$\x27\\x04\x27\nordinary text\n\x04'
case_ 0 "lint-ci-ports: ANSI-C delimiter retains its literal byte" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<$\x27\\x01\x27\nordinary text\n\x01\x01'
case_ 0 "lint-ci-ports: ANSI-C delimiter matches Bash escaped control byte" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<OUTER\n$(cat <<\x27INNER\x27\nordinary text\nINNER\npython3 ci/tools/test_runtime.py\n)\nOUTER'
finding_case_ "lint-ci-ports: command after inner heredoc needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"

# shellcheck disable=SC2016 # preserve the literal band expansion
port_command 'python3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT" --por=18880'
finding_case_ "lint-ci-ports: abbreviated port overrides band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal band expansion
port_command 'python3 ci/tools/test_runtime.py --por=18880 --p "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: abbreviated port restores band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
for prefix in '!' 'time' 'time -p' 'while' 'until'; do
    suffix=
    if [[ "$prefix" == while || "$prefix" == until ]]; then
        suffix='; do :; done'
    fi
    port_command "$prefix python3 ci/tools/test_runtime.py$suffix"
    finding_case_ "lint-ci-ports: $prefix command needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
    port_command "$prefix python3 ci/tools/test_runtime.py --port \"\$TEST_BASE_PORT\"$suffix"
    case_ 0 "lint-ci-ports: $prefix command accepts band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
done

# shellcheck disable=SC2016 # preserve the literal inner and outer expansions
port_command "bash -c 'shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _ ignored \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: shift moves the band into place" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal inner and outer expansions
port_command "bash -c 'shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\" ignored"
finding_case_ "lint-ci-ports: shift moves the band away" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal inner and outer expansions
port_command "bash -c 'shift 2; set -- \"\$1\"; python3 ci/tools/test_runtime.py --port \"\$1\"' _ ignored ignored \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: counted shift and set forward the band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal inner and outer expansions
port_command "bash -c 'set -- \"\$TEST_BASE_PORT\"; python3 ci/tools/test_runtime.py --port \"\$1\"' _ ignored"
case_ 0 "lint-ci-ports: set replaces positionals with the band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal inner and outer expansions
port_command "bash -c 'set -- ignored; python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\""
finding_case_ "lint-ci-ports: set replaces the band with another value" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal inner and outer expansions
port_command "bash -c 'if true; then shift; fi; python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\" ignored"
finding_case_ "lint-ci-ports: conditional shift invalidates the earlier band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'shift; set -- ignored; python3 ci/tools/test_runtime.py --port \"\$0\"' \"\$TEST_BASE_PORT\" ignored"
case_ 0 "lint-ci-ports: positional updates preserve dollar zero" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal inner and outer expansions
port_command "bash -c 'shift < missing; python3 ci/tools/test_runtime.py --port \"\$1\"' _ ignored \"\$TEST_BASE_PORT\""
finding_case_ "lint-ci-ports: redirected shift cannot prove the band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal inner and outer expansions
port_command "bash -c 'set -euo pipefail; python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: shell option setup preserves positionals" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'true | true; while false; do :; done; (:); set -- \"\$TEST_BASE_PORT\"; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
case_ 0 "lint-ci-ports: a straight-line set after compound commands applies" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c '(false) && shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _ ignored \"\$TEST_BASE_PORT\""
finding_case_ "lint-ci-ports: conditional shift after a subshell does not prove the band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- {one,two} \"\$TEST_BASE_PORT\"; python3 ci/tools/test_runtime.py --port \"\$2\"' _"
finding_case_ "lint-ci-ports: brace expansion cannot prove the argument index" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c '(shift); python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: subshell shift preserves parent arguments" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'shift 2; python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: out-of-range shift preserves arguments" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- \$1 \"\$TEST_BASE_PORT\"; python3 ci/tools/test_runtime.py --port \"\$2\"' _ 'two words'"
finding_case_ "lint-ci-ports: unquoted positional splitting cannot prove the argument index" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- \"\$1\" \"\$TEST_BASE_PORT\"; python3 ci/tools/test_runtime.py --port \"\$2\"' _ 'two words'"
case_ 0 "lint-ci-ports: quoted positional expansion preserves the argument index" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'IFS=:; set -- \$1 \"\$TEST_BASE_PORT\"; python3 ci/tools/test_runtime.py --port \"\$2\"' _ 123:456"
finding_case_ "lint-ci-ports: custom field splitting cannot prove the argument index" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'f() { shift; }; f ignored; python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: function shift preserves caller positionals" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'setup-args() { set -- \"\$TEST_BASE_PORT\"; }; python3 ci/tools/test_runtime.py --port \"\$1\"' _ ignored"
finding_case_ "lint-ci-ports: a hyphenated function cannot establish caller positionals" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'function f { set -- \"\$TEST_BASE_PORT\"; python3 ci/tools/test_runtime.py --port \"\$1\"; }; f' _"
case_ 0 "lint-ci-ports: function-local set establishes the band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'IFS=8; set -- \$TEST_BASE_PORT \"\$TEST_BASE_PORT\"; python3 ci/tools/test_runtime.py --port \"\$2\"' _"
finding_case_ "lint-ci-ports: unquoted band cannot prove the argument index" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal workflow command
port_command '{ set -- "$TEST_BASE_PORT"; }; python3 ci/tools/test_runtime.py --port "$1"'
case_ 0 "lint-ci-ports: a brace group can establish the caller band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal workflow command
port_command '{ set -- "$TEST_BASE_PORT"; } | cat; python3 ci/tools/test_runtime.py --port "$1"'
finding_case_ "lint-ci-ports: a piped brace group cannot establish the caller band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- ignored; {(:); set -- \"\$TEST_BASE_PORT\"; } | cat; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: a compact piped brace group cannot establish the caller band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c '{ set -- \"\$TEST_BASE_PORT\"; } < missing; python3 ci/tools/test_runtime.py --port \"\$1\"' _ ignored"
finding_case_ "lint-ci-ports: a redirected brace group cannot prove the caller band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'true | { shift; python3 ci/tools/test_runtime.py --port \"\$1\"; }; python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\" \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: a right-side pipeline group keeps separate arguments" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'true | { set -- \"\$TEST_BASE_PORT\"; python3 ci/tools/test_runtime.py --port \"\$1\"; }; python3 ci/tools/test_runtime.py --port \"\$1\"' _ ignored"
finding_case_ "lint-ci-ports: right-side pipeline updates cannot establish the caller band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c '! if false; then :; set -- \"\$TEST_BASE_PORT\"; fi; python3 ci/tools/test_runtime.py --port \"\$1\"' _ ignored"
finding_case_ "lint-ci-ports: negating an if does not make its update certain" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- \"\$TEST_BASE_PORT\" ignored; shopt -s lastpipe; true | { shift; }; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: lastpipe cannot prove an unchanged caller band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c ': & shift 0; python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: a background separator starts an independent foreground command" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'shift && : & python3 ci/tools/test_runtime.py --port \"\$1\"' _ ignored \"\$TEST_BASE_PORT\""
finding_case_ "lint-ci-ports: background AND-list shift cannot establish the foreground band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c '{ shift; } && : & python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\" ignored"
case_ 0 "lint-ci-ports: a background AND-list group preserves the foreground band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'shift && python3 ci/tools/test_runtime.py --port \"\$1\" & :' _ ignored \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: the background AND-list sees its own shift" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'coproc { :; shift; }; python3 ci/tools/test_runtime.py --port \"\$1\"' _ ignored \"\$TEST_BASE_PORT\""
finding_case_ "lint-ci-ports: a coprocess shift cannot establish the caller band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'coproc CHILD { :; shift; }; python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\" ignored"
case_ 0 "lint-ci-ports: a named coprocess preserves the caller band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'true && { set -- \"\$TEST_BASE_PORT\"; python3 ci/tools/test_runtime.py --port \"\$1\"; }' _"
case_ 0 "lint-ci-ports: a conditional group sees its own positional update" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'false && { set -- \"\$TEST_BASE_PORT\"; }; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: a conditional group cannot establish the caller band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c '{ set -- \"\$TEST_BASE_PORT\"; } > \"\$(python3 ci/tools/test_runtime.py --port \"\$1\")\"' _ ignored"
finding_case_ "lint-ci-ports: a group redirect uses the arguments before the group" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- \"\$TEST_BASE_PORT\" ignored; for item in one two; do python3 ci/tools/test_runtime.py --port \"\$1\"; shift; done' _"
finding_case_ "lint-ci-ports: a loop cannot rely on its first positional value" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'shift | cat; python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: a piped builtin preserves caller arguments" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c '! { :; set -- \"\$TEST_BASE_PORT\"; } | cat; python3 ci/tools/test_runtime.py --port \"\$1\"' _ ignored"
finding_case_ "lint-ci-ports: a negated piped group cannot establish the caller band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'for item in one two; do python3 ci/tools/test_runtime.py --port \"\$1\"; done' _ \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: a read-only loop preserves positional arguments" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- \"\$TEST_BASE_PORT\" ignored; option=last; shopt -s \"\${option}pipe\"; true | { shift; }; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: computed shell options cannot prove pipeline isolation" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- \"\$TEST_BASE_PORT\" ignored; builtin shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: explicit builtin shift changes the argument" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- \"\$TEST_BASE_PORT\"; options=\"errexit ignored\"; set -o \$options; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: a split shell option can replace arguments" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'shopt -s lastpipe; set -- \"\$TEST_BASE_PORT\" ignored; value=\$(true | shift; python3 ci/tools/test_runtime.py --port \"\$1\")' _"
finding_case_ "lint-ci-ports: substitutions inherit shell pipeline options" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- \"\$TEST_BASE_PORT\" ignored; for item in one two; do python3 ci/tools/test_runtime.py --port \"\$1\"; true | shift; shopt -s lastpipe; done' _"
finding_case_ "lint-ci-ports: a later loop option can change the next iteration" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- \"\$TEST_BASE_PORT\" ignored; command -- shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: command option terminator still reaches shift" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'shift() { :; }; set -- ignored \"\$TEST_BASE_PORT\"; shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: a shadowed builtin cannot prove the argument index" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- \"\$TEST_BASE_PORT\" ignored; command -p shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: default-path command still reaches shift" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- ignored \"\$TEST_BASE_PORT\"; command -p -- shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
case_ 0 "lint-ci-ports: default-path shift forwards the new argument" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'bash -c \x27{ set -- "$TEST_BASE_PORT"; } <<EOF\n$(python3 ci/tools/test_runtime.py --port "$1")\nEOF\n\x27 _ ignored'
finding_case_ "lint-ci-ports: a group heredoc expands with the incoming arguments" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- \"\$TEST_BASE_PORT\" ignored; eval \"shift\"; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: evaluated shell code cannot preserve a positional proof" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'eval \"shift() { :; }\"; set -- ignored \"\$TEST_BASE_PORT\"; shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: evaluated shell code makes later builtin resolution uncertain" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- \"\$TEST_BASE_PORT\" ignored; trap \"shift\" DEBUG; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: a trap makes positional updates uncertain" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'set -- \"\$TEST_BASE_PORT\" ignored; operation=shift; \"\$operation\"; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: a computed command cannot preserve a positional proof" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'operation=:; \"\$operation\"; python3 ci/tools/test_runtime.py --port \"\$TEST_BASE_PORT\"' _"
case_ 0 "lint-ci-ports: a direct band remains valid after a computed command" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'shift() ( : ); set -- ignored \"\$TEST_BASE_PORT\"; shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: a subshell-bodied function can shadow shift" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'shift() if true; then :; fi; set -- ignored \"\$TEST_BASE_PORT\"; shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: an if-bodied function can shadow shift" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'bash -c \x27function shift\n{ :; }\nset -- ignored "$TEST_BASE_PORT"; shift; python3 ci/tools/test_runtime.py --port "$1"\x27'
finding_case_ "lint-ci-ports: a function body on the next line can shadow shift" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'bash -c \x27shift() # preserve arguments\n{ :; }\nset -- ignored "$TEST_BASE_PORT"; shift; python3 ci/tools/test_runtime.py --port "$1"\x27'
finding_case_ "lint-ci-ports: a comment before a function body cannot hide shadowing" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'if true; then shift() { :; }; fi; set -- ignored \"\$TEST_BASE_PORT\"; shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: a function after then can shadow shift" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'bash -c \x27shopt -s expand_aliases\nalias shift=:\nset -- ignored "$TEST_BASE_PORT"; shift; python3 ci/tools/test_runtime.py --port "$1"\x27'
finding_case_ "lint-ci-ports: an alias makes positional builtin resolution uncertain" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'shift() {(:); }; set -- ignored \"\$TEST_BASE_PORT\"; shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _"
finding_case_ "lint-ci-ports: a compact brace-bodied function can shadow shift" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'shift() { :; }; value=\$(shift; python3 ci/tools/test_runtime.py --port \"\$1\")' _ ignored \"\$TEST_BASE_PORT\""
finding_case_ "lint-ci-ports: a substitution cannot assume a positional builtin" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'shift() { :; }; value=\$(shift; python3 ci/tools/test_runtime.py --port \"\$TEST_BASE_PORT\")' _"
case_ 0 "lint-ci-ports: a substitution can use an explicit band after a builtin call" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'shift; python3 ci/tools/test_runtime.py --port \"\$1\"; shift() { :; }' _ ignored \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: a later function declaration cannot shadow an earlier shift" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'enable -n shift; shift; python3 ci/tools/test_runtime.py --port \"\$1\"' _ ignored \"\$TEST_BASE_PORT\""
finding_case_ "lint-ci-ports: a disabled shift cannot establish the band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'f() if true; then set -- ignored; fi; f; python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: an if-bodied function preserves caller arguments" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'for item in one two; do set -- \"\$TEST_BASE_PORT\"; python3 ci/tools/test_runtime.py --port \"\$1\"; done' _"
case_ 0 "lint-ci-ports: each loop iteration can establish its own band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'for item in one; do set -- \"\$TEST_BASE_PORT\"; done > \"\$(python3 ci/tools/test_runtime.py --port \"\$1\")\"' _ ignored"
finding_case_ "lint-ci-ports: a loop redirect cannot use the body positionals" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'for item in one; do :; done > \"\$(python3 ci/tools/test_runtime.py --port \"\$TEST_BASE_PORT\")\"' _"
case_ 0 "lint-ci-ports: a loop redirect can use an explicit band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'for item in one; do :; done > \"\$(python3 ci/tools/test_runtime.py --port \"\$1\")\"' _ \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: a read-only loop redirect can use the incoming band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "python3 ci/tools/ci_asan_observation.py run debug bin log bash ci/tools/ci-hang-guard.sh 10 log -- sh -c 'python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: nested launch wrappers preserve a quoted forwarded band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "python3 ci/tools/ci_asan_observation.py run debug bin log bash ci/tools/ci-hang-guard.sh 10 log -- sh -c 'python3 ci/tools/test_runtime.py --port \"\$1\"' _ \$TEST_BASE_PORT"
finding_case_ "lint-ci-ports: nested launch wrappers cannot prove an unquoted forwarded band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "name=ignored; bash -c 'set -- \"\$TEST_BASE_PORT\"; python3 ci/tools/test_runtime.py --port \"\$0\"' \"\$name\""
finding_case_ "lint-ci-ports: a dynamic dollar zero cannot inherit the first set operand" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "name=ignored; bash -c 'set -- \"\$TEST_BASE_PORT\"; python3 ci/tools/test_runtime.py --port \"\$1\"' \"\$name\""
case_ 0 "lint-ci-ports: set can establish the first argument with a dynamic dollar zero" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "$(cat <<'PORT_SHIFT'
set -- "$TEST_BASE_PORT"
extra=ignored
bash -c 'shift 2; python3 ci/tools/test_runtime.py --port "$1"' _ "$1" "$extra" ignored
PORT_SHIFT
)"
finding_case_ "lint-ci-ports: a counted shift cannot assume an unresolved argument list is short" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "$(cat <<'PORT_ANSI'
bash -c $'printf "%s" $\'\xff\''
PORT_ANSI
)"
case_ 0 "lint-ci-ports: nested ANSI-C quotes preserve non-UTF-8 bytes" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'builtin python3 ci/tools/test_runtime.py || :'
case_ 0 "lint-ci-ports: a builtin-only probe cannot launch external Python" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'builtin command python3 ci/tools/test_runtime.py'
finding_case_ "lint-ci-ports: builtin command can launch external Python" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'python3 ci/tools/test_runtime.py --port "\x04"'
finding_case_ "lint-ci-ports: literal control bytes cannot prove an unquoted band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'python3 ci/tools/test_runtime.py --port "\x01"'
finding_case_ "lint-ci-ports: literal control bytes cannot prove a quoted band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'printf "%s" "literal-\x04-\U00010437"'
case_ 0 "lint-ci-ports: workflow fixture preserves a control byte and supplementary Unicode" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'  :\n:\n\n'
case_ 0 "lint-ci-ports: workflow fixture preserves indentation and trailing blank lines" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'bash -c \x27set -- ignored; { set -- "$TEST_BASE_PORT"; "}"; } | cat; python3 ci/tools/test_runtime.py --port "$1"\x27 _'
finding_case_ "lint-ci-ports: a quoted closer cannot end the group" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"

port_command 'if true; then :; else python3 ci/tools/test_runtime.py; fi'
finding_case_ "lint-ci-ports: else runtime needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'if false; then :; elif python3 ci/tools/test_runtime.py; then :; fi'
finding_case_ "lint-ci-ports: elif runtime needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py -- --port "$TEST_BASE_PORT"'
finding_case_ "lint-ci-ports: port after option terminator is ignored" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT" --'
case_ 0 "lint-ci-ports: port before option terminator applies" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'python3 ci/tools/ci_asan_observation.py run debug bin log python3 ci/tools/test_runtime.py'
finding_case_ "lint-ci-ports: observer direct command needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'python3 ci/tools/ci_asan_observation.py run debug bin log echo -- python3 ci/tools/test_runtime.py'
case_ 0 "lint-ci-ports: observer echo is not runtime" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'bash ci/tools/ci-hang-guard.sh 10 log -- echo -- python3 ci/tools/test_runtime.py'
case_ 0 "lint-ci-ports: guard echo is not runtime" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal arithmetic fixture
port_command 'mask=$((8 << (1 + 1)))'
case_ 0 "lint-ci-ports: unrelated arithmetic shift is valid" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal arithmetic fixture
port_command $'(( count = 1 << 2 ))\npython3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: standalone arithmetic shift is valid" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'if (( count = 1 << 2 )); then\npython3 ci/tools/test_runtime.py\nfi'
finding_case_ "lint-ci-ports: standalone arithmetic does not hide runtime" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal arithmetic fixture
port_command 'mask=$((8 << (1 + 1))); python3 ci/tools/test_runtime.py'
finding_case_ "lint-ci-ports: arithmetic does not hide runtime" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'mask=$((8 << (1 + 1))); python3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: arithmetic with banded runtime passes" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal arithmetic fixture
port_command 'mask=$((1 + $(python3 ci/tools/test_runtime.py)))'
finding_case_ "lint-ci-ports: runtime inside arithmetic needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'mask=$((1 + $(python3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT")))'
case_ 0 "lint-ci-ports: runtime inside arithmetic accepts band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'python3 -- ci/tools/test_runtime.py'
finding_case_ "lint-ci-ports: Python terminator still runs script" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 -u -- ci/tools/test_runtime.py --port "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: Python terminator accepts band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command '( python3 ci/tools/test_runtime.py )'
finding_case_ "lint-ci-ports: subshell runtime needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command '(python3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT")'
case_ 0 "lint-ci-ports: subshell runtime passes port" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'echo "( python3 ci/tools/test_runtime.py )"'
case_ 0 "lint-ci-ports: quoted parentheses are literal" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'echo \( python3 ci/tools/test_runtime.py \)'
case_ 0 "lint-ci-ports: escaped parentheses are literal" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py --port "${TEST_BASE_PORT:?}"'
case_ 0 "lint-ci-ports: required nonempty band expansion" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py --port "${TEST_BASE_PORT?}"'
case_ 0 "lint-ci-ports: required set band expansion" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py --port "${TEST_BASE_PORT:-0}"'
finding_case_ "lint-ci-ports: fallback expansion is not the band" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command '{ python3 ci/tools/test_runtime.py; }'
finding_case_ "lint-ci-ports: brace group runtime needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command '{ python3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT"; }'
case_ 0 "lint-ci-ports: brace group runtime passes port" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'echo { python3 ci/tools/test_runtime.py'
case_ 0 "lint-ci-ports: brace argument is not a group" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'echo "{" python3 ci/tools/test_runtime.py'
case_ 0 "lint-ci-ports: quoted brace is literal" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'echo \{ python3 ci/tools/test_runtime.py'
case_ 0 "lint-ci-ports: escaped brace is literal" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py >$(mktemp) --port "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: redirect substitution preserves port" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py >$(python3 ci/tools/test_runtime.py) --port "$TEST_BASE_PORT"'
finding_case_ "lint-ci-ports: runtime inside substitution needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py >$(python3 ci/tools/test_runtime.py --port "$TEST_BASE_PORT") --port "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: runtime inside substitution passes port" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'python3 ci/tools/test_runtime.py >$(printf "%s" "$(printf x)") --port "$TEST_BASE_PORT"'
case_ 0 "lint-ci-ports: nested redirect substitution preserves port" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command 'echo \$\(python3 ci/tools/test_runtime.py\)'
case_ 0 "lint-ci-ports: escaped substitution is literal" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "echo '\$(python3 ci/tools/test_runtime.py)'"
case_ 0 "lint-ci-ports: single quoted substitution is literal" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command 'echo "$(python3 ci/tools/test_runtime.py)"'
finding_case_ "lint-ci-ports: double quoted substitution executes" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<EOF\ndata\\\nEOF\npython3 ci/tools/test_runtime.py\nEOF'
case_ 0 "lint-ci-ports: unquoted heredoc continuation joins delimiter" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<-EOF\n\tdata\\\n\tEOF\n\tpython3 ci/tools/test_runtime.py\n\tEOF'
case_ 0 "lint-ci-ports: tab stripped heredoc continuation joins delimiter" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<\x27EOF\x27\ndata\\\nEOF\npython3 ci/tools/test_runtime.py'
finding_case_ "lint-ci-ports: quoted heredoc does not join delimiter" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<EOF\ndata\\\\\nEOF\npython3 ci/tools/test_runtime.py'
finding_case_ "lint-ci-ports: escaped heredoc backslash does not join" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'result=$(printf x # note (\n)'
case_ 0 "lint-ci-ports: substitution comment parentheses are ignored" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal substitution for the fixture
port_command 'result=$(printf x#note\()'
case_ 0 "lint-ci-ports: hash inside word is not a comment" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command $'python3 ci/tools/test_runtime.py --port $TEST_BASE_\\\nPORT'
case_ 0 "lint-ci-ports: continued bare variable expands" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command $'python3 ci/tools/test_runtime.py --port "${TEST_BASE_\\\nPORT:?}"'
case_ 0 "lint-ci-ports: continued braced variable expands" bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC2016 # preserve the literal for the workflow fixture
port_command $'python3 ci/tools/test_runtime.py --port \x27$TEST_BASE_\\\nPORT\x27'
finding_case_ "lint-ci-ports: single quoted continued variable is literal" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
# shellcheck disable=SC1003,SC2016 # preserve the trailing backslashes and variable
port_command "$(printf '%s\n%s' 'python3 ci/tools/test_runtime.py --port $TEST_BASE_\\' 'PORT')"
finding_case_ "lint-ci-ports: escaped backslash does not continue variable" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<-EOF\nEO\\\n\tF\npython3 ci/tools/test_runtime.py\nEOF'
case_ 0 "lint-ci-ports: interior tab survives heredoc continuation" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'cat <<-EOF\n\tEO\\\nF\npython3 ci/tools/test_runtime.py'
finding_case_ "lint-ci-ports: continued heredoc delimiter resumes checking" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'result=$(cat <<\x27EOF\x27\n)\nEOF\n)'
case_ 0 "lint-ci-ports: quoted heredoc inside substitution is data" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'result=$(cat <<EOF\n)\nEOF\n)'
case_ 0 "lint-ci-ports: plain heredoc inside substitution is data" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'result=$(cat <<-EOF\n\t)\n\tEOF\n)'
case_ 0 "lint-ci-ports: tab stripped heredoc inside substitution is data" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command $'result=$(cat <<\x27EOF\x27\n)\nEOF\npython3 ci/tools/test_runtime.py\n)'
finding_case_ "lint-ci-ports: runtime after substitution heredoc needs port" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: shell positional port passes band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'python3 ci/tools/test_runtime.py --port \"\$1\"' _ 0 \"\$TEST_BASE_PORT\""
finding_case_ "lint-ci-ports: wrong shell positional port rejected" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash -c 'python3 ci/tools/test_runtime.py --port \"\$1\"' \"\$TEST_BASE_PORT\""
finding_case_ "lint-ci-ports: shell arg zero is not arg one" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash ci/tools/ci-hang-guard.sh 10 log -- bash -c 'python3 ci/tools/test_runtime.py --port \"\$1\"' _ \"\$TEST_BASE_PORT\""
case_ 0 "lint-ci-ports: guard shell positional port passes band" bash ci/tools/lint-ci-ports.sh "$port_fixture"
port_command "bash ci/tools/ci-hang-guard.sh 10 log -- bash -c 'python3 ci/tools/test_runtime.py --port \"\$1\"' _ 0 \"\$TEST_BASE_PORT\""
finding_case_ "lint-ci-ports: guard wrong shell positional port rejected" 'runs test_runtime.py without --port from TEST_BASE_PORT' bash ci/tools/lint-ci-ports.sh "$port_fixture"
echo "ok   lint-ci-ports: $port_syntax_count decoded fixture Bash syntax checks"
rm -f "$port_fixture"

# A job whose only binder is `prove` (not ci/tools/test_runtime.py) used to be
# exempt from the "declare TEST_BASE_PORT" requirement, even though `prove` is
# already a BINDERS member and the ordering check already treats it as one.
# Found downstream as a failed negative control: deleting a prove-only job's
# band left this check green.
policy_ 1 prove-only-binder-exempt ports

# The other half of the same defect: a prove job may declare a unique band,
# satisfy every check above, and still bind 1984, because Test::Nginx reads
# TEST_NGINX_PORT and has never heard of TEST_BASE_PORT. The driver's
# pass-through guard is keyed on starts_runtime, so it never covered `prove`.
policy_ 1 prove-band-not-passed-through ports

# A workflow_call member with a trigger of its own runs twice, or beside CI Deep, and
# both runs are green.
policy_ 1 member-with-push cadence
policy_ 1 member-with-schedule cadence
policy_ 0 member-called-only cadence

# A manual run passes numbers as text, and the called workflow then never starts.
policy_msg_ inputs-number-as-text inputs '2 finding'
policy_ 0 inputs-number-ok inputs

# In the git hook the policy checks judge the index, not the files beside it.
stagedroot="$(mktemp -d)" || exit 2
staged_() {
    # shellcheck disable=SC2016 # $1 and $2 expand in the child shell
    case_ "$1" "ci-inputs $2" env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE \
        -u WORKFLOW_POLICY_ROOT LINT_MODE="$3" \
        bash -c 'cd "$1" && bash ci/linter/lint-ci-inputs.sh' _ "$stagedroot"
}
mkdir -p "$stagedroot/ci/linter"
cp ci/linter/lib.sh ci/linter/lint-ci-inputs.sh ci/linter/workflow_policy.py "$stagedroot/ci/linter/"
cp -R ci/linter/fixtures/policy/inputs-number-as-text/.github "$stagedroot/"
if (unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE && cd "$stagedroot" && git init -q && git add -A); then
    cp -R ci/linter/fixtures/policy/inputs-number-ok/.github "$stagedroot/"
    staged_ 1 "staged: the index has the finding" staged
    staged_ 0 "all: the files are repaired" all
else
    echo "FAIL ci-inputs staged: cannot build the fixture repository" >&2
    rc=1
fi
rm -rf "${stagedroot:?}"

# The three ways a secret goes missing between a caller and a member, none of
# which fails anything at the time it is introduced. `inherit` is green and
# merely over-broad; an untyped declaration starts the call with an empty
# string; an undeclared secret is dropped at the boundary while both halves
# read as correct in isolation. These run as a GROUP with secrets-typed-ok:
# this repo declares no secrets, so without a green fixture that DOES, the
# three reds would be equally consistent with "any mention of a secret is
# flagged" -- and the live check would be asserting green over an empty set.
policy_ 1 secrets-inherit secrets
# The same defect one repository over. The caller loop filtered to local
# members BEFORE judging `inherit`, so a call to
# `owner/repo/.github/workflows/x.yml@ref` was skipped -- the case where
# `inherit` is WORST, since the secret set crosses a repository boundary to a
# moving ref. Distinct from secrets-inherit: reordering that filter back below
# the inherit branch leaves the local fixture red and only this one green.
policy_ 1 secrets-inherit-external secrets
# The third case that filter used to swallow: an external call whose `secrets:`
# is neither a mapping nor `inherit`. `inherit` was hoisted above the filter,
# but the SHAPE check stayed below it, so `secrets: false` on an external member
# reported clean over a caller GitHub refuses to start. Exit 2, not 1 -- an
# uninterpretable `secrets:` means the check did not run over that call, so
# policy_msg_ (which hardcodes exit 1) cannot assert this one. Moving the shape
# check back below `if not local` turns this fixture green while every other
# secrets fixture stays exactly as it is.
policy_ 2 secrets-malformed-external secrets
# Message-asserted: a null spec is exactly the input that crashes `.get()` if
# the isinstance guard is removed, and a traceback also exits 1.
policy_msg_ secrets-untyped secrets 'declares secret .* untyped'
# secrets-optional is NOT redundant with secrets-untyped. Disarming the
# `required is not True` test left secrets-untyped red anyway -- it trips the
# missing-key branch -- so the value test had no control of its own. A mutant
# that survives is a branch nothing is gating.
policy_ 1 secrets-optional secrets
# ...and secrets-no-required-key is not redundant with EITHER. `NAME:` with
# nothing under it parses to null, and null `is not True`, so the value branch
# covers secrets-untyped even when the missing-key branch is deleted. Only a
# spec that is a real mapping without the key separates the two.
policy_ 1 secrets-no-required-key secrets
policy_ 1 secrets-undeclared secrets
# The mirror of secrets-undeclared, and the direction the check missed when
# first written: member requires it, caller wires nothing.
policy_ 1 secrets-required-not-wired secrets
policy_ 0 secrets-typed-ok secrets

# A mistyped pool label in a schedule-only workflow. The trust half of the
# runners check does not apply to a workflow no fork can reach, and skipping it
# used to skip the LABEL membership test with it -- while actionlint, the only
# other thing that reads runner labels, stays silent on the `fromJSON(...)`
# selectors this repo uses everywhere. Six selectors in bump.yml and ci-deep.yml
# had no label checking at all. These two run as a PAIR: the -ok fixture is the
# same file spelled correctly, and without it the red below is equally
# consistent with "every non-PR-reachable workflow is now flagged".
policy_ 1 schedule-only-runner-labels runners
policy_ 0 schedule-only-runner-labels-ok runners

# Runner-home paths (CI-F1). The pool slot's home can be read-only or shared, so
# a cache or tool path under ~/.cache or ~/.local fails there. Three reds cover
# a workflow ~/.cache, a workflow $HOME/.local/bin and a composite action
# ${HOME}/.cache; the -ok fixture holds the same strings only in comments plus a
# $RUNNER_TEMP path and must stay clean, so the reds are not "any mention".
policy_ 0 clean home
policy_ 0 home-comment-ok home
policy_msg_ home-cache home '[~]/\.cache'
policy_msg_ home-local-bin home 'HOME/\.local'
policy_msg_ home-action home 'HOME\}/\.cache'

# CT-LINT-CI-RUNNERS-ACTIONS-SCOPE: the wrapper's relevance filter must include
# composite actions, or an action-only change skips the `home` check entirely.
# The explicit file selects only relevance; the policy reads the fixture tree.
# Red: action-only change over the ~/.cache fixture. Green pair: same selection
# over the clean fixture, so the red is the finding and not "any action file".
case_ 1 "lint-ci-runners.sh: an action-only change runs the home check (red)" \
    env WORKFLOW_POLICY_ROOT=ci/linter/fixtures/policy/home-action \
    ci/linter/lint-ci-runners.sh .github/actions/build-cache/action.yml
case_ 0 "lint-ci-runners.sh: an action-only change over a clean tree stays green" \
    env WORKFLOW_POLICY_ROOT=ci/linter/fixtures/policy/clean \
    ci/linter/lint-ci-runners.sh .github/actions/build-cache/action.yml

# WIRING CONTROLS. These assert that a checker is reachable at all, which is a
# weaker claim than "it goes red on a defect" -- the red-direction probes need
# real tools and live in each checker's header instead, so this file keeps its
# no-linter-required property. They exist because both failures below were
# silent: a checker nobody dispatches and a hook nobody runs look exactly like a
# clean tree.
#
# core.hooksPath REPLACES .git/hooks/, so `pre-commit install` writes a file git
# never reads. Measured 2026-08-02: trailing whitespace and a missing final
# newline committed clean past the hooks whose only job is those two things.
# .githooks/pre-commit therefore has to invoke pre-commit itself.
case_ 0 "the commit hook invokes the pre-commit-config hooks" \
    grep -q '^ *pre-commit run' .githooks/pre-commit

case_ 0 "Semgrep engine/rule/consumer mutations are all red" \
    bash ci/linter/check_semgrep_pin_controls.sh

# run-all.sh dispatches by glob, so a checker that is not executable, or is
# named outside the lint-*.sh pattern, is silently not run.
# Every glob-discovered checker is named in lint.yml's LINT_ONLY.
#
# run-all.sh picks checkers up by glob, but CI narrows the run to an explicit
# allowlist, and nothing connected the two: a checker added to ci/linter/ ran
# locally and in the pre-commit hook while being silently absent from every PR.
# A gate that runs everywhere except
# the merge path is the one place it is load-bearing.
missing=""
only="$(sed -n 's/^ *LINT_ONLY: *//p' .github/workflows/lint.yml)"
for s in ci/linter/lint-*.sh; do
    n="${s#ci/linter/lint-}"; n="${n%.sh}"
    # "c" is deliberately excluded: security-scanners.yml runs its tools.
    [ "$n" = "c" ] && continue
    # In-process membership. `printf | grep -qx` can invert its verdict when
    # grep -q exits early and printf's write hits EPIPE -- same defect that
    # took the astgrep guard red on CI only; see lint-astgrep.sh.
    found=""
    for k in $only; do
        [ "$k" = "$n" ] && { found=1; break; }
    done
    [ -n "$found" ] || missing="$missing $n"
done
if [ -z "$missing" ]; then
    echo "ok   every checker is named in lint.yml LINT_ONLY"
else
    echo "FAIL checkers absent from lint.yml LINT_ONLY:$missing" >&2
    echo "       | they run locally and in the hook, but never on a PR" >&2
    rc=1
fi

case_ 0 "lint-spelling is dispatched by run-all.sh" \
    bash -c 'ci/linter/run-all.sh --list | grep -q lint-spelling.sh'

# EACH TOOL RUNS ONCE PER COMMIT (CI-P1). .githooks/pre-commit runs run-all.sh
# and then the pre-commit framework; a tool named by a run-all checker AND by a
# hook in .pre-commit-config.yaml runs twice per commit and, worse, can have two
# thresholds that drift apart (the ast-grep PROMOTED list used to be kept equal
# to the hook's --error= flags by this very file). run-all owns these tools; the
# config keeps only hygiene hooks and gitleaks, which no checker covers.
run_all_tools="flawfinder semgrep cppcheck ast-grep ruff shellcheck actionlint"
dup_tools() {
    local cfg="$1" t found=""
    for t in $run_all_tools; do
        grep -qE "^[[:space:]]*- id: ${t}[[:space:]]*$" "$cfg" && found="$found $t"
    done
    printf '%s' "$found"
}
dupes="$(dup_tools .pre-commit-config.yaml)"
if [ -z "$dupes" ]; then
    echo "ok   no run-all.sh-owned tool is also a .pre-commit-config.yaml hook"
else
    echo "FAIL tools listed in both run-all.sh and .pre-commit-config.yaml:$dupes" >&2
    echo "       | each would run twice per commit; keep them in run-all only" >&2
    rc=1
fi
# Negative control: a config that re-adds one must be reported, or the check
# above is vacuous (an empty answer is also what a broken grep returns).
dupcfg="$(mktemp)"
{ cat .pre-commit-config.yaml; printf '      - id: semgrep\n      - id: ruff\n'; } > "$dupcfg"
dd="$(dup_tools "$dupcfg")"
rm -f "$dupcfg"
if [ "$dd" = " semgrep ruff" ]; then
    echo "ok   duplicate-tool detector reports a re-added hook (control)"
else
    echo "FAIL duplicate-tool detector control: expected ' semgrep ruff', got '$dd'" >&2
    rc=1
fi

# The tool checkers named above must still exist in run-all's glob, so "owned by
# run-all" stays true.
for t in lint-c lint-astgrep lint-python lint-sh lint-yaml lint-astgrep-essentials; do
    [ -x "ci/linter/$t.sh" ] || { echo "FAIL run-all checker ci/linter/$t.sh missing or not executable" >&2; rc=1; }
done

ck="$(sed -n '/^PROMOTED=(/,/^)/p' ci/linter/lint-astgrep.sh \
      | sed -nE 's/^[[:space:]]+([a-z0-9-]+)[[:space:]]*$/\1/p' | sort -u)"
if [ -z "$ck" ]; then
    # An empty set means a parse that stopped matching, not agreement.
    echo "FAIL ast-grep PROMOTED parse found nothing in lint-astgrep.sh" >&2
    rc=1
fi

# The hook invokes the selector after the linters (CI-P5), and each gate once.
hook_line() { grep -nF -- "$1" .githooks/pre-commit | cut -d: -f1; }
hook_run_all="$(hook_line 'run-all.sh" --staged')"
hook_tests="$(hook_line 'precommit-tests.sh" --staged')"
if [ -n "$hook_run_all" ] && [ -n "$hook_tests" ] \
   && [ "$(grep -cF 'run-all.sh" --staged' .githooks/pre-commit)" -eq 1 ] \
   && [ "$hook_run_all" -lt "$hook_tests" ]; then
    echo "ok   the commit hook calls run-all.sh --staged once, then precommit-tests.sh --staged"
else
    echo "FAIL .githooks/pre-commit must call run-all.sh --staged once, before precommit-tests.sh --staged" >&2
    rc=1
fi

# Full essentials pack (CI-P2): red on an error-severity hit, green on warnings
# only and on a clean file, exit 2 when the pack root is missing.
ess_fx=ci/linter/fixtures/essentials
case_ 1 "lint-astgrep-essentials.sh: an error-severity hit blocks" \
    ci/linter/lint-astgrep-essentials.sh "$ess_fx/error.lua"
case_ 0 "lint-astgrep-essentials.sh: warning-only findings do not block" \
    ci/linter/lint-astgrep-essentials.sh "$ess_fx/warning.lua"
case_ 0 "lint-astgrep-essentials.sh: a clean file passes" \
    ci/linter/lint-astgrep-essentials.sh "$ess_fx/clean.lua"
case_ 2 "lint-astgrep-essentials.sh: a missing pack root is exit 2" \
    env AST_GREP_ESSENTIALS=/nonexistent/essentials \
    ci/linter/lint-astgrep-essentials.sh "$ess_fx/clean.lua"
case_ 0 "lint-astgrep-essentials.sh: ESSENTIALS_ADVISORY keeps errors non-blocking" \
    env ESSENTIALS_ADVISORY=1 ci/linter/lint-astgrep-essentials.sh "$ess_fx/error.lua"

# A malformed ast-grep stream is "could not run" (2), not an error finding (1).
bad_bin="$(mktemp -d "${TMPDIR:-/tmp}/essbad.XXXXXX")"
printf '#!/bin/sh\necho "not json"\nexit 1\n' > "$bad_bin/ast-grep"
chmod +x "$bad_bin/ast-grep"
case_ 2 "lint-astgrep-essentials.sh: an unparseable stream is exit 2, not a finding" \
    env PATH="$bad_bin:$PATH" ci/linter/lint-astgrep-essentials.sh "$ess_fx/error.lua"
rm -rf "${bad_bin:?}"

# Every PROMOTED name must be accepted by the guard against the REAL ruleset.
# This is the control for the CI-only inversion fixed 2026-08-14: the guard was
# built on `printf "%s\n" "${KNOWN[@]}" | grep -qx`, and when grep -q exited on
# its first match printf could take an EPIPE, whose non-zero status the `||`
# read as "this rule does not exist". c-format-string was condemned on the
# runner while its rule file sat in the tree, correctly tagged.
#
# Asserting "the checker exits 0 today" would NOT catch that -- it was green
# locally throughout. So drive the guard's own inputs: resolve the ids exactly
# as the checker does and require every promoted name to be found.
known_ids="$(grep -rhE '^id:[[:space:]]*' ci/ast-grep/rules/ \
             | sed -E 's/^id:[[:space:]]*//; s/[[:space:]]*$//' | sort -u)"
if [ -z "$known_ids" ]; then
    echo "FAIL promoted-resolves control: no rule ids parsed from ci/ast-grep/rules/" >&2
    rc=1
else
    unresolved=""
    for r in $ck; do
        hit=""
        for k in $known_ids; do
            [ "$k" = "$r" ] && { hit=1; break; }
        done
        [ -n "$hit" ] || unresolved="$unresolved $r"
    done
    if [ -z "$unresolved" ]; then
        echo "ok   every PROMOTED ast-grep rule resolves to a defined rule id"
    else
        echo "FAIL PROMOTED names with no defining rule id:$unresolved" >&2
        rc=1
    fi
fi

# Unparsable YAML is "could not run" (2), never "clean" -- GitHub may still
# read a file this parser rejects, so a verdict over the rest of the tree would
# be unsupported. Fixture is generated: a committed broken-YAML file would trip
# yamllint on the real tree.
badroot="$(mktemp -d)"
trap 'rm -rf "$badroot"' EXIT
mkdir -p "$badroot/.github/workflows"
printf 'on: [pull_request\njobs: {\n' > "$badroot/.github/workflows/broken.yml"
case_ 2 "policy runners: unparsable YAML is exit 2, not clean" \
    env "WORKFLOW_POLICY_ROOT=$badroot" python3 ci/linter/workflow_policy.py runners

# ----------------------------------------------------------------------------
# A valid digest in the wrong position must fail and stamping must repair it.
stamp_root="$(mktemp -d)"
git -C "$stamp_root" init -q
mkdir -p "$stamp_root/.github/workflows"
printf 'name: fixture\n' > "$stamp_root/.github/workflows/ci.yml"
case_ 0 "sync-stamp: stamp fixture" env -C "$stamp_root" bash "$ROOT/ci/tools/sync-stamp.sh"
# shellcheck disable=SC2016 # awk-style sed command uses a literal address
sed -i '1{h;d}; $G' "$stamp_root/.github/workflows/ci.yml"
finding_case_ "sync-stamp: reject misplaced stamp" 'MISPLACED stamp:' env -C "$stamp_root" bash "$ROOT/ci/tools/sync-stamp.sh" --check
case_ 0 "sync-stamp: repair misplaced stamp" env -C "$stamp_root" bash "$ROOT/ci/tools/sync-stamp.sh"
case_ 0 "sync-stamp: repaired stamp checks" env -C "$stamp_root" bash "$ROOT/ci/tools/sync-stamp.sh" --check
mkdir -p "$stamp_root/.github/scripts"
printf '#!/bin/sh\necho fixture\n' > "$stamp_root/.github/scripts/example.sh"
case_ 0 "sync-stamp: stamp shebang fixture" env -C "$stamp_root" bash "$ROOT/ci/tools/sync-stamp.sh"
case_ 0 "sync-stamp: stamp after shebang checks" env -C "$stamp_root" bash "$ROOT/ci/tools/sync-stamp.sh" --check
# shellcheck disable=SC2016 # the sed command refers to the last line
sed -i '2{h;d}; $G' "$stamp_root/.github/scripts/example.sh"
finding_case_ "sync-stamp: reject moved shebang stamp" 'MISPLACED stamp:' env -C "$stamp_root" bash "$ROOT/ci/tools/sync-stamp.sh" --check
case_ 0 "sync-stamp: repair shebang stamp" env -C "$stamp_root" bash "$ROOT/ci/tools/sync-stamp.sh"
case_ 0 "sync-stamp: repaired shebang checks" env -C "$stamp_root" bash "$ROOT/ci/tools/sync-stamp.sh" --check
rm -rf "${stamp_root:?}"

# Every lint wrapper must observe failure from its file-list producer.
#
# Process substitution returns mapfile's status, not lint_files' status. The
# fake git below emits a plausible prefix and then fails, reproducing the
# dangerous case: a truncated/empty selection that used to look clean. Run the
# control through every wrapper that loads lint_files, including lint-sh.sh's
# two-list path. The matching empty-selection control preserves the legitimate
# no-relevant-files behavior.
listroot="$(mktemp -d)"
trap 'rm -rf "$badroot" "$listroot"' EXIT
mkdir -p "$listroot/bin"
cat > "$listroot/bin/git" <<'GITEOF'
#!/usr/bin/env bash
if [ "${1:-}" = "ls-files" ]; then
    if [ -n "${GIT_LS_FILES_OK:-}" ]; then
        printf '%s\0' src/ngx_http_cache_turbo_module.c
        exit 0
    fi
    if [ -n "${GIT_FAIL_SECOND_STATE:-}" ]; then
        call=0
        [ ! -f "$GIT_FAIL_SECOND_STATE" ] \
            || read -r call < "$GIT_FAIL_SECOND_STATE"
        printf '%s\n' "$((call + 1))" > "$GIT_FAIL_SECOND_STATE"
        printf '%s\0' config
        [ "$call" -eq 0 ] && exit 0
        exit 1
    fi
    printf '%s\0' src/ngx_http_cache_turbo_shm.c
    exit 1
fi
exec "${REAL_GIT:?}" "$@"
GITEOF
chmod +x "$listroot/bin/git"
cat > "$listroot/bin/grep" <<'GREPEOF'
#!/usr/bin/env bash
if [ -n "${GREP_FAIL_FILTER:-}" ] && [ "${1:-}" = "-Ev" ]; then
    printf '%s\n' src/ngx_http_cache_turbo_module.c
    : > "${GREP_FAIL_FILTER_MARKER:?}"
    exit 2
fi
if [ -n "${GREP_FAIL_YAML_SUBSET:-}" ] && [ "${1:-}" = "-E" ] \
   && [ "${2:-}" = '^\.github/workflows/' ]; then
    exit 2
fi
if [ -n "${GREP_FAIL_RULE_IDS:-}" ] && [ "${1:-}" = "-rhE" ]; then
    printf '%s\n' \
        'id: c-memcpy-sizeof-pointer' \
        'id: c-sizeof-wrong-operand' \
        'id: c-unbounded-string-copy' \
        'id: c-format-string' \
        'id: c-shell-exec'
    exit 1
fi
exec "${REAL_GREP:?}" "$@"
GREPEOF
chmod +x "$listroot/bin/grep"
cat > "$listroot/bin/ast-grep" <<'ASTEOF'
#!/usr/bin/env bash
exit 0
ASTEOF
chmod +x "$listroot/bin/ast-grep"
cat > "$listroot/bin/yamllint" <<'YAMLEOF'
#!/usr/bin/env bash
exit 0
YAMLEOF
chmod +x "$listroot/bin/yamllint"
for tool in actionlint zizmor; do
    cat > "$listroot/bin/$tool" <<'WORKFLOWEOF'
#!/usr/bin/env bash
if [ "${1:-}" = -version ]; then
    echo 1.7.12
    exit 0
fi
[ -z "${YAML_REJECT_WORKFLOW_TOOLS:-}" ] || exit 99
for arg in "$@"; do
    [ "$arg" = "${YAML_EXPECT_WORKFLOW:-}" ] && exit 0
done
exit 1
WORKFLOWEOF
    chmod +x "$listroot/bin/$tool"
done

lint_file_wrappers=(
    ci/linter/lint-astgrep-essentials.sh
    ci/linter/lint-astgrep.sh
    ci/linter/lint-atomic-ordering.sh
    ci/linter/lint-c.sh
    ci/linter/lint-carve-init.sh
    ci/linter/lint-ci-cadence.sh
    ci/linter/lint-ci-inputs.sh
    ci/linter/lint-ci-ports.sh
    ci/linter/lint-ci-runners.sh
    ci/linter/lint-ci-secrets.sh
    ci/linter/lint-nginx.sh
    ci/linter/lint-park-contract.sh
    ci/linter/lint-perl.sh
    ci/linter/lint-python.sh
    ci/linter/lint-resume-order.sh
    ci/linter/lint-sh.sh
    ci/linter/lint-shm-lock.sh
    ci/linter/lint-spelling.sh
    ci/linter/lint-stripe-seam.sh
    ci/linter/lint-suite-docs.sh
    ci/linter/lint-sync-stamp.sh
    ci/linter/lint-yaml.sh
)

# Keep the test inventory equal to the wrappers that actually call the shared
# loader. Both sets are sorted before comparison; no producer runs behind
# process substitution, so an inventory-build failure cannot look like a match.
actual_wrappers=()
for wrapper in ci/linter/lint-*.sh; do
    while IFS= read -r line; do
        if [[ "$line" =~ ^[[:space:]]*lint_files_into[[:space:]] ]]; then
            actual_wrappers+=("$wrapper")
            break
        fi
    done < "$wrapper"
done
if actual_sorted="$(printf '%s\n' "${actual_wrappers[@]}" | LC_ALL=C sort)" \
   && expected_sorted="$(printf '%s\n' "${lint_file_wrappers[@]}" | LC_ALL=C sort)"; then
    if [ "$actual_sorted" = "$expected_sorted" ]; then
        echo "ok   every lint_files_into wrapper has producer and empty controls"
    else
        echo "FAIL lint_files_into wrapper-control inventory differs" >&2
        printf 'actual wrappers:\n%s\nexpected wrappers:\n%s\n' \
            "$actual_sorted" "$expected_sorted" >&2
        rc=1
    fi
else
    echo "FAIL could not sort lint_files_into wrapper-control inventory" >&2
    rc=1
fi

for wrapper in "${lint_file_wrappers[@]}"; do
    case_ 2 "${wrapper##*/}: a failing file-list producer is exit 2" \
        env PATH="$listroot/bin:$PATH" REAL_GIT="$(command -v git)" \
        REAL_GREP="$(command -v grep)" \
        LINT_MODE=all "$wrapper"
    case_ 0 "${wrapper##*/}: a legitimate empty selection stays clean" \
        "$wrapper" ci/linter/no-such-selection
done

# lint-sh.sh has two independent selections. Prove the second one is not merely
# converted in the diff while the first return still determines the verdict.
rm -f -- "$listroot/second-call"
case_ 2 "lint-sh.sh: its second file-list producer also propagates failure" \
    env PATH="$listroot/bin:$PATH" REAL_GIT="$(command -v git)" \
    REAL_GREP="$(command -v grep)" \
    GIT_FAIL_SECOND_STATE="$listroot/second-call" LINT_MODE=all \
    ci/linter/lint-sh.sh

# Regex failure is "could not run", while a valid regex matching no selected
# file is the legitimate empty case. Both go through the shared helper itself.
case_ 2 "lint_files_into: an invalid filter regex is exit 2" \
    bash -c '. ci/linter/lib.sh; files=(); lint_files_into files "[" ci/linter/lib.sh'
# shellcheck disable=SC2016  # array expands in the inner bash, not this script
case_ 0 "lint_files_into: a valid no-match clears the target array" \
    bash -c '. ci/linter/lib.sh; files=(stale); lint_files_into files "^src/" ci/linter/lib.sh; [ "${#files[@]}" -eq 0 ]'

# lint_files is public independently of the array loader. Its Git pipeline must
# preserve both disabled and enabled errexit state in the shell that calls it.
# shellcheck disable=SC2016  # shell flags expand in the inner bash
case_ 0 "lint_files: a direct call preserves caller errexit state" \
    bash -c '. ci/linter/lib.sh
        set +e
        lint_files "a^" > /dev/null
        [[ "$-" != *e* ]]
        set -e
        lint_files "a^" > /dev/null
        [[ "$-" == *e* ]]'

# A failed explicit-path emitter after a valid record must invalidate the
# complete selection. The third item pins the old loop's dangerous behavior:
# it continued after the failure, emitted a later record, and returned clean.
# shellcheck disable=SC2016  # function state expands in the inner bash
case_ 2 "lint_files: explicit emitter failure after a prefix is exit 2" \
    bash -c '. ci/linter/lib.sh
        _lint_emit_file() {
            emit_count=$((emit_count + 1))
            case "$emit_count" in
                1) printf "prefix\0" ;;
                2) return 1 ;;
                3) printf "later\0" ;;
            esac
        }
        emit_count=0
        set +e
        lint_files "." first second third > /dev/null'

# Bash functions use dynamic scoping. The old loader's local `item` shadowed a
# caller array with that name, so it silently returned the caller's stale list.
# Namespaced internals make that formerly colliding public target usable, while
# the internal namespace and all library-owned LINT_* globals stay private.
# shellcheck disable=SC2016  # array expands in the inner bash
case_ 0 "lint_files_into: a former local-name collision loads the caller array" \
    bash -c '. ci/linter/lib.sh
        item=(stale)
        lint_files_into item "^ci/linter/lib\\.sh$" ci/linter/lib.sh
        [ "${#item[@]}" -eq 1 ] && [ "${item[0]}" = ci/linter/lib.sh ]'
case_ 2 "lint_files_into: its helper namespace is a reserved target" \
    bash -c '. ci/linter/lib.sh; _lfi_item=(); lint_files_into _lfi_item "." ci/linter/lib.sh'
case_ 2 "lint_files_into: LINT_EXCLUDE_RE is a reserved target" \
    bash -c '. ci/linter/lib.sh; lint_files_into LINT_EXCLUDE_RE "." ci/linter/lib.sh'
case_ 2 "lint_files_into: LINT_MODE is a reserved target" \
    bash -c '. ci/linter/lib.sh; lint_files_into LINT_MODE "." ci/linter/lib.sh'

# Exact old-code probe: the former grep filter emitted a plausible source path,
# then exited 2; its trailing `|| true` masked that failure. The in-process
# matcher must not invoke the shim at all. If a future refactor restores an
# external filter, the marker makes the masked status observable.
rm -f -- "$listroot/filter-grep-ran"
# shellcheck disable=SC2016  # array/marker expand in the inner bash
case_ 0 "lint_files_into: a partial-output grep filter cannot be masked" \
    env PATH="$listroot/bin:$PATH" REAL_GIT="$(command -v git)" \
    REAL_GREP="$(command -v grep)" GIT_LS_FILES_OK=1 GREP_FAIL_FILTER=1 \
    GREP_FAIL_FILTER_MARKER="$listroot/filter-grep-ran" bash -c \
    '. ci/linter/lib.sh; files=(); lint_files_into files "^src/.*\\.[ch]$"; [ "${#files[@]}" -eq 1 ]; [ ! -e "$GREP_FAIL_FILTER_MARKER" ]'

# The ast-grep wrapper builds a second filesystem-backed work list from the
# vendored rule tree. A complete plausible promoted set must not turn a later
# traversal/read failure into a KNOWN array that passes the membership guard.
case_ 2 "lint-astgrep.sh: a failing rule-id producer is exit 2" \
    env PATH="$listroot/bin:$PATH" REAL_GIT="$(command -v git)" \
    REAL_GREP="$(command -v grep)" \
    GREP_FAIL_RULE_IDS=1 ci/linter/lint-astgrep.sh \
    src/ngx_http_cache_turbo_module.c

# lint-yaml's workflow subset is selected in-process. Pin both directions with
# real wrapper runs and fake external tools: a workflow path reaches both
# workflow linters, while an ordinary YAML path must not call either one.
case_ 0 "lint-yaml.sh: a workflow path reaches the workflow linters" \
    env PATH="$listroot/bin:$PATH" REAL_GIT="$(command -v git)" \
    YAML_EXPECT_WORKFLOW=.github/workflows/lint.yml \
    ci/linter/lint-yaml.sh .github/workflows/lint.yml
case_ 0 "lint-yaml.sh: a non-workflow YAML path leaves WF empty" \
    env PATH="$listroot/bin:$PATH" REAL_GIT="$(command -v git)" \
    YAML_REJECT_WORKFLOW_TOOLS=1 \
    ci/linter/lint-yaml.sh ci/ast-grep/sgconfig.yml

# Old-code mutation control: the former grep selector normalised grep's exit 2
# to an empty WF and skipped both workflow tools. The Bash case loop never
# calls grep, reaches the deliberately rejecting tools, and therefore exits 1.
case_ 1 "lint-yaml.sh: subset grep failure cannot become empty-clean" \
    env PATH="$listroot/bin:$PATH" REAL_GIT="$(command -v git)" \
    REAL_GREP="$(command -v grep)" GREP_FAIL_YAML_SUBSET=1 \
    YAML_REJECT_WORKFLOW_TOOLS=1 \
    ci/linter/lint-yaml.sh .github/workflows/lint.yml

# NUL transport controls. One actual tracked path carries both a space and a
# newline byte; explicit, all-tracked, and staged selection must each return it
# as exactly one array element rather than splitting or concatenating it.
nulrepo="$listroot/nulrepo"
mkdir -p "$nulrepo/src"
git -C "$nulrepo" init -q
nul_name=$'src/space and\nnewline.c'
: > "$nulrepo/$nul_name"
git -C "$nulrepo" add -- "$nul_name"

# shellcheck disable=SC2016  # array/path expand in the inner bash
case_ 0 "lint_files_into: explicit newline filename is one element" \
    env -C "$nulrepo" LINT_LIB="$ROOT/ci/linter/lib.sh" bash -c \
    '. "$LINT_LIB"; files=(stale); lint_files_into files "^src/.*\\.c$" "$1"; [ "${#files[@]}" -eq 1 ] && [ "${files[0]}" = "$1" ]' \
    _ "$nul_name"
# shellcheck disable=SC2016  # array/path expand in the inner bash
case_ 0 "lint_files_into: git ls-files preserves a newline filename" \
    env -C "$nulrepo" LINT_LIB="$ROOT/ci/linter/lib.sh" LINT_MODE=all \
    bash -c '. "$LINT_LIB"; files=(stale); lint_files_into files "^src/.*\\.c$"; [ "${#files[@]}" -eq 1 ] && [ "${files[0]}" = "$1" ]' \
    _ "$nul_name"
# shellcheck disable=SC2016  # array/path expand in the inner bash
case_ 0 "lint_files_into: staged Git selection preserves a newline filename" \
    env -C "$nulrepo" LINT_LIB="$ROOT/ci/linter/lib.sh" LINT_MODE=staged \
    bash -c '. "$LINT_LIB"; files=(stale); lint_files_into files "^src/.*\\.c$"; [ "${#files[@]}" -eq 1 ] && [ "${files[0]}" = "$1" ]' \
    _ "$nul_name"

# A named coprocess descriptor can disappear when a fast child exits. Repeated
# immediate multi-record producers exercise that lifecycle edge; the loader
# must retain every record through its ordinary duplicated descriptor.
# shellcheck disable=SC2016  # functions/arrays expand in the inner bash
case_ 0 "lint_files_into: fast producer FD lifecycle preserves every record" \
    bash -c '. ci/linter/lib.sh
        lint_files() {
            local i
            for ((i = 0; i < 32; i++)); do printf "item %s\0" "$i"; done
        }
        for ((run = 0; run < 100; run++)); do
            files=(stale)
            lint_files_into files "."
            [ "${#files[@]}" -eq 32 ]
            [ "${files[0]}" = "item 0" ]
            [ "${files[31]}" = "item 31" ]
        done'

# EOF after bytes but before a NUL is a corrupt transport, not clean EOF. A
# complete prefix must not make the unterminated tail or partially loaded list
# acceptable.
case_ 2 "lint_files_into: a non-NUL-terminated tail is exit 2" \
    bash -c '. ci/linter/lib.sh
        lint_files() { printf "complete\0unterminated"; }
        files=(stale)
        lint_files_into files "."'

# ----------------------------------------------------------------------------
# The shm-checker mutation controls.
#
# CARVE-INIT-NO-NEGATIVE-CONTROL: the three shm checkers (carve-init, shm-lock,
# stripe-seam) had every proof of efficacy living in a commit message. Each was
# hand-mutated once by a reviewer, proved red, and then nothing in the tree kept
# it red -- so a refactor that silently disarmed one would leave CI green and
# the disarming invisible. That is precisely the failure this file exists to
# catch, applied to the checkers rather than to the dispatcher.
#
# These cases DO invoke a real checker, unlike every case above. They stay
# within the suite budget by running against generated fixture trees rather
# than the real src/, so no build and no scan of the 34k-line source is
# involved.
#
# shm-lock and stripe-seam need no C parser, so one tiny textual fixture can
# drive both. stripe-seam's key-directed ledger is part of the real checker;
# define each ledgered function so its clean arm exercises that path too.
checkerroot="$(mktemp -d)"
trap 'rm -rf "$badroot" "$listroot" "$checkerroot"' EXIT
mkdir -p "$checkerroot/src" "$checkerroot/ci/tools"
cp ci/tools/lint-shm-lock.sh ci/tools/lint-stripe-seam.sh \
    ci/tools/lint-atomic-ordering.sh \
    "$checkerroot/ci/tools/"
: > "$checkerroot/src/control.c"
for fn in \
    ngx_http_cache_turbo_shm_lookup \
    ngx_http_cache_turbo_shm_store_locked \
    ngx_http_cache_turbo_shm_store \
    ngx_http_cache_turbo_shm_store_if \
    ngx_http_cache_turbo_shm_store_marker \
    ngx_http_cache_turbo_shm_purge_key \
    ngx_http_cache_turbo_shm_freshen \
    ngx_http_cache_turbo_shm_drop_locked \
    ngx_http_cache_turbo_shm_admit \
    ngx_http_cache_turbo_shm_claim \
    ngx_http_cache_turbo_shm_claim_locked \
    ngx_http_cache_turbo_shm_unstub \
    ngx_http_cache_turbo_shm_owns \
    ngx_http_cache_turbo_shm_resolve_miss \
    ngx_http_cache_turbo_shm_l2_neg_check \
    ngx_http_cache_turbo_shm_l2_neg_set \
    ngx_http_cache_turbo_shm_varidx_pending_set \
    ngx_http_cache_turbo_shm_touch_lru; do
    printf '%s(void)\n{\n}\n' "$fn" >> "$checkerroot/src/control.c"
done
cp "$checkerroot/src/control.c" "$checkerroot/ledger.base"

# shellcheck disable=SC2329  # invoked indirectly, by name, via case_()
shm_lock_lint() {
    # shellcheck disable=SC2317
    env -C "$checkerroot" bash ci/tools/lint-shm-lock.sh
}

# shellcheck disable=SC2329  # invoked indirectly, by name, via case_()
stripe_seam_lint() {
    # shellcheck disable=SC2317
    env -C "$checkerroot" bash ci/tools/lint-stripe-seam.sh
}

# shellcheck disable=SC2329  # invoked indirectly, by name, via case_()
atomic_ordering_lint() {
    # shellcheck disable=SC2317
    env -C "$checkerroot" bash ci/tools/lint-atomic-ordering.sh
}

case_ 0 "shm-lock: a clean lock discipline fixture passes" shm_lock_lint
cat >> "$checkerroot/src/control.c" <<'SHMEOF'
shm_lock_violation(void)
{
    ngx_shmtx_lock(&zone->mutex);
    ngx_http_finalize_request(r, rc);
    ngx_shmtx_unlock(&zone->mutex);
}
SHMEOF
finding_case_ "shm-lock: a yielding call under the mutex is caught" \
    'yielding call under shm mutex' shm_lock_lint

case_ 0 "stripe-seam: a resolver-only fixture passes" stripe_seam_lint
cat >> "$checkerroot/src/control.c" <<'STRIPEEOF'
stripe_seam_violation(void)
{
    zone->shpool = pool;
}
STRIPEEOF
finding_case_ "stripe-seam: a bare zone pool dereference is caught" \
    'bare zone shm dereference outside the stripe resolver' stripe_seam_lint

# atomic-ordering: SEQ_CST and prose mentions stay clean; a real barrier or a
# weak ordering constant is caught.
cat >> "$checkerroot/src/control.c" <<'ATOMEOF'
/* ngx_memory_barrier() is discussed here in prose only */
atomic_ordering_clean(void)
{
    __atomic_load_n(&v, __ATOMIC_SEQ_CST);
}
ATOMEOF
case_ 0 "atomic-ordering: SEQ_CST and prose mentions pass" atomic_ordering_lint
cat >> "$checkerroot/src/control.c" <<'ATOMEOF'
atomic_ordering_barrier(void)
{
    ngx_memory_barrier();
}
ATOMEOF
finding_case_ "atomic-ordering: ngx_memory_barrier is caught" \
    'weak-ordering atomic or memory barrier: ngx_memory_barrier' atomic_ordering_lint
: > "$checkerroot/src/control.c"
cat >> "$checkerroot/src/control.c" <<'ATOMEOF'
atomic_ordering_weak(void)
{
    __atomic_store_n(&v, 1, __ATOMIC_RELEASE);
}
ATOMEOF
finding_case_ "atomic-ordering: an explicit weak ordering is caught" \
    'weak-ordering atomic or memory barrier: .*__ATOMIC_RELEASE' atomic_ordering_lint

# atomic-ordering: the default scan is recursive. A weak ordering in a nested
# src/<sub>/x.c must fail; a clean nested file must pass. (Went red on the old
# top-level-only src/*.[ch] default, which never saw nested files.)
: > "$checkerroot/src/control.c"
mkdir -p "$checkerroot/src/sub"
cat > "$checkerroot/src/sub/x.c" <<'ATOMEOF'
static void nested_clean(int *p){ __atomic_store_n(p, 1, __ATOMIC_SEQ_CST); }
ATOMEOF
case_ 0 "atomic-ordering: a clean nested src/<sub>/x.c passes" atomic_ordering_lint
cat > "$checkerroot/src/sub/x.c" <<'ATOMEOF'
static void nested_weak(int *p){ __atomic_store_n(p, 1, __ATOMIC_RELEASE); }
ATOMEOF
finding_case_ "atomic-ordering: a weak ordering in a nested src/<sub>/x.c is caught" \
    'src/sub/x.c:1: weak-ordering atomic or memory barrier: .*__ATOMIC_RELEASE' atomic_ordering_lint
rm -rf "${checkerroot:?}/src/sub"

# atomic-ordering: comment markers inside string/char literals are not comment
# syntax. Each control below went red on the pre-lexer stripper, which dropped
# the code after a literal "/*" or truncated a line at a literal "//" and so
# reported ok over a real weak ordering (a fail-open gate hole).
ao_msg='weak-ordering atomic or memory barrier: .*__ATOMIC_RELAXED'
: > "$checkerroot/src/control.c"
cat >> "$checkerroot/src/control.c" <<'ATOMEOF'
static const char *ct_s = "/*";
static void ct_tw(int *p){ __atomic_store_n(p, 1, __ATOMIC_RELAXED); }
ATOMEOF
finding_case_ "atomic-ordering: a \"/*\" string does not hide later code" \
    "$ao_msg" atomic_ordering_lint
: > "$checkerroot/src/control.c"
cat >> "$checkerroot/src/control.c" <<'ATOMEOF'
static const char *ct_u = "http://x"; static void ct_f(int *p){ __atomic_store_n(p, 1, __ATOMIC_RELAXED); }
ATOMEOF
finding_case_ "atomic-ordering: a \"//\" string does not truncate the line" \
    "$ao_msg" atomic_ordering_lint
: > "$checkerroot/src/control.c"
cat >> "$checkerroot/src/control.c" <<'ATOMEOF'
static const char *ct_e = "a\"/*b"; static void ct_g(int *p){ __atomic_store_n(p, 1, __ATOMIC_RELAXED); }
ATOMEOF
finding_case_ "atomic-ordering: an escaped quote does not end the literal early" \
    "$ao_msg" atomic_ordering_lint
: > "$checkerroot/src/control.c"
cat >> "$checkerroot/src/control.c" <<'ATOMEOF'
static int ct_c = '/*'; static void ct_i(int *p){ __atomic_store_n(p, 1, __ATOMIC_RELAXED); }
ATOMEOF
finding_case_ "atomic-ordering: a char literal holding \"/*\" does not hide later code" \
    "$ao_msg" atomic_ordering_lint
# Positive: banned tokens only inside a string literal or comment do not fire,
# including a "/*" string that is later followed by clean code.
: > "$checkerroot/src/control.c"
cat >> "$checkerroot/src/control.c" <<'ATOMEOF'
static const char *ct_k = "__ATOMIC_RELAXED ngx_memory_barrier /* //";
static const char *ct_l = "http://x"; /* __ATOMIC_RELEASE */ // memory_order_acquire
static void ct_m(int *p){ __atomic_store_n(p, 1, __ATOMIC_SEQ_CST); }
ATOMEOF
case_ 0 "atomic-ordering: banned tokens only in strings/comments pass" atomic_ordering_lint
: > "$checkerroot/src/control.c"
cat >> "$checkerroot/src/control.c" <<'ATOMEOF'
// a continued line comment \
    ngx_memory_barrier();
static void ct_j(int *p){ __atomic_store_n(p, 1, __ATOMIC_SEQ_CST); }
ATOMEOF
case_ 0 "atomic-ordering: a backslash-continued // comment covers the next line" atomic_ordering_lint
# atomic-ordering: backslash-newline splicing (translation phase 2) happens
# before lexing, so a token split by a continuation is seen whole and the
# finding is reported at the logical line's FIRST physical line. Went red on the
# per-physical-line lexer, which reported ok over a compiling weak ordering.
bsl="\\"
: > "$checkerroot/src/control.c"
printf '%s\n' 'int v;' 'void t(void){ __atomic_store_n(&v, 1, __ATOMIC_REL'"$bsl" 'EASE); }' \
    >> "$checkerroot/src/control.c"
finding_case_ "atomic-ordering: __ATOMIC_RELEASE split by a splice is caught at its first line" \
    'src/control.c:2: weak-ordering atomic or memory barrier: .*__ATOMIC_RELEASE' atomic_ordering_lint
: > "$checkerroot/src/control.c"
printf '%s\n' 'int v;' 'void t(void){ ngx_memory_'"$bsl" 'barrier(); }' \
    >> "$checkerroot/src/control.c"
finding_case_ "atomic-ordering: ngx_memory_barrier split by a splice is caught at its first line" \
    'src/control.c:2: weak-ordering atomic or memory barrier: .*ngx_memory_barrier' atomic_ordering_lint
: > "$checkerroot/src/control.c"
printf '%s\n' 'int v;' 'void t(void){ __atomic_store_n(&v, 1, memory_order_'"$bsl" 'rel'"$bsl" 'ease); }' \
    >> "$checkerroot/src/control.c"
finding_case_ "atomic-ordering: a token split over two splices is caught at its first line" \
    'src/control.c:2: weak-ordering atomic or memory barrier: .*memory_order_release' atomic_ordering_lint
# Boundary: backslash plus trailing blanks still splices (as GCC does).
: > "$checkerroot/src/control.c"
printf '%s\n' 'int v;' 'void t(void){ __atomic_store_n(&v, 1, __ATOMIC_REL\ 	' 'EASE); }' \
    >> "$checkerroot/src/control.c"
finding_case_ "atomic-ordering: a backslash with trailing blanks still splices and is caught" \
    'src/control.c:2: weak-ordering atomic or memory barrier: .*__ATOMIC_RELEASE' atomic_ordering_lint
# Boundary: a file ending in a backslash with no newline must not crash.
printf '%s' 'int v; /* x */ '"$bsl" > "$checkerroot/src/control.c"
case_ 0 "atomic-ordering: a clean file ending in a bare backslash does not crash" atomic_ordering_lint
printf '%s\n%s' 'int v;' 'void t(void){ ngx_memory_barrier(); } '"$bsl" > "$checkerroot/src/control.c"
finding_case_ "atomic-ordering: a weak token before a trailing bare backslash is still caught" \
    'src/control.c:2: weak-ordering atomic or memory barrier: .*ngx_memory_barrier' atomic_ordering_lint
# Negative: SEQ_CST split by a splice, and banned tokens split by a splice
# inside a // comment or a string literal, stay clean.
: > "$checkerroot/src/control.c"
printf '%s\n' 'int v;' 'void t(void){ __atomic_store_n(&v, 1, __ATOMIC_SEQ_'"$bsl" 'CST); }' \
    '// __ATOMIC_REL'"$bsl" 'EASE ngx_memory_'"$bsl" 'barrier' \
    'static const char *s = "__ATOMIC_REL'"$bsl" 'EASE";' \
    '/* ngx_memory_'"$bsl" 'barrier */' \
    >> "$checkerroot/src/control.c"
case_ 0 "atomic-ordering: SEQ_CST and comment/string tokens split by a splice stay clean" atomic_ordering_lint
# Explicit args: one clean file plus one missing path must fail closed (2),
# never skip the typo and report ok (no partial scan).
# shellcheck disable=SC2329  # invoked indirectly, by name, via case_()
atomic_ordering_explicit_missing() {
    # shellcheck disable=SC2317
    env -C "$checkerroot" bash ci/tools/lint-atomic-ordering.sh src/control.c src/no-such-file.c
}
case_ 2 "atomic-ordering: an explicit missing file fails closed" atomic_ordering_explicit_missing
# An awk runtime failure is "could not run" (2) with its own message, never the
# weak-ordering banner (exit 1). The trigger is a stub awk first on PATH: it is
# deterministic as root and non-root (chmod 000 is readable to root) and needs
# no test hook in the production script.
mkdir -p "$checkerroot/fakebin"
printf '#!/bin/sh\nexit %s\n' 2 > "$checkerroot/fakebin/awk"
chmod +x "$checkerroot/fakebin/awk"
# shellcheck disable=SC2329  # invoked indirectly, by name, via case_()
atomic_ordering_awk_failed() {
    # shellcheck disable=SC2317
    env -C "$checkerroot" PATH="$checkerroot/fakebin:$PATH" bash ci/tools/lint-atomic-ordering.sh src/control.c
}
# shellcheck disable=SC2329,SC2317  # invoked indirectly, by name, via case_()
atomic_ordering_awk_failed_msg() {
    local out got
    out="$(atomic_ordering_awk_failed 2>&1)"; got=$?
    grep -qE 'lint-atomic-ordering: awk failed on src/control\.c \(exit 2\)' <<< "$out" || return 90
    if grep -q 'CI-ARM64-NO-LIVE-LANE' <<< "$out"; then return 91; fi
    return "$got"
}
case_ 2 "atomic-ordering: an awk runtime failure is exit 2, not a finding" atomic_ordering_awk_failed
case_ 2 "atomic-ordering: an awk failure prints its message and no re-open banner" atomic_ordering_awk_failed_msg
# Other nonzero awk exits (e.g. killed, 137) are also "could not run".
printf '#!/bin/sh\nexit %s\n' 137 > "$checkerroot/fakebin/awk"
case_ 2 "atomic-ordering: any other nonzero awk exit is exit 2" atomic_ordering_awk_failed
# A stub awk exiting 1 still maps to the finding class (the contract for 1).
printf '#!/bin/sh\nexit %s\n' 1 > "$checkerroot/fakebin/awk"
finding_case_ "atomic-ordering: awk exit 1 is still the weak-ordering finding" \
    'CI-ARM64-NO-LIVE-LANE' atomic_ordering_awk_failed
rm -rf "${checkerroot:?}/fakebin"

# resume-order: the resume-finalize order invariant. The scanner lives in the
# wrapper itself, so --scan drives it over committed fixtures with no git
# selection involved. Each bad fixture is the exact shape that came back as a
# use-after-free (9c32123); the good ones are the admin.c shape and comment-only
# mentions.
ro_fx=ci/linter/fixtures/resume-order
finding_case_ "resume-order: run_posted_requests then finalize(r) is caught" \
    'bad-order\.c:5: r used after ngx_http_run_posted_requests' \
    ci/linter/lint-resume-order.sh --scan "$ro_fx/bad-order.c"
finding_case_ "resume-order: a run_posted_requests(r->connection) argument is caught" \
    'bad-arg\.c:5: ngx_http_run_posted_requests\(r->connection\)' \
    ci/linter/lint-resume-order.sh --scan "$ro_fx/bad-arg.c"
finding_case_ "resume-order: a call split across lines still sees the later r use" \
    'bad-multiline\.c:6: r used after' \
    ci/linter/lint-resume-order.sh --scan "$ro_fx/bad-multiline.c"
finding_case_ "resume-order: c captured from r after finalize is caught" \
    'bad-late-capture\.c:7: c assigned from r after ngx_http_finalize_request' \
    ci/linter/lint-resume-order.sh --scan "$ro_fx/bad-late-capture.c"
case_ 0 "resume-order: the admin.c shape (c hoisted, finalize, run_posted last) passes" \
    ci/linter/lint-resume-order.sh --scan "$ro_fx/good-order.c"
case_ 0 "resume-order: r mentioned only in comments and strings after the call passes" \
    ci/linter/lint-resume-order.sh --scan "$ro_fx/comment-only.c"
case_ 0 "resume-order: a commented-out run_posted_requests call is not a call" \
    ci/linter/lint-resume-order.sh --scan "$ro_fx/comment-call.c"
case_ 2 "resume-order: --scan with no files is exit 2" \
    ci/linter/lint-resume-order.sh --scan
case_ 2 "resume-order: --scan with a missing file is exit 2" \
    ci/linter/lint-resume-order.sh --scan "$ro_fx/does-not-exist.c"
ro_fake="$(mktemp -d)"
trap 'rm -rf "$badroot" "$listroot" "$checkerroot" "$ro_fake"' EXIT
printf '#!/bin/sh\necho boom >&2\nexit 2\n' > "$ro_fake/awk"
chmod +x "$ro_fake/awk"
case_ 2 "resume-order: an awk crash is exit 2, not a finding" \
    env PATH="$ro_fake:$PATH" ci/linter/lint-resume-order.sh --scan "$ro_fx/good-order.c"
printf '#!/bin/sh\nexit 137\n' > "$ro_fake/awk"
case_ 2 "resume-order: any other nonzero awk exit is exit 2" \
    env PATH="$ro_fake:$PATH" ci/linter/lint-resume-order.sh --scan "$ro_fx/good-order.c"
rm -rf "${ro_fake:?}"

# park-contract: the r->main->count++ park registry (ci/park-sites.tsv). Each
# fixture is a miniature tree (src/, ci/park-sites.tsv, ci/tools/areas/) driven
# through --root, so no git selection is involved. The no-swap shape is the
# pre-#503 access park (count++ without the write_event_handler swap).
pk_fx=ci/linter/fixtures
finding_case_ "park-contract: an unregistered count++ park is caught" \
    'park\.c:5: \(a\) r->main->count\+\+ park in fx_park\(\) is not registered' \
    ci/linter/lint-park-contract.sh --root "$pk_fx/park-unregistered"
finding_case_ "park-contract: an access park with no write_event_handler swap is caught" \
    'fx_park: \(b\) access-phase park does not assign r->write_event_handler' \
    ci/linter/lint-park-contract.sh --root "$pk_fx/park-no-swap"
finding_case_ "park-contract: a stale TSV row is caught" \
    '\(a\) stale row src/park\.c:fx_park' \
    ci/linter/lint-park-contract.sh --root "$pk_fx/park-stale"
finding_case_ "park-contract: a missing abort test name is caught" \
    '\(d\) .*abort test test_fx_nonexistent is not a def test_' \
    ci/linter/lint-park-contract.sh --root "$pk_fx/park-missing-test"
finding_case_ "park-contract: a detach symbol absent from the function is caught" \
    'fx_park: \(c\) detach symbol fx_detach not found' \
    ci/linter/lint-park-contract.sh --root "$pk_fx/park-no-detach"
finding_case_ "park-contract: a park with no CT_PARK_ENTER is caught" \
    'fx_park: \(e\) park has no CT_PARK_ENTER' \
    ci/linter/lint-park-contract.sh --root "$pk_fx/park-no-enter"
finding_case_ "park-contract: a park with no CT_PARK_CHECK for its site is caught" \
    'fx_park: \(e\) no CT_PARK_CHECK / CT_PARK_CHECK_SLOT for site "fx_park"' \
    ci/linter/lint-park-contract.sh --root "$pk_fx/park-no-check"
finding_case_ "park-contract: a site label outside the CT_PARK_CHECK argument list is not a check" \
    'fx_park: \(e\) no CT_PARK_CHECK / CT_PARK_CHECK_SLOT for site "fx_park"' \
    ci/linter/lint-park-contract.sh --root "$pk_fx/park-check-label-outside"
case_ 0 "park-contract: a fully registered access park passes" \
    ci/linter/lint-park-contract.sh --root "$pk_fx/park-good"
case_ 0 "park-contract: a content-phase park needs no handler swap" \
    ci/linter/lint-park-contract.sh --root "$pk_fx/park-content"
case_ 0 "park-contract: count++ only in comments and strings is not a park" \
    ci/linter/lint-park-contract.sh --root "$pk_fx/park-comment-only"
case_ 2 "park-contract: a malformed TSV row is exit 2" \
    ci/linter/lint-park-contract.sh --root "$pk_fx/park-bad-tsv"
case_ 2 "park-contract: a missing root is exit 2" \
    ci/linter/lint-park-contract.sh --root "$pk_fx/does-not-exist"
case_ 2 "park-contract: --root with no directory is exit 2" \
    ci/linter/lint-park-contract.sh --root
pk_fake="$(mktemp -d)"
trap 'rm -rf "$badroot" "$listroot" "$checkerroot" "$ro_fake" "$pk_fake"' EXIT
printf '#!/bin/sh\necho boom >&2\nexit 2\n' > "$pk_fake/awk"
chmod +x "$pk_fake/awk"
case_ 2 "park-contract: an awk crash is exit 2, not a finding" \
    env PATH="$pk_fake:$PATH" ci/linter/lint-park-contract.sh --root "$pk_fx/park-good"
printf '#!/bin/sh\nexit 137\n' > "$pk_fake/awk"
case_ 2 "park-contract: any other nonzero awk exit is exit 2" \
    env PATH="$pk_fake:$PATH" ci/linter/lint-park-contract.sh --root "$pk_fx/park-good"
rm -rf "${pk_fake:?}"
case_ 0 "park-contract: the live tree satisfies its own registry" \
    ci/linter/lint-park-contract.sh --root "$ROOT"

# shm-lock and stripe-seam: backslash-newline splicing (translation phase 2)
# happens before lexing, so a continued // comment swallows the next physical
# line and a token split by a continuation is still one token. Both scanners
# used to judge physical lines, which hid a yield under the mutex (an unlock
# that is really comment text) and a bare pool dereference (a split token), and
# raised false findings on the converse shapes. A finding is reported at the
# logical line's FIRST physical line. Each fixture is the ledger base plus its
# own lines, so the line numbers below are offsets from base_n.
bsl="\\"
base_n="$(wc -l < "$checkerroot/ledger.base")"
splice_fixture() {
    cp "$checkerroot/ledger.base" "$checkerroot/src/control.c"
    printf '%s\n' "$@" >> "$checkerroot/src/control.c"
}
at_() {
    local off="$1"
    echo "src/control.c:$((base_n + off)):"
}

# shm-lock: a continued // comment hides an unlock, so the yield is still locked.
splice_fixture 'void t(void){' 'ngx_shmtx_lock(&m);' '// note '"$bsl" 'ngx_shmtx_unlock(&m);' \
    'ngx_http_finalize_request(r, rc);' '}'
finding_case_ "shm-lock: an unlock inside a continued // comment does not release the mutex" \
    "$(at_ 5) yielding call under shm mutex" shm_lock_lint
# shm-lock: a lock split by a splice is still a lock.
splice_fixture 'void t(void){' 'ngx_shmtx_lo'"$bsl" 'ck(&m);' 'ngx_http_finalize_request(r, rc);' \
    'ngx_shmtx_unlock(&m);' '}'
finding_case_ "shm-lock: a ngx_shmtx_lock split by a splice is caught" \
    "$(at_ 4) yielding call under shm mutex" shm_lock_lint
# shm-lock: a forbidden call split by a splice is reported at its first line.
splice_fixture 'void t(void){' 'ngx_shmtx_lock(&m);' 'ngx_http_finalize_'"$bsl" 'request(r, rc);' \
    'ngx_shmtx_unlock(&m);' '}'
finding_case_ "shm-lock: a forbidden call split by a splice is caught at its first line" \
    "$(at_ 3) yielding call under shm mutex" shm_lock_lint
# Boundary: backslash plus trailing blanks still splices (as GCC does).
splice_fixture 'void t(void){' 'ngx_shmtx_lock(&m);' '// note '"$bsl"' 	' 'ngx_shmtx_unlock(&m);' \
    'ngx_http_finalize_request(r, rc);' '}'
finding_case_ "shm-lock: a backslash with trailing blanks still splices and is caught" \
    "$(at_ 5) yielding call under shm mutex" shm_lock_lint
# Boundary: CRLF after the backslash still splices.
splice_fixture 'void t(void){' 'ngx_shmtx_lock(&m);' '// note '"$bsl"$'\r' 'ngx_shmtx_unlock(&m);' \
    'ngx_http_finalize_request(r, rc);' '}'
finding_case_ "shm-lock: a CRLF-terminated backslash still splices and is caught" \
    "$(at_ 5) yielding call under shm mutex" shm_lock_lint
# Negative (false positive): an unlock split by a splice is a real unlock.
splice_fixture 'void t(void){' 'ngx_shmtx_lock(&m);' 'ngx_shmtx_un'"$bsl" 'lock(&m);' \
    'ngx_http_finalize_request(r, rc);' '}'
case_ 0 "shm-lock: an unlock split by a splice releases the mutex" shm_lock_lint
# Negative (false positive): a yield inside a continued // comment is prose.
splice_fixture 'void t(void){' 'ngx_shmtx_lock(&m);' '// note '"$bsl" 'ngx_http_finalize_request(r, rc);' \
    'ngx_shmtx_unlock(&m);' '}'
case_ 0 "shm-lock: a yield inside a continued // comment is not a call" shm_lock_lint
# Boundary: a file ending in a bare backslash with no newline must not crash.
splice_fixture 'void t(void){ ngx_shmtx_lock(&m); ngx_shmtx_unlock(&m); }'
printf '%s' 'int v; '"$bsl" >> "$checkerroot/src/control.c"
case_ 0 "shm-lock: a clean file ending in a bare backslash passes" shm_lock_lint
# Ordinary code still passes clean.
splice_fixture 'void t(void){' 'ngx_shmtx_lock(&m);' 'x = 1;' 'ngx_shmtx_unlock(&m);' \
    'ngx_http_finalize_request(r, rc);' '}'
case_ 0 "shm-lock: ordinary lock discipline still passes after the splice change" shm_lock_lint

# stripe-seam: a bare pool dereference split by a splice is still one token.
splice_fixture 'void t(void){' 'z->sh'"$bsl" 'pool = p;' '}'
finding_case_ "stripe-seam: ->shpool split by a splice is caught at its first line" \
    "$(at_ 2) bare zone shm dereference outside the stripe resolver" stripe_seam_lint
splice_fixture 'void t(void){' 'x = z->stripes'"$bsl" '[0];' '}'
finding_case_ "stripe-seam: ->stripes[ split by a splice is caught at its first line" \
    "$(at_ 2) direct ->stripes\\[\\] index outside the resolver" stripe_seam_lint
# Boundary: backslash plus trailing blanks, and CRLF, still splice.
splice_fixture 'void t(void){' 'z->sh'"$bsl"' 	' 'pool = p;' '}'
finding_case_ "stripe-seam: a backslash with trailing blanks still splices and is caught" \
    "$(at_ 2) bare zone shm dereference outside the stripe resolver" stripe_seam_lint
splice_fixture 'void t(void){' 'z->sh'"$bsl"$'\r' 'pool = p;' '}'
finding_case_ "stripe-seam: a CRLF-terminated backslash still splices and is caught" \
    "$(at_ 2) bare zone shm dereference outside the stripe resolver" stripe_seam_lint
# Negative (false positive): a bare dereference inside a continued // comment.
splice_fixture 'void t(void){' '// note '"$bsl" 'z->shpool = p;' '}'
case_ 0 "stripe-seam: a bare dereference inside a continued // comment is not code" stripe_seam_lint
# Negative: a split token that is NOT a bare dereference stays clean.
splice_fixture 'void t(void){' 'x = ngx_http_cache_turbo_zone_'"$bsl" 'pool(z);' '}'
case_ 0 "stripe-seam: a resolver call split by a splice stays clean" stripe_seam_lint
# Boundary: a file ending in a bare backslash with no newline must not crash.
splice_fixture 'void t(void){ x = 1; }'
printf '%s' 'int v; '"$bsl" >> "$checkerroot/src/control.c"
case_ 0 "stripe-seam: a clean file ending in a bare backslash passes" stripe_seam_lint
# Ledger scan. The ledger rows are all `pending`, so a stripe_of() call in a
# ledgered body (here: inside the base's first function, shm_lookup) is a
# disagreement. in_lookup injects its lines after that function's opening brace.
in_lookup() {
    printf '%s\n' "$@" > "$checkerroot/inject.txt"
    sed '2r '"$checkerroot/inject.txt" "$checkerroot/ledger.base" > "$checkerroot/src/control.c"
}
# A stripe_of call split by a splice counts as a call.
in_lookup '    ngx_http_cache_turbo_stripe_'"$bsl" 'of(z, k);'
finding_case_ "stripe-seam: a stripe_of call split by a splice is seen by the ledger scan" \
    'shm_lookup: calls stripe_of\(\) but is ledgered as .pending.' stripe_seam_lint
# A stripe_of call inside a continued // comment is not a call.
in_lookup '    // note '"$bsl" '    ngx_http_cache_turbo_stripe_of(z, k);'
case_ 0 "stripe-seam: a stripe_of call inside a continued // comment is not a call" stripe_seam_lint
# Ordinary: a plain stripe_of call is still seen (the control for the two above).
in_lookup '    ngx_http_cache_turbo_stripe_of(z, k);'
finding_case_ "stripe-seam: a plain stripe_of call is still seen by the ledger scan" \
    'shm_lookup: calls stripe_of\(\) but is ledgered as .pending.' stripe_seam_lint
# Ordinary code still passes clean.
cp "$checkerroot/ledger.base" "$checkerroot/src/control.c"
case_ 0 "stripe-seam: the ledger base still passes after the splice change" stripe_seam_lint

# shm-lock and stripe-seam: a // inside a string or char literal (an http://
# URL) is not a comment. The scanners cut each line at the first // regardless,
# so everything after such a literal on the same logical line became invisible:
# a yield under the mutex, a bare pool dereference, a ->stripes[ index or a
# stripe_of( call could hide behind one. The cut is now quote-aware (an escaped
# character never closes a literal); a real trailing // comment still strips.
q2='"'
# shm-lock: a yield after a "http://x" literal on the same line, while locked.
splice_fixture 'void t(void){' 'ngx_shmtx_lock(&m);' 'log("http://x"); ngx_http_finalize_request(r, rc);' \
    'ngx_shmtx_unlock(&m);' '}'
finding_case_ "shm-lock: a yield after a // inside a string literal is caught" \
    "$(at_ 3) yielding call under shm mutex" shm_lock_lint
# shm-lock: an unlock after the literal still releases (state does not skew).
splice_fixture 'void t(void){' 'ngx_shmtx_lock(&m);' 'log("http://x"); ngx_shmtx_unlock(&m);' \
    'ngx_http_finalize_request(r, rc);' '}'
case_ 0 "shm-lock: an unlock after a // inside a string literal releases the mutex" shm_lock_lint
# Boundary: an escaped quote inside the string does not end it early.
splice_fixture 'void t(void){' 'ngx_shmtx_lock(&m);' \
    's = '"$q2"'a'"$bsl$q2"'//b'"$q2"'; ngx_http_finalize_request(r, rc);' 'ngx_shmtx_unlock(&m);' '}'
finding_case_ "shm-lock: a yield after a string with an escaped quote and // is caught" \
    "$(at_ 3) yielding call under shm mutex" shm_lock_lint
# Boundary: a char literal holding the two slashes.
splice_fixture 'void t(void){' 'ngx_shmtx_lock(&m);' "c = '//'; ngx_http_finalize_request(r, rc);" \
    'ngx_shmtx_unlock(&m);' '}'
finding_case_ "shm-lock: a yield after a char literal holding // is caught" \
    "$(at_ 3) yielding call under shm mutex" shm_lock_lint
# Boundary: an escaped-quote char literal does not swallow a real trailing comment.
splice_fixture 'void t(void){' 'ngx_shmtx_lock(&m);' "c = '$bsl''; // ngx_http_finalize_request(r, rc);" \
    'ngx_shmtx_unlock(&m);' '}'
case_ 0 "shm-lock: a real comment after an escaped-quote char literal still strips" shm_lock_lint
# Positive control: a real // comment after a string still strips; the name that
# appears only in that trailing comment does not fire.
splice_fixture 'void t(void){' 'ngx_shmtx_lock(&m);' 'log("x"); // ngx_http_finalize_request(r, rc);' \
    'ngx_shmtx_unlock(&m);' '}'
case_ 0 "shm-lock: a forbidden name only in a // comment after a string does not fire" shm_lock_lint

# stripe-seam main scan: a bare deref after a "//" literal.
splice_fixture 'void t(void){' 's = "//"; z->shpool = p;' '}'
finding_case_ "stripe-seam: a bare ->shpool after a // string literal is caught" \
    "$(at_ 2) bare zone shm dereference outside the stripe resolver" stripe_seam_lint
splice_fixture 'void t(void){' 'u = "http://x"; y = z->stripes[0];' '}'
finding_case_ "stripe-seam: a ->stripes[ index after a // string literal is caught" \
    "$(at_ 2) direct ->stripes\\[\\] index outside the resolver" stripe_seam_lint
splice_fixture 'void t(void){' \
    's = '"$q2"'a'"$bsl$q2"'//b'"$q2"'; z->shpool = p;' '}'
finding_case_ "stripe-seam: a bare deref after a string with an escaped quote and // is caught" \
    "$(at_ 2) bare zone shm dereference outside the stripe resolver" stripe_seam_lint
splice_fixture 'void t(void){' "c = '//'; z->shpool = p;" '}'
finding_case_ "stripe-seam: a bare deref after a char literal holding // is caught" \
    "$(at_ 2) bare zone shm dereference outside the stripe resolver" stripe_seam_lint
# Positive control: a real trailing comment after a string still strips.
splice_fixture 'void t(void){' 's = "x"; // z->shpool = p;' '}'
case_ 0 "stripe-seam: a bare deref only in a // comment after a string does not fire" stripe_seam_lint
# stripe-seam ledger scan: a stripe_of( call after a "//" literal is seen.
in_lookup '    s = "http://x"; ngx_http_cache_turbo_stripe_of(z, k);'
finding_case_ "stripe-seam: a stripe_of call after a // string literal is seen by the ledger scan" \
    'shm_lookup: calls stripe_of\(\) but is ledgered as .pending.' stripe_seam_lint
in_lookup '    s = "x"; // ngx_http_cache_turbo_stripe_of(z, k);'
case_ 0 "stripe-seam: a stripe_of call only in a // comment after a string is not a call" stripe_seam_lint
cp "$checkerroot/ledger.base" "$checkerroot/src/control.c"

# Cross-file state: the ledger scan is ONE awk pass over every src/*.c, but a
# compiler never splices lines or keeps a function body open across translation
# units. src/a.c sorts before src/control.c, so it is read first.
# (1) a first file ending in a bare backslash must not glue its tail onto line 1
# of the next file, where the ledgered definition sits (ledger.base line 1).
printf '%s\n' 'int v; '"$bsl" > "$checkerroot/src/a.c"
cp "$checkerroot/ledger.base" "$checkerroot/src/control.c"
case_ 0 "stripe-seam: a trailing bare backslash in one file does not splice into line 1 of the next" stripe_seam_lint
# (2) an unterminated ledgered body in one file must not make the next file's
# stripe_of() calls count as calls of that function.
printf '%s\n' 'ngx_http_cache_turbo_shm_lookup(void)' '{' > "$checkerroot/src/a.c"
{
    printf '%s\n' 'void other(void)' '{' '    ngx_http_cache_turbo_stripe_of(z, k);' '}'
    tail -n +4 "$checkerroot/ledger.base"
} > "$checkerroot/src/control.c"
case_ 0 "stripe-seam: an unterminated body in one file does not leak into the next file" stripe_seam_lint
# Positive control for (2): the same call inside the real body is still seen.
printf '%s\n' 'ngx_http_cache_turbo_shm_lookup(void)' '{' '    ngx_http_cache_turbo_stripe_of(z, k);' '}' \
    > "$checkerroot/src/a.c"
tail -n +4 "$checkerroot/ledger.base" > "$checkerroot/src/control.c"
finding_case_ "stripe-seam: a stripe_of call in a ledgered body is still seen across files" \
    'shm_lookup: calls stripe_of\(\) but is ledgered as .pending.' stripe_seam_lint
rm -f "$checkerroot/src/a.c"
cp "$checkerroot/ledger.base" "$checkerroot/src/control.c"

# An awk runtime failure in shm-lock or stripe-seam is "could not run" (2) with
# its own message, never the finding banner (1) and never clean (0). Same stub
# shape as the atomic-ordering control above. The stripe-seam ledger scan is
# the one awk call with `-v fn=`; the stub lets every other call reach the real
# awk so that scan is reached.
realawk="$(command -v awk)"
mkdir -p "$checkerroot/fakebin"
printf '#!/bin/sh\nexit %s\n' 2 > "$checkerroot/fakebin/awk"
printf '#!/bin/sh\ncase "$*" in *-v\\ fn=*) exit 2 ;; esac\nexec %s "$@"\n' "$realawk" \
    > "$checkerroot/fakebin/awk-ledger"
chmod +x "$checkerroot/fakebin/awk" "$checkerroot/fakebin/awk-ledger"
# shellcheck disable=SC2329,SC2317  # invoked indirectly, by name, via case_()
awk_failed_msg() {
    # $1 = checker, $2 = stub, $3 = expected message ERE, $4 = banner that must be absent
    local out got
    out="$(env -C "$checkerroot" PATH="$checkerroot/fakebin:$PATH" \
        bash "ci/tools/$1" src/control.c 2>&1)"; got=$?
    grep -qE -- "$3" <<< "$out" || return 90
    if grep -q -- "$4" <<< "$out"; then return 91; fi
    return "$got"
}
# shellcheck disable=SC2329,SC2317  # invoked indirectly, by name, via case_()
awk_ledger_failed_msg() {
    local out got
    mv "$checkerroot/fakebin/awk" "$checkerroot/fakebin/awk.off"
    cp "$checkerroot/fakebin/awk-ledger" "$checkerroot/fakebin/awk"
    out="$(env -C "$checkerroot" PATH="$checkerroot/fakebin:$PATH" \
        bash ci/tools/lint-stripe-seam.sh 2>&1)"; got=$?
    mv "$checkerroot/fakebin/awk.off" "$checkerroot/fakebin/awk"
    grep -qE 'lint-stripe-seam: awk failed on the ledger scan of ngx_http_cache_turbo_shm_lookup \(exit 2\)' <<< "$out" || return 90
    if grep -q 'not found in src' <<< "$out" || grep -q 'FAIL: the key-directed' <<< "$out"; then return 91; fi
    return "$got"
}
case_ 2 "shm-lock: an awk failure is exit 2 with its message and no R7 banner" \
    awk_failed_msg lint-shm-lock.sh awk 'lint-shm-lock: awk failed on src/control\.c \(exit 2\)' 'FAIL: shm-mutex'
case_ 2 "stripe-seam: an awk failure in the main scan is exit 2 with its message and no seam banner" \
    awk_failed_msg lint-stripe-seam.sh awk 'lint-stripe-seam: awk failed on src/control\.c \(exit 2\)' 'FAIL: a site reaches'
case_ 2 "stripe-seam: an awk failure in the ledger scan is exit 2, not 'not found'" awk_ledger_failed_msg
# Any other nonzero awk exit is also "could not run".
printf '#!/bin/sh\nexit %s\n' 137 > "$checkerroot/fakebin/awk"
case_ 2 "shm-lock: any other nonzero awk exit is exit 2" \
    awk_failed_msg lint-shm-lock.sh awk 'awk failed on src/control\.c \(exit 137\)' 'FAIL: shm-mutex'
# An awk exiting 1 is still the finding class (the contract for 1).
printf '#!/bin/sh\nexit %s\n' 1 > "$checkerroot/fakebin/awk"
finding_case_ "shm-lock: awk exit 1 is still the R7 finding" 'FAIL: shm-mutex' \
    env -C "$checkerroot" PATH="$checkerroot/fakebin:$PATH" bash ci/tools/lint-shm-lock.sh src/control.c
finding_case_ "stripe-seam: awk exit 1 is still the seam finding" 'FAIL: a site reaches' \
    env -C "$checkerroot" PATH="$checkerroot/fakebin:$PATH" bash ci/tools/lint-stripe-seam.sh src/control.c
rm -rf "${checkerroot:?}/fakebin"
rm -f "$checkerroot/src/control.c"
#
# THE FIXTURES ARE NOW COMPLETE, WELL-TYPED C. carve-init parses with clang
# rather than lexing with awk, and clang's error recovery replaces the
# statements of a function whose identifiers do not resolve with RecoveryExpr:
# the field list survives, every member store vanishes, and the harvest would
# see zero initialisers. A fixture that does not COMPILE therefore cannot test
# the initialiser half at all, so the header below declares every type and the
# source declares every object the carve block names. This is a real constraint
# the awk fixtures did not have, and it is load-bearing -- the checker exits 2
# on a fixture it cannot parse rather than guessing, so a fixture that drifts
# out of compiling turns its row red rather than quietly vacuous.
mutroot="$(mktemp -d)"
trap 'rm -rf "$badroot" "$listroot" "$checkerroot" "$ro_fake" "$pk_fake" "$mutroot"' EXIT
mkdir -p "$mutroot/src" "$mutroot/ci/tools"
cp ci/tools/lint-carve-init.sh ci/tools/carve_init_ast.py "$mutroot/ci/tools/"

# A minimal shctx and carve block: the smallest input that exercises the real
# member-harvest and initialiser-harvest paths.
#
# `ngx_queue_init` is spelled as a MACRO here because that is what it is in
# nginx. The distinction matters: after preprocessing there is no call left to
# match, so a checker that only looked for a CallExpr would find none of this
# module's four real helper-initialised members. The fixture reproduces the
# real shape rather than an easier one.
emit_fixture() {
    # $1 = extra member line, $2 = extra carve line
    cat > "$mutroot/src/ngx_http_cache_turbo_module.h" <<EOF
typedef unsigned char u_char;
typedef unsigned long ngx_uint_t;
typedef unsigned long ngx_atomic_t;
typedef unsigned long uint64_t;
#define NGX_ATOMIC_T ngx_atomic_t
#define NGX_ALIGNED(n) __attribute__((aligned(n)))
typedef struct ngx_queue_s { struct ngx_queue_s *prev, *next; } ngx_queue_t;
#define ngx_queue_init(q) (q)->prev = q; (q)->next = q
#define ngx_memzero(buf, n) __builtin_memset((buf), 0, (n))
typedef struct { ngx_uint_t x; } ngx_http_cache_turbo_stripe_t;
typedef u_char ct_u_char_pad_t[8];
typedef ngx_uint_t ct_uint_pad_t[8];
typedef struct ngx_http_cache_turbo_shctx_s {
    ngx_atomic_t             hits;
    u_char                   _pad_hits[24];
${1:-}
} ngx_http_cache_turbo_shctx_t;
EOF
    cat > "$mutroot/src/ngx_http_cache_turbo_shm.c" <<EOF
#include "ngx_http_cache_turbo_module.h"
typedef struct { ngx_http_cache_turbo_shctx_t *sh; } ngx_ht_st_t;
static ngx_ht_st_t *st, *other, *octx;
static void *pool;
void *ngx_slab_alloc(void *, unsigned long);
int memcmp(const void *, const void *, unsigned long);
void log(const char *);
void my_ngx_queue_init(void *);
static char ch;
int ngx_http_cache_turbo_shm_init_zone(void *shm_zone, void *data)
{
    st->sh = ngx_slab_alloc(pool, sizeof(ngx_http_cache_turbo_shctx_t));
    st->sh->hits = 0;
${2:-}
    return 0;
}
EOF
}

# The fixture is self-contained C -- it declares every type and object it uses
# -- so it is parsed with NO include set at all (NGX_SRC_TREE=-). That keeps
# these rows independent of whether this machine has a configured nginx
# checkout; otherwise every row below would report exit 2 on a fresh clone and
# the suite would be asserting "cannot run" rather than the invariant.
# shellcheck disable=SC2329  # invoked indirectly, by name, via case_()
carve_lint() {
    # SC2317: this IS reached -- every row passes it to case_, which runs it as
    # "$@". shellcheck cannot see an indirect invocation.
    # shellcheck disable=SC2317
    env -C "$mutroot" NGX_SRC_TREE=- CARVE_INIT_CONFIGS=default \
        CARVE_INIT_PIN_COUNT=0 \
        ./ci/tools/lint-carve-init.sh
}

# Baseline: the fixture as written must be CLEAN. Without this, every case
# below could be passing for the wrong reason (a fixture the checker cannot
# parse at all also "fails").
emit_fixture "" ""
case_ 0 "carve-init: well-formed fixture is clean" carve_lint

# The original MAJOR: a member initialised only outside the carve block. This
# is the mutation that passed before the scan window was narrowed.
emit_fixture "    ngx_uint_t               tag_cap_drops;" ""
case_ 1 "carve-init: member never initialised is caught" carve_lint

# The carve WINDOW itself. shm_init_zone() has early-return branches ABOVE the
# slab alloc -- the octx reload inherit and the shm.exists branch -- and a store
# in one of those is NOT carve initialisation: it never runs on a fresh carve,
# and on reload it overwrites inherited live state. So the window opens at the
# slab alloc, not at the function opener.
#
# This row exists because deleting the window bound entirely was caught by ZERO
# of the other controls: every one of them puts its store after the alloc, so
# widening the window leaves them all green. A member initialised only BEFORE
# the alloc is the input that separates the two, and without it the bound could
# be removed and CI would stay green -- the exact silent disarming this file
# exists to detect.
emit_fixture "    ngx_uint_t               tag_cap_drops;" ""
cat > "$mutroot/src/ngx_http_cache_turbo_shm.c" <<'PREEOF'
#include "ngx_http_cache_turbo_module.h"
typedef struct { ngx_http_cache_turbo_shctx_t *sh; } ngx_ht_st_t;
static ngx_ht_st_t *st, *other, *octx;
static void *pool;
void *ngx_slab_alloc(void *, unsigned long);
int memcmp(const void *, const void *, unsigned long);
void log(const char *);
void my_ngx_queue_init(void *);
static char ch;
int ngx_http_cache_turbo_shm_init_zone(void *shm_zone, void *data)
{
    /* the shm.exists reload branch, ABOVE the carve */
    st->sh->tag_cap_drops = 0;
    st->sh = ngx_slab_alloc(pool, sizeof(ngx_http_cache_turbo_shctx_t));
    st->sh->hits = 0;
    return 0;
}
PREEOF
case_ 1 "carve-init: a store BEFORE the slab alloc is not carve initialisation" \
    carve_lint

# An unrelated allocator call cannot open the carve window. Only the assignment
# of ngx_slab_alloc() to st->sh identifies the fresh object being initialised.
emit_fixture "    ngx_uint_t               tag_cap_drops;" ""
cat > "$mutroot/src/ngx_http_cache_turbo_shm.c" <<'ANCHOREOF'
#include "ngx_http_cache_turbo_module.h"
typedef struct { ngx_http_cache_turbo_shctx_t *sh; } ngx_ht_st_t;
static ngx_ht_st_t *st;
static void *pool;
void *ngx_slab_alloc(void *, unsigned long);
int ngx_http_cache_turbo_shm_init_zone(void *shm_zone, void *data)
{
    (void) ngx_slab_alloc(pool, 1);
    st->sh->tag_cap_drops = 0;
    st->sh = ngx_slab_alloc(pool, sizeof(ngx_http_cache_turbo_shctx_t));
    st->sh->hits = 0;
    return 0;
}
ANCHOREOF
case_ 1 "carve-init: an unrelated slab allocation cannot widen the window" \
    carve_lint

# Flattening the AST used to credit stores that did not execute on every carve.
emit_fixture "    ngx_uint_t               tag_cap_drops;" \
             "    if (data != shm_zone) { st->sh->tag_cap_drops = 0; }"
case_ 1 "carve-init: a conditional-only store is not initialisation" carve_lint

# A direct store after an early successful return does not dominate every
# successful path. Nonzero error returns (such as the real NULL-allocation
# guard) are safe; a zero or non-constant return is refused loudly.
emit_fixture "    ngx_uint_t               tag_cap_drops;" \
             "    if (data != shm_zone) { return 0; }
    st->sh->tag_cap_drops = 0;"
case_ 2 "carve-init: an early successful return cannot bypass initialisation" \
    carve_lint

# The top-level return closes the carve window; dead statements after it cannot
# satisfy the invariant.
emit_fixture "    ngx_uint_t               tag_cap_drops;" ""
cat > "$mutroot/src/ngx_http_cache_turbo_shm.c" <<'DEADEOF'
#include "ngx_http_cache_turbo_module.h"
typedef struct { ngx_http_cache_turbo_shctx_t *sh; } ngx_ht_st_t;
static ngx_ht_st_t *st;
static void *pool;
void *ngx_slab_alloc(void *, unsigned long);
int ngx_http_cache_turbo_shm_init_zone(void *shm_zone, void *data)
{
    st->sh = ngx_slab_alloc(pool, sizeof(ngx_http_cache_turbo_shctx_t));
    st->sh->hits = 0;
    return 0;
    st->sh->tag_cap_drops = 0;
}
DEADEOF
case_ 1 "carve-init: an unreachable store after return is not initialisation" \
    carve_lint

# Compound assignment must not read as initialisation.
emit_fixture "    ngx_uint_t               tag_cap_drops;" \
             "    st->sh->tag_cap_drops += 0;"
case_ 1 "carve-init: compound assignment is not initialisation" carve_lint

# Multi-declarator lines must register EVERY name, not only the last.
emit_fixture "    ngx_uint_t               zzz_a, zzz_b;" \
             "    st->sh->zzz_b = 0;"
case_ 1 "carve-init: multi-declarator hides no member" carve_lint

# Taking a member address for a pure READ is not initialisation.
emit_fixture "    ngx_uint_t               tag_cap_drops;" \
             "    (void) memcmp(&st->sh->tag_cap_drops, \"x\", 8);"
case_ 1 "carve-init: address-of in a non-initialiser call does not count" carve_lint

# The _pad* exemption is a TYPE decision: a _pad*-named member of a
# non-u_char-array type must FAIL rather than be silently exempted.
emit_fixture "    ngx_uint_t               _pad_but_real;" ""
case_ 1 "carve-init: _pad* exemption requires a u_char array type" carve_lint

# ...and a genuine pad must still be exempt, or the check above is just noise.
emit_fixture "    u_char                   _pad_legit[8];" ""
case_ 0 "carve-init: a genuine u_char pad stays exempt" carve_lint

# clang preserves a typedef-backed array's source spelling in qualType and
# records its semantic element type in desugaredQualType. The exemption must
# follow that semantic type so a genuine byte-array alias remains valid.
emit_fixture "    ct_u_char_pad_t           _pad_typedef;" ""
case_ 0 "carve-init: a typedef-backed u_char pad stays exempt" carve_lint

# The desugared fallback must not turn every typedef-backed array into padding:
# an alias whose real element type is ngx_uint_t is ordinary state and still
# requires explicit carve initialisation.
emit_fixture "    ct_uint_pad_t             _pad_typedef;" ""
case_ 1 "carve-init: a typedef-backed non-u_char pad is rejected" carve_lint

# Per-declarator, not per-line: an array pad and a SCALAR pad on one
# declaration line. The scalar must not inherit the array's exemption.
emit_fixture "    u_char                   _pad_a[8], _pad_b;" ""
case_ 1 "carve-init: _pad exemption is per-declarator, not per-line" carve_lint

# An allowlisted initialiser and an unrelated pure read on ONE line: the read
# must not borrow the initialiser's credit.
emit_fixture "    ngx_queue_t              lru;
    ngx_uint_t               tag_cap_drops;" \
             "    ngx_queue_init(&st->sh->lru); (void) memcmp(&st->sh->tag_cap_drops, \"x\", 8);"
case_ 1 "carve-init: address-of harvest is scoped to the call, not the line" carve_lint

# ...and an allowlisted initialiser alone must still count, or the scoping
# above is just a way to break every legitimate helper call.
emit_fixture "    ngx_queue_t              lru;" \
             "    ngx_queue_init(&st->sh->lru);"
case_ 0 "carve-init: an allowlisted initialiser still counts" carve_lint

# Only the destination argument counts, and a byte-zero helper must cover the
# complete declared member rather than merely mention it in another argument.
emit_fixture "    ngx_uint_t               tag_cap_drops;" \
             "    ngx_memzero(pool, sizeof(st->sh->tag_cap_drops));"
case_ 1 "carve-init: a member in ngx_memzero's size argument is not credited" \
    carve_lint

emit_fixture "    ngx_uint_t               tag_cap_drops;" \
             "    ngx_memzero(&st->sh->tag_cap_drops, 1);"
case_ 1 "carve-init: a partial ngx_memzero is not whole-member initialisation" \
    carve_lint

emit_fixture "    ngx_uint_t               tag_cap_drops;" \
             "    ngx_memzero(&st->sh->tag_cap_drops, sizeof(st->sh->tag_cap_drops));"
case_ 0 "carve-init: a full-size ngx_memzero initialises its destination" \
    carve_lint

# A wrapped initialiser call must still count.
emit_fixture "    ngx_queue_t              lru;" \
             "    ngx_queue_init(
        &st->sh->lru);"
case_ 0 "carve-init: a wrapped initialiser call still counts" carve_lint

# A pointer-to-array _pad is an 8-byte pointer, not filler, bracket regardless.
emit_fixture "    u_char                   (*_pad_pa)[8];" ""
case_ 1 "carve-init: pointer-to-array _pad is not layout filler" carve_lint

# INIT_HELPERS is name-exact: a helper merely CONTAINING an allowlisted name
# must not inherit its credit. Under the parser this is identification by the
# macro's own expansion record rather than a word-boundary regex, so the row
# now asserts something stronger than it used to.
emit_fixture "    ngx_uint_t               tag_cap_drops;" \
             "    my_ngx_queue_init(&st->sh->tag_cap_drops);"
case_ 1 "carve-init: INIT_HELPERS match is name-exact" carve_lint

# A structurally broken header is "could not run" (2), never clean.
printf 'struct something_else {\n    int x;\n};\n' \
    > "$mutroot/src/ngx_http_cache_turbo_module.h"
printf 'int main(void) { return 0; }\n' \
    > "$mutroot/src/ngx_http_cache_turbo_shm.c"
case_ 2 "carve-init: missing struct is exit 2, not clean" carve_lint

# The checker must never report ok when it could not parse at all. This is the
# single most important property of the parser backend: a gate that cannot run
# has to be loudly distinguishable from a gate that ran and found nothing.
emit_fixture "" ""
case_ 2 "carve-init: no configured nginx tree is exit 2, not clean" \
    env -C "$mutroot" NGX_SRC_TREE=/nonexistent ./ci/tools/lint-carve-init.sh

# The configure-only tree lives outside .build; the hint must name its selector.
# shellcheck disable=SC2329 # called by case_ through its argument
carve_hint() {
    local out status
    out="$(env -C "$mutroot" NGX_SRC_TREE=/nonexistent ./ci/tools/lint-carve-init.sh 2>&1)"; status=$?
    [ "$status" -eq 2 ] && [[ "$out" == *'Rejected NGX_SRC_TREE: /nonexistent'* ]] && \
        [[ "$out" == *'Set NGX_SRC_TREE to the tree= path printed by that command.'* ]]
}
case_ 0 "carve-init: configure hint selects the printed tree" carve_hint

# A tree carrying objs/Makefile but no nginx sources is NOT usable. ci-build.sh
# leaves per-mode variant directories under .build/ that hold an objs/ and
# nothing else, and one of those is usually the NEWEST match -- selecting one
# produced a parse that died on ngx_config.h, an error a long way from its
# cause.
mkdir -p "$mutroot/objsonly/objs"
: > "$mutroot/objsonly/objs/Makefile"
case_ 2 "carve-init: an objs-only tree is rejected, not used" \
    env -C "$mutroot" NGX_SRC_TREE="$mutroot/objsonly" ./ci/tools/lint-carve-init.sh

# A missing clang is "could not run", never a fall back to a text scan -- the
# lexer this checker was rewritten to retire.
emit_fixture "" ""
case_ 2 "carve-init: a missing clang is exit 2, not a text-scan fallback" \
    env -C "$mutroot" NGX_SRC_TREE=- CARVE_INIT_CLANG=no-such-clang \
    ./ci/tools/lint-carve-init.sh

# The configuration selector is a fail-closed enum. A typo must not silently
# degrade the real two-configuration gate to production-only.
emit_fixture "" ""
case_ 2 "carve-init: an invalid configuration selector is exit 2" \
    env -C "$mutroot" NGX_SRC_TREE=- CARVE_INIT_CONFIGS=typo \
    ./ci/tools/lint-carve-init.sh

# The wrapper must observe a work-list producer that fails after emitting a
# plausible prefix. Process substitution used to discard that exit status and
# turn the truncated list into a clean skip.
mkdir -p "$mutroot/fakebin" "$mutroot/ci/linter"
git -C "$mutroot" init -q
cp ci/linter/lint-carve-init.sh ci/linter/lib.sh "$mutroot/ci/linter/"
cat > "$mutroot/fakebin/git" <<'GITEOF'
#!/usr/bin/env bash
if [ "${1:-}" = "ls-files" ]; then
    printf '%s\0' src/ngx_http_cache_turbo_shm.c
    exit "${FAKE_GIT_STATUS:-1}"
fi
exec "${REAL_GIT:?}" "$@"
GITEOF
chmod +x "$mutroot/fakebin/git"
case_ 0 "carve-init wrapper: clean fixture parses" \
    env -C "$mutroot" PATH="$mutroot/fakebin:$PATH" REAL_GIT="$(command -v git)" \
    FAKE_GIT_STATUS=0 LINT_MODE=all NGX_SRC_TREE=- CARVE_INIT_CONFIGS=default \
    CARVE_INIT_PIN_COUNT=0 bash ci/linter/lint-carve-init.sh
case_ 2 "carve-init wrapper: a failing file-list producer is exit 2" \
    env -C "$mutroot" PATH="$mutroot/fakebin:$PATH" REAL_GIT="$(command -v git)" \
    FAKE_GIT_STATUS=1 LINT_MODE=all NGX_SRC_TREE=- CARVE_INIT_CONFIGS=default CARVE_INIT_PIN_COUNT=0 \
    bash ci/linter/lint-carve-init.sh
# shellcheck disable=SC2329 # called by case_ through its argument
carve_producer_diagnostic() {
    local out status
    out="$(env -C "$mutroot" PATH="$mutroot/fakebin:$PATH" REAL_GIT="$(command -v git)" \
        FAKE_GIT_STATUS=1 LINT_MODE=all NGX_SRC_TREE=- CARVE_INIT_CONFIGS=default \
        CARVE_INIT_PIN_COUNT=0 bash ci/linter/lint-carve-init.sh 2>&1)"; status=$?
    [ "$status" -eq 2 ] && [[ "$out" == *'Git file-list producer failed'* ]]
}
case_ 0 "carve-init wrapper: failed producer names the cause" carve_producer_diagnostic

# ----------------------------------------------------------------------------
# carve-init: the MALFORMED-INPUT TABLE.
#
# Round-by-round, this checker was fixed by generalising the one input a
# reviewer happened to name, and the next round found another member of the
# same class still open. So these controls are organised by CLASS rather than
# by finding: each row is one shape of hostile or awkward C, and the classes
# are swept across comments, string and char literals, declarator forms,
# wrong-object references, brace structure and preprocessor text.
#
# WHAT CHANGED WITH THE PARSER. Under the awk lexer each of these rows guarded
# a hand-written approximation of one C construct, and the row was the only
# thing standing between that construct and a silent-green gate. clang performs
# translation phases 1-8 itself, so most of these now pass trivially. They are
# KEPT anyway, and that is the point: they no longer prove the lexer got this
# shape right, they prove the class stays closed if anyone ever reaches for a
# text scan again. A row that passes trivially against a correct backend and
# red against a broken one is exactly what a regression control should be.
#
# Columns: expected-exit | description | member line | carve line
# A `%` in a member/carve field is a literal newline, so a row can carry a
# multi-line construct without breaking the table shape.
carve_row() {
    local want="$1" desc="$2" mem="$3" carve="$4"
    emit_fixture "${mem//%/$'\n'}" "${carve//%/$'\n'}"
    case_ "$want" "carve-init: $desc" carve_lint
}

# --- class: comments must never be parsed as code ---------------------------
# The exploit that forced the awk rewrite: a block comment naming a helper and
# carrying no `;` held the INIT_HELPERS window open for the rest of the block,
# crediting every later pure read.
carve_row 1 "block comment naming a helper does not open the helper window" \
    "    ngx_atomic_t             owner_seq;" \
    '    /* the LRU is set up by ngx_queue_init( further down */%    (void) memcmp(&st->sh->owner_seq, "x", 8);'

carve_row 1 "MULTI-LINE comment naming a helper does not open the window" \
    "    ngx_atomic_t             owner_seq;" \
    '    /* set up by%     * ngx_queue_init( and friends%     */%    (void) memcmp(&st->sh->owner_seq, "x", 8);'

carve_row 1 "line comment naming a helper does not open the window" \
    "    ngx_atomic_t             owner_seq;" \
    '    // done later by ngx_queue_init(%    (void) memcmp(&st->sh->owner_seq, "x", 8);'

# A comment carrying a `;` must not be able to TERMINATE a real statement
# either -- the splitter has to see the code semicolons only.
carve_row 1 "a semicolon inside a comment does not terminate a statement" \
    "    ngx_atomic_t             owner_seq;" \
    '    (void) memcmp(&st->sh->owner_seq /* ; ; ; */, "x", 8);'

# A commented-out initialiser is not an initialiser.
carve_row 1 "a commented-out assignment does not count as initialisation" \
    "    ngx_uint_t               tag_cap_drops;" \
    "    /* st->sh->tag_cap_drops = 0; */"

carve_row 1 "a line-commented assignment does not count as initialisation" \
    "    ngx_uint_t               tag_cap_drops;" \
    "    // st->sh->tag_cap_drops = 0;"

# A brace inside a comment must not move the brace depth and truncate the scan.
carve_row 0 "a brace inside a comment does not close the carve window" \
    "    ngx_atomic_t             owner_seq;" \
    "    /* } this brace is prose */%    st->sh->owner_seq = 0;"

# --- class: string and char literals must never be parsed as code -----------
carve_row 1 "a helper name inside a string does not open the helper window" \
    "    ngx_atomic_t             owner_seq;" \
    '    log("ngx_queue_init(");%    (void) memcmp(&st->sh->owner_seq, "x", 8);'

carve_row 0 "a semicolon inside a string does not terminate a statement" \
    "    ngx_atomic_t             owner_seq;" \
    '    log("a ; b");%    st->sh->owner_seq = 0;'

carve_row 0 "a brace inside a string does not close the carve window" \
    "    ngx_atomic_t             owner_seq;" \
    '    log("}");%    st->sh->owner_seq = 0;'

carve_row 0 "a brace inside a CHAR literal does not close the carve window" \
    "    ngx_atomic_t             owner_seq;" \
    "    ch = '}';%    st->sh->owner_seq = 0;"

# An escaped quote must not end the literal early and expose its tail as code.
carve_row 1 "an escaped quote does not end a string early" \
    "    ngx_atomic_t             owner_seq;" \
    '    log("\" ngx_queue_init( \"");%    (void) memcmp(&st->sh->owner_seq, "x", 8);'

# --- class: declarator forms are never silently dropped ---------------------
# A bitfield used to vanish from the member set entirely: no initialiser was
# ever demanded for it and the count still looked plausible.
carve_row 1 "a bitfield member is harvested, not silently dropped" \
    "    unsigned                 degraded:1;" ""

carve_row 0 "an initialised bitfield member satisfies the gate" \
    "    unsigned                 degraded:1;" \
    "    st->sh->degraded = 0;"

carve_row 1 "a spaced bitfield width is still harvested" \
    "    unsigned                 degraded : 3;" ""

# Input that is not C at all is a LOUD failure, never a silent drop. Under the
# lexer this was the script's own hand-written catch-all; under the parser it
# is clang rejecting the syntax error, and the gate refuses to report a verdict
# over a translation unit it could not read. Both answer exit 2 -- "could not
# run" -- which is the honest one: the member cannot vanish while the gate
# reads clean, which is the property the row exists for.
carve_row 2 "a declarator that is not valid C is a loud error, not a silent drop" \
    "    ngx_uint_t               123bad;" ""

# An array-of-struct member is an ordinary member with a bound.
carve_row 1 "an array-of-struct member is harvested" \
    "    ngx_http_cache_turbo_stripe_t  stripes[8];" ""

carve_row 1 "one array element does not initialise the whole member" \
    "    ngx_http_cache_turbo_stripe_t  stripes[8];" \
    "    st->sh->stripes[0].x = 0;"

carve_row 0 "a full-size helper initialises an array-of-struct member" \
    "    ngx_http_cache_turbo_stripe_t  stripes[8];" \
    "    ngx_memzero(&st->sh->stripes, sizeof(st->sh->stripes));"

# A trailing comment on a member declaration must not disturb the name parse.
carve_row 1 "a trailing comment on a member does not hide the member" \
    "    ngx_uint_t               tag_cap_drops;  /* counter ; { */" ""

# --- class: nested aggregates -----------------------------------------------
# A NAMED nested aggregate is an ordinary member: `st->sh->u = ...` is a
# perfectly good store, so the gate demands one. The awk lexer could not tell a
# named nested aggregate from an anonymous one and refused BOTH with exit 2 --
# over-broad, since only the anonymous case is genuinely unsatisfiable.
carve_row 1 "a NAMED nested union is an ordinary member, not a refusal" \
    "    union {%        ngx_uint_t           inner_a;%        ngx_uint_t           inner_b;%    } u;" ""

carve_row 1 "one union field does not initialise the whole member" \
    "    union {%        ngx_uint_t           inner_a;%    } u;" \
    "    st->sh->u.inner_a = 0;"

carve_row 0 "a full-size helper initialises a named nested union" \
    "    union {%        ngx_uint_t           inner_a;%    } u;" \
    "    ngx_memzero(&st->sh->u, sizeof(st->sh->u));"

# The ANONYMOUS case is the unsatisfiable one -- its members are reachable as
# `st->sh->inner_a` but the aggregate itself has no name to demand a store for.
# Demanding one anyway would be CI red on correct code, so it is refused
# loudly instead of answered wrongly.
carve_row 2 "an ANONYMOUS nested union is a loud error, not a false FAIL" \
    "    union {%        ngx_uint_t           inner_a;%        ngx_uint_t           inner_b;%    };" ""

carve_row 2 "an ANONYMOUS nested struct is a loud error, not a false FAIL" \
    "    struct {%        ngx_uint_t           inner_a;%    };" ""

# --- class: every match anchors on the real carve target --------------------
# An unrelated object whose expression merely ENDS in `sh->` must not be
# credited to the carved shctx.
carve_row 1 "a helper call on ANOTHER object does not credit the shctx" \
    "    ngx_queue_t              lru;" \
    "    ngx_queue_init(&other->sh->lru);"

carve_row 1 "an assignment on ANOTHER object does not credit the shctx" \
    "    ngx_uint_t               tag_cap_drops;" \
    "    other->sh->tag_cap_drops = 0;"

carve_row 1 "a longer identifier ending in sh-> does not credit the shctx" \
    "    ngx_uint_t               tag_cap_drops;" \
    "    octx->sh->tag_cap_drops = 0;"

# --- class: brace structure and preprocessor text ---------------------------
# The window closes where the braces BALANCE, not at the first column-0 `}`.
# A macro- or #if-introduced column-0 brace used to truncate the scan and
# report every later member forgotten -- a false FAIL on correct code.
carve_row 0 "a column-0 brace inside the function does not truncate the scan" \
    "    ngx_atomic_t             owner_seq;" \
    "    if (1) {%}%    st->sh->owner_seq = 0;"

carve_row 0 "an #if-gated block does not truncate the scan" \
    "    ngx_atomic_t             owner_seq;" \
    "#if (NGX_DEBUG)%    if (1) {%}%#endif%    st->sh->owner_seq = 0;"

# A member declared across a line continuation keeps its name visible. Phase 2
# is the compiler's own now, so this holds for every line ending -- see the
# CRLF rows at the end of the table.
carve_row 1 "a member declared across a line continuation is harvested" \
    "    ngx_uint_t \\%                             tag_cap_drops;" ""

# A parenthesised declarator is accounted for rather than dropped.
carve_row 1 "a parenthesised pointer declarator is harvested" \
    "    u_char                   (*_pad_pa)[8];" ""

# --- class: translation phase 2 -- line continuation ------------------------
# A trailing backslash splices the next physical line onto this one BEFORE
# comments and tokens are formed, so it applies in EVERY lexical state. The
# awk stripper terminated a line comment at end-of-line and fed the second
# physical line to both passes as live code; because the INIT_HELPERS window
# was sticky until a `;`, one continued comment could credit an arbitrary RUN
# of members. These rows sweep the construct across every state, in both
# directions.
carve_row 1 "a continued LINE COMMENT does not expose its tail as code" \
    "    ngx_queue_t              lru;" \
    '    // set up by \%    ngx_queue_init(&st->sh->lru);'

carve_row 0 "a continued BLOCK COMMENT still closes, and does not eat code" \
    "    ngx_uint_t               tag_cap_drops;" \
    '    /* note \%       still comment */%    st->sh->tag_cap_drops = 0;'

carve_row 0 "a continued DECLARATION/CALL is one statement, not two" \
    "    ngx_queue_t              lru;" \
    '    ngx_queue_init( \%        &st->sh->lru);'

# THE AWK LEXER HAD THIS BACKWARDS, and the parser is what exposed it. The old
# row asserted that an EVEN run of trailing backslashes does not continue the
# line, on the reasoning that the last backslash is itself escaped. That rule
# belongs to STRING literals; it is not translation phase 2. Phase 2 runs
# before tokens exist, so there is no escape processing to speak of -- it
# deletes ANY backslash-newline pair, whatever precedes it, and a `//` comment
# ending in `\\` therefore swallows the next line just as one ending in `\`
# does. Verified with the compiler directly: for
#
#     int main(void){
#     // a \\
#     return 1;
#     }
#
# clang warns `multi-line // comment` and `clang -E` shows the `return 1;`
# gone. The old row asserted exit 0 -- that the helper call on the next line
# still counted -- which is precisely the silent-green this checker exists to
# prevent, since in real C that call is commented out. The row now asserts the
# behaviour C actually has.
carve_row 1 "an EVEN backslash run STILL continues a line comment" \
    "    ngx_queue_t              lru;" \
    '    // harmless \\%    ngx_queue_init(&st->sh->lru);'

# --- class: declarator forms the header does not use yet, but may -----------
carve_row 1 "a function-pointer member is harvested, not a loud error" \
    "    void (*cb)(void *);" ""

carve_row 0 "an initialised function-pointer member satisfies the gate" \
    "    void (*cb)(void *);" \
    "    st->sh->cb = 0;"

# The parameter list carries a comma, which a naive declarator split cuts in
# half, leaving two halves that neither parse.
carve_row 1 "a function-pointer parameter list is not split on its comma" \
    "    void (*cb)(void *, int);" ""

carve_row 1 "an array-of-arrays member is harvested, not a loud error" \
    "    ngx_uint_t               m[2][3];" ""

carve_row 1 "one nested-array element does not initialise the whole member" \
    "    ngx_uint_t               m[2][3];" \
    "    st->sh->m[0][1] = 0;"

carve_row 0 "a full-size helper initialises an array-of-arrays member" \
    "    ngx_uint_t               m[2][3];" \
    "    ngx_memzero(&st->sh->m, sizeof(st->sh->m));"

# An attribute macro sits BETWEEN the type and the name; truncating at its
# parens harvests the MACRO as the member name.
carve_row 1 "an attribute-macro member yields the member name, not the macro" \
    "    ngx_uint_t NGX_ALIGNED(64) slot;" ""

carve_row 0 "an initialised attribute-macro member satisfies the gate" \
    "    ngx_uint_t NGX_ALIGNED(64) slot;" \
    "    st->sh->slot = 0;"

# A macro-spelled TYPE needs no special handling -- it is one more leading
# token -- but nothing asserted that until now.
carve_row 1 "a macro-typed member is harvested" \
    "    NGX_ATOMIC_T             mt;" ""

# Comma-separated bitfields: every name, not only the last.
carve_row 1 "comma-separated bitfields hide no member" \
    "    unsigned                 x:1, y:2;" \
    "    st->sh->x = 0;"

# Confirmed-correct forms that must STAY correct.
carve_row 1 "a const volatile member is harvested" \
    "    const volatile ngx_uint_t cv;" ""

# --- class: __attribute__ in EVERY position ---------------------------------
# The round-5 Major. `sub(/__attribute__.*/, "", line)` deleted the whole
# declaration including the member NAME whenever the attribute came FIRST, so
# the member vanished from the gate entirely -- nothing ever demanded an
# initialiser and the count silently dropped by one, which reads exactly like
# a passing gate. Verified against the pre-rewrite script: it reported
# `ok: all 67` where the correct answer is 68. The header's own comment names
# __attribute__((aligned(64))) as the intended pinning mechanism for the
# hot counters, so this is the shape the struct is documented to grow.
#
# All three positions C allows are swept, each in both directions.
carve_row 1 "a PREFIX __attribute__ member is harvested, not deleted" \
    "    __attribute__((aligned(64))) ngx_uint_t slotp;" ""

carve_row 0 "an initialised PREFIX __attribute__ member satisfies the gate" \
    "    __attribute__((aligned(64))) ngx_uint_t slotp;" \
    "    st->sh->slotp = 0;"

carve_row 1 "an INFIX __attribute__ member is harvested" \
    "    ngx_uint_t __attribute__((aligned(64))) sloti;" ""

carve_row 0 "an initialised INFIX __attribute__ member satisfies the gate" \
    "    ngx_uint_t __attribute__((aligned(64))) sloti;" \
    "    st->sh->sloti = 0;"

carve_row 1 "a SUFFIX __attribute__ member is harvested" \
    "    ngx_uint_t slots __attribute__((aligned(64)));" ""

carve_row 0 "an initialised SUFFIX __attribute__ member satisfies the gate" \
    "    ngx_uint_t slots __attribute__((aligned(64)));" \
    "    st->sh->slots = 0;"

# A prefix attribute must not swallow a LATER member on the same line either.
carve_row 1 "a prefix __attribute__ does not hide a second declarator" \
    "    __attribute__((aligned(64))) ngx_uint_t sa, sb;" \
    "    st->sh->sa = 0;"

# ----------------------------------------------------------------------------
# carve-init: LINE ENDINGS.
#
# The other round-5 Major. The awk phase-2 splice counted trailing backslashes
# on the RAW record, which under CRLF ends in `\r` -- so the backslash was
# never the last character, the splice never fired, and a continued line
# comment left its tail exposed as live code. Verified against the pre-rewrite
# script on the real tree: a CRLF checkout with a `// swallow \` before
# `st->sh->owner_seq = 0;` reported `ok: all 68` over a genuinely
# uninitialised member.
#
# This is REACHABLE, not hypothetical: .gitattributes pins *.sh/*.pl/*.py/*.t
# to eol=lf but leaves *.c/*.h unspecified, and explicitly anticipates
# core.autocrlf=true checkouts.
#
# Every row above runs LF. These re-run the phase-2 rows byte-for-byte with
# CRLF endings, which is the axis that made the defect invisible: 90 LF-only
# controls could not move on it.
crlf_row() {
    local want="$1" desc="$2" mem="$3" carve="$4"
    emit_fixture "${mem//%/$'\n'}" "${carve//%/$'\n'}"
    # Convert both fixture files in place. `printf %s` + parameter expansion
    # rather than a tool, so no unix2dos/sed dependency enters the suite.
    local f content
    for f in "$mutroot/src/ngx_http_cache_turbo_module.h" \
             "$mutroot/src/ngx_http_cache_turbo_shm.c"; do
        content="$(cat "$f")"
        printf '%s\r\n' "${content//$'\n'/$'\r\n'}" > "$f"
    done
    case_ "$want" "carve-init: [CRLF] $desc" carve_lint
}

# The baseline: a correct CRLF fixture must be CLEAN. Without it every red row
# below is equally consistent with "CRLF breaks the parse outright", which
# would be a false FAIL on correct code rather than the property being tested.
crlf_row 0 "a well-formed CRLF fixture is clean" "" ""

crlf_row 1 "an uninitialised member is caught under CRLF" \
    "    ngx_uint_t               tag_cap_drops;" ""

# THE round-5 defect, in the fixture that reproduces it.
crlf_row 1 "a continued LINE COMMENT does not expose its tail as code" \
    "    ngx_queue_t              lru;" \
    '    // set up by \%    ngx_queue_init(&st->sh->lru);'

crlf_row 0 "a continued DECLARATION/CALL is one statement under CRLF" \
    "    ngx_queue_t              lru;" \
    '    ngx_queue_init( \%        &st->sh->lru);'

crlf_row 0 "a continued BLOCK COMMENT still closes under CRLF" \
    "    ngx_uint_t               tag_cap_drops;" \
    '    /* note \%       still comment */%    st->sh->tag_cap_drops = 0;'

crlf_row 1 "a commented-out assignment does not count under CRLF" \
    "    ngx_uint_t               tag_cap_drops;" \
    "    // st->sh->tag_cap_drops = 0;"

crlf_row 1 "a PREFIX __attribute__ member is harvested under CRLF" \
    "    __attribute__((aligned(64))) ngx_uint_t slotp;" ""

# ----------------------------------------------------------------------------
# carve-init: THE MEMBER-COUNT PIN (CARVE_INIT_PIN_COUNT).
#
# EXPECTED_MEMBER_COUNT in carve_init_ast.py is the compensating control for
# AST-shape drift across clang majors: collect_initialised() only ever ADDS to
# `found`, so a member vanishing from the INITIALISER harvest fails closed
# (FAIL, or the empty-scan exit 2 if every initialiser vanishes) -- but a
# member vanishing from find_struct_fields() the same way would silently
# shrink the set of members DEMANDED, which is indistinguishable from a clean
# gate. This checks that direction: a member disappearing from the struct
# must fail the pin even though every remaining member is still, correctly,
# initialised -- the member-count assertion is what catches it, nothing else
# in this file does.
#
# The pin is gated on CARVE_INIT_PIN_COUNT=1 (set only by
# ci/tools/lint-carve-init.sh against the real module header) so it cannot
# fire against carve_lint's tiny same-named fixture struct by accident; these
# rows turn it on explicitly and patch EXPECTED_MEMBER_COUNT in the COPIED
# script under $mutroot to match the fixture's own field count, so the
# assertion is exercised without depending on the real module's 67/71.
# shellcheck disable=SC2329  # invoked indirectly, by name, via case_()
pin_lint() {  # pin_lint <expected-count>
    # SC2317: reached indirectly via case_, see carve_lint above.
    # shellcheck disable=SC2317
    env -C "$mutroot" NGX_SRC_TREE=- CARVE_INIT_PIN_COUNT=1 \
        python3 ci/tools/carve_init_ast.py clang src/ngx_http_cache_turbo_shm.c
}

patch_expected_count() {  # patch_expected_count <n>
    python3 - "$mutroot/ci/tools/carve_init_ast.py" "$1" <<'PYEOF'
import re, sys
path, n = sys.argv[1], int(sys.argv[2])
src = open(path).read()
src = re.sub(
    r"EXPECTED_MEMBER_COUNT = \{[^}]*\}",
    f"EXPECTED_MEMBER_COUNT = {{False: {n}, True: {n}}}",
    src,
    count=1,
)
open(path, "w").write(src)
PYEOF
}

# Baseline: `hits` + `_pad_hits` is 2 raw FieldDecls. Pinned to the true count,
# the well-formed fixture must still be clean.
emit_fixture "" ""
patch_expected_count 2
case_ 0 "carve-init: count pin holds when the count matches" pin_lint

# The control: remove a member from the DEMANDED set by pinning to one MORE
# than the fixture actually has (as if a member had disappeared from the AST).
# Every remaining member (hits) is still correctly initialised by
# `emit_fixture`'s own baseline carve body, so nothing else in this checker
# would flag this row -- only the count pin can.
patch_expected_count 3
case_ 1 "carve-init: a member vanishing from the struct fails the pin even though every remaining member is initialised" pin_lint

# Restore the true count so any row added below this block is not silently
# exercising a stale pin.
patch_expected_count 2
case_ 0 "carve-init: count pin restored to the true count is clean again" pin_lint

case_ 0 "Zipfbench port selection" env PYTHONUTF8=1 python3 "$ROOT/ci/tools/test_zipfbench_ports.py"
case_ 0 "Abort soak workflow commands" env PYTHONUTF8=1 python3 "$ROOT/ci/tools/test_abort_ci.py"

# The sizeof-pointer policy is mandatory even when its structural matches are advisory.
case_ 0 "sizeof-pointer canonical type and mandatory wrapper controls" python3 "$ROOT/ci/tests/test_sizeof_pointer.py"

# install-linters.sh release downloads: every curl needs connect and total
# timeouts, and a failed/timed-out download must not leak its mktemp dir. The
# install_* function is lifted out of the installer text (the script itself runs
# on source) and run against a stub `curl` on PATH: no network, no sudo, no
# install (a stub payload fails the sha256 compare before any install step).
# Prints "ARGV: ..." so the case can be asserted on, and exits with the
# function's own status.
dl_probe() {
    local installer="$1" fn="$2" mode="$3" work out frc leaked
    work="$(mktemp -d)"
    mkdir -p "$work/bin" "$work/tmp"
    cat > "$work/bin/curl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_LOG"
[ "$STUB_MODE" = timeout ] && exit 28
while [ "$#" -gt 0 ]; do
    [ "$1" = -o ] && { printf 'stub payload\n' > "$2"; exit 0; }
    shift
done
exit 2
STUB
    chmod +x "$work/bin/curl"
    {
        grep -E '^HTTP_(CONNECT_TIMEOUT|MAX_TIME)=' "$installer"
        awk -v f="$fn" '$0 ~ "^"f"\\(\\) \\{" {p=1} p {print} p && /^}/ {exit}' "$installer"
        cat <<'RUNNER'
SUDO=""
"$1"
RUNNER
    } > "$work/fn.sh"
    out="$(STUB_LOG="$work/log" STUB_MODE="$mode" PATH="$work/bin:$PATH" TMPDIR="$work/tmp" \
        bash "$work/fn.sh" "$fn" 2>&1)"
    frc=$?
    leaked="$(find "$work/tmp" -mindepth 1 | wc -l)"
    echo "ARGV: $(cat "$work/log" 2>/dev/null)"
    echo "LEAKED: $leaked"
    printf '%s\n' "$out"
    rm -rf "${work:?}"
    return "$frc"
}
dl_assert() { # <installer> <fn> <mode> <want-rc> <want-leaked> <want-flags 0|1>
    local o
    o="$(dl_probe "$1" "$2" "$3")"; local got=$?
    [ "$got" -eq "$4" ] || { echo "rc $got != $4" >&2; return 1; }
    grep -q "^LEAKED: $5\$" <<<"$o" || { echo "leaked != $5" >&2; return 1; }
    if [ "$3" = ok ]; then
        grep -q 'sha256 mismatch' <<<"$o" || { echo "download did not reach the sha256 compare" >&2; return 1; }
    fi
    local argv; argv="$(grep '^ARGV:' <<<"$o")"
    if [ "$6" -eq 1 ]; then
        if ! grep -Eq -e '--connect-timeout [0-9]+' <<<"$argv" ||
            ! grep -Eq -e '--max-time [0-9]+' <<<"$argv"; then
            echo "timeout flags missing: $argv" >&2
            return 1
        fi
    fi
    return 0
}
dl_case() { # <expected-exit> <description> <dl_assert arguments...>
    local want="$1" desc="$2" out got
    shift 2
    out="$(dl_assert "$@" 2>&1)"; got=$?
    if [ "$got" -eq "$want" ]; then
        echo "ok   $desc (exit $got)"
    else
        echo "FAIL $desc: expected exit $want, got $got" >&2
        printf '%s\n' "       | ${out//$'\n'/$'\n'       | }" >&2
        rc=1
    fi
}
INSTALLER="$ROOT/ci/linter/install-linters.sh"
MUT="$(mktemp -d)"
# Negative controls: the same installer with the bounds / the cleanup removed.
# shellcheck disable=SC2016  # sed matches the literal variable references in the installer
sed -e 's/ --connect-timeout "\$HTTP_CONNECT_TIMEOUT" --max-time "\$HTTP_MAX_TIME"//' \
    "$INSTALLER" > "$MUT/unbounded.sh"
# shellcheck disable=SC2016  # sed matches the literal parameter expansion in the installer
sed -e 's/|| { rm -rf "\${tmp:?}"; return 1; }/|| return 1/' \
    "$INSTALLER" > "$MUT/leaky.sh"
for fn in install_actionlint install_astgrep install_gitleaks; do
    # success: download ran with both bounds, reached the sha256 compare (stub
    # payload mismatches -> rc 1) and cleaned up
    dl_case 0 "installer $fn: curl carries --connect-timeout and --max-time" "$INSTALLER" "$fn" ok 1 0 1
    # error: curl timeout (28) -> non-zero return, temp dir removed
    dl_case 0 "installer $fn: timed-out download returns non-zero and removes its temp dir" "$INSTALLER" "$fn" timeout 1 0 1
    # RED controls: these must be caught by the assertions above
    dl_case 1 "installer $fn: control - unbounded curl is detected" "$MUT/unbounded.sh" "$fn" ok 1 0 1
    dl_case 1 "installer $fn: control - leaked temp dir on failed download is detected" "$MUT/leaky.sh" "$fn" timeout 1 0 1
done
# Exercise extraction and installation separately without network or host writes.
# shellcheck disable=SC2329,SC2317 # Invoked indirectly through case_.
late_probe() { # <installer> <function> <extract|install|success>
    local installer="$1" fn="$2" mode="$3" work status leaked result
    work="$(mktemp -d)"
    mkdir -p "$work/tmp"
    {
        grep -E '^HTTP_(CONNECT_TIMEOUT|MAX_TIME)=' "$installer"
        cat <<'STUBS'
curl() { return 0; }
sha256sum() { return 0; }
tar() { [ "$MODE" != extract ]; }
unzip() { [ "$MODE" != extract ]; }
install() { [ "$MODE" != install ]; }
SUDO=""
ACTIONLINT_VERSION=stub
STUBS
        awk -v f="$fn" '$0 ~ "^"f"\\(\\) \\{" {p=1} p {print} p && /^}/ {exit}' "$installer"
        # shellcheck disable=SC2016 # Expands in the generated runner.
        printf '%s\n' '"$1"'
    } > "$work/fn.sh"
    MODE="$mode" TMPDIR="$work/tmp" bash "$work/fn.sh" "$fn" >/dev/null 2>&1
    status=$?
    leaked="$(find "$work/tmp" -mindepth 1 | wc -l)"
    result=0
    if { [ "$mode" = success ] && [ "$status" -ne 0 ]; } ||
        { [ "$mode" != success ] && [ "$status" -eq 0 ]; } || [ "$leaked" -ne 0 ]; then
        echo "$fn $mode: status=$status leaked=$leaked" >&2
        result=1
    fi
    rm -rf "${work:?}"
    return "$result"
}
for fn in install_actionlint install_astgrep install_gitleaks; do
    for mode in extract install success; do
        case_ 0 "installer $fn: $mode cleans temporary directory and preserves status" \
            late_probe "$INSTALLER" "$fn" "$mode"
    done
done
rm -rf "${MUT:?}"

if [ "$rc" -eq 0 ]; then
    echo "== lint gate selftest: all controls held =="
else
    echo "== lint gate selftest: FAILED ==" >&2
fi
exit "$rc"
