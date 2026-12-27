#!/usr/bin/env bash
#
# Enforce the per-job port-band split (AUD-CIPORT1).
#
# build-test.yml, asan.yml and ci-deep.yml all pin the SAME self-hosted
# runner (builder) and have DISJOINT per-workflow concurrency groups, so
# nothing serialises them against each other. Every runtime-bearing job used
# to sweep stale test listeners over the same hardcoded 18870-18999 range and
# start test_runtime.py on the same default --port 18880: the later-starting
# job's sweep killed the running job's fixtures (observed on PR #167 as an
# ASan "Address already in use" and a Runtime "did not land in Redis" --
# same cause, two faces). The fix is one 64-wide port band per job, derived
# from a job-level TEST_BASE_PORT env var, with the sweep range computed from
# it instead of hardcoded.
#
# This lint fails the build if any invariant regresses:
#   1. A "Sweep stale test listeners" step's `seq` range must derive from
#      $TEST_BASE_PORT -- not a hardcoded literal, and not some other variable.
#   2. Two runtime-bearing jobs (jobs that declare TEST_BASE_PORT) share the
#      same base port value, across ALL scanned workflow files combined.
#   3. A job that starts the runtime suite must declare TEST_BASE_PORT and pass
#      it as --port. This is the check that matters most: a NEW job added later
#      with neither a sweep nor a band is invisible to checks 1 and 2, silently
#      takes test_runtime.py's default --port 18880, and reintroduces exactly
#      the collision this whole item fixed.
#
# Scans every .github/workflows/*.yml by default, NOT a hardcoded list -- a
# fourth workflow growing a runtime job must not be able to slip past unchecked.
#
# Usage: ci/tools/lint-ci-ports.sh [workflow-file ...]

set -euo pipefail

cd "$(dirname "$0")/../.."

if [ "$#" -gt 0 ]; then
    files=("$@")
else
    # Do not feed discovery through process substitution: mapfile reports its
    # own status, so a find that wrote a plausible prefix and then failed used
    # to turn that prefix into a clean, partial inventory. Keep the transport
    # NUL-delimited so a valid workflow pathname cannot split into two rows.
    inventory_dir="$(mktemp -d)" || {
        echo "lint-ci-ports: cannot create workflow inventory directory" >&2
        exit 2
    }
    trap 'rm -rf "$inventory_dir"' EXIT
    inventory_raw="$inventory_dir/workflows.raw"
    inventory_sorted="$inventory_dir/workflows.sorted"
    if ! find .github/workflows -maxdepth 1 -type f \
        \( -name '*.yml' -o -name '*.yaml' \) -print0 >"$inventory_raw"; then
        echo "lint-ci-ports: workflow inventory failed -- refusing partial scan" >&2
        exit 2
    fi
    if ! LC_ALL=C sort -z "$inventory_raw" >"$inventory_sorted"; then
        echo "lint-ci-ports: workflow inventory sort failed -- refusing partial scan" >&2
        exit 2
    fi
    mapfile -t -d '' files <"$inventory_sorted"
fi

if [ "${#files[@]}" -eq 0 ]; then
    echo "lint-ci-ports: no workflow files found -- refusing to report OK on an empty scan" >&2
    exit 1
fi

status=0

# One row for every line of every job, as the YAML parser reads it: file, line,
# width and base of the band the line declares or adds to (else 0), job, text.
# A step that runs the suite with --shards N owns N bands of BAND_WIDTH ports.
if ! band_rows="$(python3 ci/tools/port_bands.py "${files[@]}")"; then
    echo "lint-ci-ports: cannot read the band widths -- refusing to report OK" >&2
    exit 2
fi
declare -A line_width # "file:line" -> width
while IFS=$'\t' read -r bfile bline bwidth _; do
    [[ "$bwidth" -gt 0 ]] || continue
    line_width["$bfile:$bline"]="$bwidth"
done <<<"$band_rows"

# The literal text this lint searches for. Kept in a variable so the two match
# sites cannot drift apart, and so neither has to single-quote "$(seq " inline --
# which SC2016 reads as an unexpanded expression, and CI's validation step runs
# this file through shellcheck at DEFAULT severity, where info-level is fatal.
# (The pre-commit hook gates at -S warning, so that divergence hides locally.)
# shellcheck disable=SC2016
SEQ_LITERAL='$(seq '

# Single source of truth for the band width (AUD-CIPORT2). Both the overlap
# check (2) and the sweep-width check (1) measure against this constant so a
# sweep offset and an interval width cannot drift apart the way they did
# before this fix: check 1 verified only that a sweep MENTIONED
# $TEST_BASE_PORT, not that it stopped at the band edge, so a sweep of
# $((TEST_BASE_PORT + 200)) passed clean while reaching three neighbouring
# bands.
BAND_WIDTH=64

# The one accepted sweep range, whole: "$TEST_BASE_PORT" $((TEST_BASE_PORT + N)),
# and the bracket that closes seq. Bash can compute any other number from a range
# this lint only half reads. A leading zero is octal to bash, so N has none.
# shellcheck disable=SC2016 # the dollar signs are part of the text matched
RANGE_RE='^"\$TEST_BASE_PORT"[[:space:]]+\$\(\([[:space:]]*TEST_BASE_PORT[[:space:]]*\+[[:space:]]*(0|[1-9][0-9]*)[[:space:]]*\)\)[[:space:]]*\)[[:space:]]*$'

# done as a command: at the start of a line or behind a separator.
DONE_RE=$'(^|[;&|\n])[[:space:]]*done([^[:alnum:]_]|$)'

# --- Check 1: every `seq` in a sweep step must derive from $TEST_BASE_PORT,
# never a bare numeric literal, and must stop exactly at the band edge. ---
for f in "${files[@]}"; do
    [ -f "$f" ] || continue
    # Buffer the file ONCE instead of re-reading it with sed per hit. The sed
    # form was flagged SC2094 (read-and-write the same file in one pipeline);
    # that particular instance was a false positive -- the loop is fed by a
    # process substitution, not by "$f" -- but the Validation gate runs the
    # linter at DEFAULT severity, where an info finding is fatal, so it cannot
    # simply be left. Buffering is also strictly cheaper: one read per file
    # instead of one sed per sweep hit.
    mapfile -t _flines < "$f"
    # A fuser call that kills is a sweep. One that is not fed by $(seq on this
    # line or the three above it has a range this lint never reads: refuse it.
    # A loop that is closed before the call does not feed it.
    for i in "${!_flines[@]}"; do
        code="${_flines[i]%%#*}"
        [[ "$code" =~ fuser[[:space:]] && "$code" =~ [[:space:]](-[a-zA-Z]*k|--kill) ]] || continue
        near=("${_flines[@]:i<3?0:i-3:i<3?i:3}" "${code%fuser[[:space:]]*}")
        feed="$(printf '%s\n' "${near[@]%%[[:space:]]#*}")"
        if [[ "$feed" != *"$SEQ_LITERAL"* || "${feed##*"$SEQ_LITERAL"}" =~ $DONE_RE ]]; then
            echo "lint-ci-ports: $f:$((i + 1)): fuser without a $SEQ_LITERAL...) sweep range above it: ${code#"${code%%[![:space:]]*}"}" >&2
            status=1
        fi
    done
    while IFS=: read -r lineno line; do
        line="${line%%[[:space:]]#*}"
        # Only port sweeps. `for i in $(seq 1 "$n")` is a loop counter and has
        # nothing to do with ports; flagging it would train people to ignore
        # this lint, which is how a gate dies.
        # mapfile is 0-indexed, grep -n is 1-indexed: line N is _flines[N-1].
        sweep_body="$(printf '%s\n' "${_flines[@]:lineno-1:4}")"
        [[ "$sweep_body" == *fuser* ]] || continue
        if [[ "$line" == *"$SEQ_LITERAL"* ]]; then
            # Extract the seq(1) argument list.
            args="${line#*"\$(seq "}"
            args="${args%%)*}"
            # The whole range: up to the end of the command, without a comment.
            span="${line#*"$SEQ_LITERAL"}"
            span="${span%%;*}"
            span="${span%%[[:space:]]#*}"
            trimmed="${line#"${line%%[![:space:]]*}"}"
            if [[ "${line#*"$SEQ_LITERAL"}" == *"$SEQ_LITERAL"* ]]; then
                echo "lint-ci-ports: $f:$lineno: two $SEQ_LITERAL...) ranges on one line, only the first would be read: $trimmed" >&2
                status=1
            elif [[ "$span" =~ [0-9]{4,5} ]]; then
                echo "lint-ci-ports: $f:$lineno: sweep uses a hardcoded port literal instead of \$TEST_BASE_PORT: $trimmed" >&2
                status=1
            elif [[ "$args" != *TEST_BASE_PORT* ]]; then
                # Absence of a literal is not presence of the right variable:
                # $(seq "$SOME_OTHER_VAR" ...) sweeps a band this lint cannot
                # reason about, which is the same failure with a nicer face.
                echo "lint-ci-ports: $f:$lineno: sweep range does not derive from \$TEST_BASE_PORT: $trimmed" >&2
                status=1
            elif [[ ! "$span" =~ $RANGE_RE ]]; then
                echo "lint-ci-ports: $f:$lineno: sweep range is not exactly \"\$TEST_BASE_PORT\" \$((TEST_BASE_PORT + N)): $trimmed" >&2
                status=1
            else
                # $((TEST_BASE_PORT + 200)) derives from the right variable and still
                # sweeps the bands of other jobs (AUD-CIPORT2): the end must be the edge
                # of this job's own band.
                offset="${BASH_REMATCH[1]}"
                width="${line_width[${f}:${lineno}]:-$BAND_WIDTH}"
                if [[ "$offset" -ne $((width - 1)) ]]; then
                    echo "lint-ci-ports: $f:$lineno: sweep reaches \$TEST_BASE_PORT+$offset, but this job's band is $width ports wide (expected +$((width - 1))): $trimmed" >&2
                    status=1
                fi
            fi
        fi
    done < <(grep -n -F "$SEQ_LITERAL" "$f")
done

# --- Check 2: every job's [base, base+BAND_WIDTH-1] port INTERVAL must be
# disjoint from every other such job's interval, across all scanned files. ---
# Comparing bases for equality alone is not enough: bases 18880 and 18900 are
# distinct values, so an equality check reports OK, but their 64-wide
# intervals still share 44 ports and collide exactly as AUD-CIPORT1 did
# (AUD-CIPORT2).
declare -A job_declares_band     # "file:job" -> port
declare -A job_starts_suite      # "file:job" -> the invoking line, trimmed (best-effort, for messages only)
declare -A job_passes_port       # "file:job" -> 1
declare -A job_has_sweep         # "file:job" -> 1 -- PROPERTY signal, not name-based (AUD-CIPORT3)
declare -A job_binds_literal     # "file:job" -> the offending line -- 4th signal, see check 3
declare -A band_seen            # "file:job:port" -> 1; one job may repeat its own band
interval_starts=()
interval_ends=()
interval_labels=()

sweep_window=0
sweep_key=""
while IFS=$'\t' read -r f _ width base job line; do
    [ -n "$job" ] || continue
    key="$f:$job"

    # PROPERTY signal, not a name allowlist (AUD-CIPORT3): a job that
    # sweeps stale listeners off its own band (the same `$(seq
    # ...TEST_BASE_PORT...` + nearby `fuser` shape check 1 already
    # verifies) is, by its own structure, asserting it is about to bind
    # ports in that band -- regardless of what script it later invokes to
    # do the actual binding. This is what lets check 3 (below) catch a
    # NEW runtime entry point without anyone having to name it here.
    # A forward WINDOW carried on the stream keeps the scan single-pass.
    if [[ "$sweep_window" -gt 0 ]]; then
        sweep_window=$((sweep_window - 1))
        if [[ "$line" == *fuser* && "$sweep_key" == "$key" ]]; then
            job_has_sweep[$sweep_key]=1
            sweep_window=0
        fi
    fi
    if [[ "$line" == *"$SEQ_LITERAL"* ]]; then
        # Look at the next 3 lines for the `fuser` that makes this a real
        # sweep; the seq literal alone is not enough.
        sweep_window=3
        sweep_key="$key"
    fi

    if [[ "$base" -gt 0 ]]; then
        port="$base"
        job_declares_band[$key]="$port"
        start="$port"
        end="$((port + width - 1))"
        # A lane job that runs several suites in sequence (CI-L3/L5) sets its
        # band at STEP level, so the same job repeats the same TEST_BASE_PORT
        # line once per step. That is ONE band, not an overlap with itself.
        # Two different jobs (or files) declaring the same port still collide.
        new_band=1
        [[ -n "${band_seen[${key}:${port}]:-}" ]] && new_band=0
        band_seen[${key}:${port}]=1
        for i in "${!interval_starts[@]}"; do
            [[ "$new_band" -eq 1 ]] || break
            other_start="${interval_starts[$i]}"
            other_end="${interval_ends[$i]}"
            if [[ "$start" -le "$other_end" && "$other_start" -le "$end" ]]; then
                echo "lint-ci-ports: TEST_BASE_PORT=$port ([$start-$end]) for '$job' ($f) overlaps ${interval_labels[$i]} -- runtime-bearing jobs on the shared runner must have DISJOINT bands" >&2
                status=1
            fi
        done
        if [[ "$new_band" -eq 1 ]]; then
            interval_starts+=("$start")
            interval_ends+=("$end")
            interval_labels+=("'$job' ($f, [$start-$end])")
        fi
    fi

    # A job that starts the runtime suite -- directly, through the coverage
    # wrapper, or as the Test::Nginx `prove` suite -- is runtime-bearing and
    # needs a band. The rows hold no line outside `jobs:`: `on.paths` lists
    # test_runtime.py as a trigger filter, which runs nothing.
    #
    # `prove` counts for exactly the same reason test_runtime.py does: it
    # starts a real nginx that binds TEST_NGINX_PORT (and the origin port
    # beside it). It was invisible to this lint until ci/t/ existed, which
    # is the hole check 3's own comment predicted -- a new port-binding job
    # that neither sweeps nor bands, silently landing on another job's band.
    #
    # Match against a COMMENT-STRIPPED copy, not the raw line. Two
    # failures share that root cause, and the second one fails OPEN:
    #
    #   1. skipping any line containing '#' drops a real invocation
    #      that carries a trailing comment (`prove -j4 -r ci/t/  # par`),
    #      so the job goes invisible to check 3;
    #   2. matching TEST_NGINX_RANDOMIZE / TEST_NGINX_PORT on the raw
    #      line lets PROSE satisfy the requirement. Verified: deleting
    #      the prove job's real `TEST_NGINX_RANDOMIZE: "1"` still left
    #      this lint reporting OK, because a band comment above it
    #      mentions the variable by name.
    #
    # Strip from the first '#' to end-of-line. YAML has no escape that
    # makes '#' start a comment mid-token here, and a '#' inside a
    # quoted scalar would only ever cost us a match (fail closed).
    code="${line%%#*}"

    # BEST-EFFORT ONLY, for error-message context -- NOT what gates
    # check 3 (AUD-CIPORT3). This used to be the check's sole
    # detector, keyed on exact script spelling: a runtime job through
    # any other entry point matched nothing here and sailed past
    # check 3 invisibly. Check 3 below now gates on the PROPERTY
    # signals (`job_declares_band`, `job_has_sweep`, `job_passes_port`)
    # recorded above and in the sweep scan, which do not name a
    # script and so cannot go stale the way this list did. This match
    # only supplies a human-readable "what line looked like the
    # runtime invocation" for the diagnostic text; a job that starts
    # a suite through some fifth script style still gets caught by
    # check 3 even though it matches nothing here.
    if [[ "$code" == *test_runtime.py* || "$code" == *coverage.sh* \
          || "$code" == *testkit-run.sh* \
          || "$code" =~ (^|[[:space:]])prove([[:space:]]|$) ]]; then
        # py_compile checks syntax; it starts no suite and binds no port.
        if [[ "$code" != *py_compile* ]]; then
            job_starts_suite[$key]="${code#"${code%%[![:space:]]*}"}"
        fi
    fi
    if [[ "$code" == *--port*TEST_BASE_PORT* ]]; then
        job_passes_port[$key]=1
    fi
    # FOURTH signal, and the only one that needs NO mention of
    # TEST_BASE_PORT at all. The other three each require the job to
    # already be doing some port bookkeeping, so a brand-new runtime
    # entry point that does none -- no band, no sweep, just a bare
    # `--port 18880` or `TEST_NGINX_PORT: 18880` -- stayed invisible to
    # every one of them. That is precisely AUD-CIPORT3's "entry point
    # five" case, so gating on a port LITERAL in the CI band
    # range is what actually closes it. A literal outside that range is
    # somebody's unrelated service and is not our business.
    rest="$code"
    while [[ "$rest" =~ (--port|TEST_NGINX_PORT|PORT=)[[:space:]:=]*\"?(1[89][0-9][0-9][0-9]|2[0-9][0-9][0-9][0-9])\"? ]]; do
        # Every literal of the line is recorded here and filtered at
        # check 3: the bands are not all known until every file has
        # been scanned.
        job_binds_literal[$key]+="${BASH_REMATCH[2]}|${code#"${code%%[![:space:]]*}"}"$'\n'
        rest="${rest#*"${BASH_REMATCH[0]}"}"
    done
    # Test::Nginx takes its port from the environment, not argv, so the
    # band is passed as TEST_NGINX_PORT: <band> rather than --port.
    if [[ "$code" == *TEST_NGINX_PORT*TEST_BASE_PORT* ]]; then
        job_passes_port[$key]=1
    fi
    # TEST_NGINX_RANDOMIZE is the ONE case where a runtime-bearing job
    # legitimately does not run on its declared band. It is what makes
    # `prove -jN` safe: the scaffold picks a random port PER PARALLEL
    # JOB, so pinning TEST_NGINX_PORT would re-share the
    # resource randomization just separated and reintroduce the
    # collision. The band is still declared and still swept, which is
    # what reserves this job's territory on the shared runner.
    #
    # Do NOT restate this as "the scaffold binds only ports it has
    # proved free". It does not: gen_rand_port probes 127.0.0.1 while
    # the generated server binds 0.0.0.0, so a port can pass the probe
    # and still fail the bind (run 32075040354). The suite closes that
    # gap itself in ci/t/lib/CacheTurbo.pm -- wildcard probe plus
    # re-draw -- which is what this exemption now rests on.
    if [[ "$code" == *TEST_NGINX_RANDOMIZE* ]]; then
        job_passes_port[$key]=1
    fi
done <<<"$band_rows"

# Check every direct runtime invocation, including shell continuations. A sweep
# or a separate invocation must not stand in for its own port argument.
if ! python3 - "${files[@]}" <<'PYPORT'
import argparse
import re
import sys
from pathlib import Path
import yaml

# Shell words retain whether the band variable expands. Redirect operands are
# removed before invocation checks; quoted operators never split commands.
BAND = "\x01"
VARIABLE = re.compile(r"\$(?:\{TEST_BASE_PORT(?::?\?)?\}|TEST_BASE_PORT(?![a-zA-Z0-9_]))")
PYTHON = re.compile(r"python(?:3(?:\.\d+)?)?$")
POSITION = re.compile(r"\$(?:([0-9])|\{([0-9]+)\})")


def variable_end(source, start):
    """Match a band expansion after active backslash-newline removal."""
    chars, ends, i = [], [], start
    while i < len(source) and len(chars) < 64:
        if source.startswith('\\\n', i):
            i += 2
            continue
        if source[i] == '\\':
            break
        chars.append(source[i])
        i += 1
        ends.append(i)
    match = VARIABLE.match(''.join(chars))
    return ends[match.end() - 1] if match else None


def skip_heredocs(source, i, pending):
    """Consume queued here-document bodies after their command newline."""
    for delimiter, strip_tabs, delimiter_quoted in pending:
        while i <= len(source):
            end = source.find('\n', i)
            if end < 0:
                end = len(source)
            body_line = source[i:end]
            i = end + 1
            while (not delimiter_quoted and end < len(source)
                   and (len(body_line) - len(body_line.rstrip('\\'))) % 2):
                end = source.find('\n', i)
                if end < 0:
                    end = len(source)
                body_line = body_line[:-1] + source[i:end]
                i = end + 1
            if strip_tabs:
                body_line = body_line.lstrip('\t')
            if body_line == delimiter:
                break
        else:
            raise ValueError('unterminated shell here-document')
    return i


def left_redirect(source, start):
    """Read the operator after Bash removes active line continuations."""
    i = start + 1
    while source.startswith('\\\n', i):
        i += 2
    if source[i:i + 1] != '<':
        return '<', start + 1
    second = i
    i += 1
    while source.startswith('\\\n', i):
        i += 2
    if source[i:i + 1] in ('<', '-'):
        return '<<' + source[i], i + 1
    return '<<', second + 1


def substitution_heredoc(source, i, strip_tabs):
    """Read a supported here-document delimiter inside a $() command."""
    while i < len(source) and source[i] in ' \t':
        i += 1
    word, quote, quoted, active = [], None, False, False
    while i < len(source):
        c = source[i]
        if quote != "'" and c == '\\' and i + 1 < len(source):
            following = source[i + 1]
            if following == '\n':
                i += 2
                continue
            if quote != '"' or following in '$`"\\':
                word.append(following)
                quoted = active = True
                i += 2
                continue
        if c in "'\"":
            if quote == c:
                quote = None
            elif quote is None:
                quote = c
                quoted = True
            else:
                word.append(c)
            active = True
        elif quote is None and (c.isspace() or c in ';|&<>()'):
            break
        else:
            word.append(c)
            active = True
        i += 1
    if not active or quote is not None:
        raise ValueError('invalid shell here-document delimiter')
    return i, (''.join(word), strip_tabs, quoted)


def substitution_end(source, opening, arithmetic=False):
    """Find the closing parenthesis for a substitution or arithmetic command."""
    depth, quote, i, boundary = 1, None, opening + 1, True
    pending = []
    while i < len(source):
        c = source[i]
        if quote != "'" and c == "\\" and i + 1 < len(source):
            if source[i + 1] != '\n':
                boundary = False
            i += 2
            continue
        if quote == "'":
            if c == "'":
                quote = None
        elif quote == '"':
            if c == '"':
                quote = None
            elif source.startswith('$(', i):
                i = substitution_end(source, i + 1, source.startswith('$((', i)) + 1
                continue
        elif source.startswith('$(', i):
            i = substitution_end(source, i + 1, source.startswith('$((', i)) + 1
            boundary = False
            continue
        elif not arithmetic and boundary and source.startswith('((', i):
            i = substitution_end(source, i, arithmetic=True) + 1
            boundary = False
            continue
        elif c == '\n' and pending:
            i = skip_heredocs(source, i + 1, pending)
            pending.clear()
            boundary = True
            continue
        elif not arithmetic and c == '<':
            operator, i = left_redirect(source, i)
            boundary = operator in ('<', '<<<')
            if not boundary:
                i, here = substitution_heredoc(source, i, operator == '<<-')
                pending.append(here)
            continue
        elif c == '#' and boundary:
            end = source.find('\n', i)
            if end < 0:
                break
            i = end
            continue
        elif c in "'\"":
            quote = c
            boundary = False
        elif c == '(':
            depth += 1
            boundary = True
        elif c == ')':
            depth -= 1
            if depth == 0:
                return i
            boundary = True
        else:
            boundary = c.isspace() or c in ';|&<>'
        i += 1
    raise ValueError('unterminated shell command substitution')


def arithmetic_commands(source, positionals):
    """Inspect command substitutions without treating arithmetic << as redirection."""
    quote, i = None, 0
    while i < len(source):
        c = source[i]
        if quote != "'" and c == "\\" and i + 1 < len(source):
            i += 2
            continue
        if quote != "'" and source.startswith('$(', i):
            arithmetic = source.startswith('$((', i)
            end = substitution_end(source, i + 1, arithmetic)
            if arithmetic:
                yield from arithmetic_commands(source[i + 3:end - 1], positionals)
            else:
                yield from commands(source[i + 2:end], positionals)
            i = end + 1
            continue
        if c in "'\"":
            if quote == c:
                quote = None
            elif quote is None:
                quote = c
        i += 1


def commands(source, positionals=()):
    words, word, quote = [], [], None
    active = quoted = False
    redirect = None
    pending = []
    i = 0

    def flush():
        nonlocal word, active, quoted, redirect
        if active:
            if redirect is not None:
                if redirect[0] == 'heredoc':
                    pending.append((''.join(word), redirect[1], quoted))
                redirect = None
            else:
                words.append(''.join(word))
        word, active, quoted = [], False, False

    while i < len(source):
        c = source[i]
        if quote != "'" and c == "\\" and i + 1 < len(source):
            following = source[i + 1]
            if following == '\n':
                i += 2
                continue
            if quote != '"' or following in '$`"\\':
                word.append(following)
                active = True
                quoted = True
                i += 2
                continue
        if (quote != "'" and source.startswith('$(', i)
                and not (redirect and redirect[0] == 'heredoc')):
            arithmetic = source.startswith('$((', i)
            end = substitution_end(source, i + 1, arithmetic)
            if arithmetic:
                yield from arithmetic_commands(source[i + 3:end - 1], positionals)
            else:
                yield from commands(source[i + 2:end], positionals)
            word.append('\x02')
            active = True
            i = end + 1
            continue
        if quote != "'" and c == '$' and not (redirect and redirect[0] == 'heredoc'):
            positional = POSITION.match(source, i)
            if positional:
                index = int(positional.group(1) or positional.group(2))
                word.append(positionals[index] if index < len(positionals) else '\x03')
                active = True
                i = positional.end()
                continue
            end = variable_end(source, i)
            if end is not None:
                word.append(BAND)
                active = True
                i = end
                continue
        if (quote is None and c == '{' and not active and not words
                and source[i + 1:i + 2].isspace()):
            i += 1
            continue
        if (quote is None and not active and redirect is None and source.startswith('((', i)
                and all(part in ('if', 'then', 'elif', 'else', 'while', 'until', 'do', '!', 'time')
                        for part in words)):
            end = substitution_end(source, i, arithmetic=True)
            yield from arithmetic_commands(source[i + 2:end - 1], positionals)
            words = []
            i = end + 1
            continue
        if c in "'\"":
            if quote == c:
                quote = None
            elif quote is None:
                quote = c
                quoted = True
            else:
                word.append(c)
            active = True
        elif quote is None and (c in '<>' or (c == '&' and source[i + 1:i + 2] == '>')):
            # An unquoted digit word directly adjacent to a redirect is its
            # file descriptor, not argv. A separated digit remains an arg.
            if active and not quoted and ''.join(word).isdigit():
                word, active, quoted = [], False, False
            else:
                flush()
            if c == '<':
                operator, end = left_redirect(source, i)
                if operator in ('<<', '<<-'):
                    redirect = ('heredoc', operator == '<<-')
                    i = end
                    continue
                if operator == '<<<':
                    redirect = ('file', False)
                    i = end
                    continue
            if c == '&':
                i += 1
            i += 1
            while i < len(source):
                # Active continuations disappear before redirect parsing.
                if source.startswith('\\\n', i):
                    i += 2
                    continue
                if source[i] not in '<>&|':
                    break
                # & and | are redirection modifiers only immediately after
                # < or >; following command separators remain separate.
                if source[i] in '&|':
                    i += 1
                    break
                i += 1
            redirect = ('file', False)
            continue
        elif quote is None and (c.isspace() or c in ';|&()'):
            flush()
            if c in ';|&()\n':
                if words:
                    yield words
                words = []
                redirect = None
                if c == '\n' and pending:
                    i = skip_heredocs(source, i + 1, pending)
                    pending.clear()
                    continue
        elif quote is None and c == '#' and not active:
            end = source.find('\n', i)
            if end < 0:
                break
            i = end
            continue
        else:
            word.append(c)
            active = True
        i += 1
    flush()
    if words:
        yield words


def passes_port(words):
    # argparse's default store action uses the last occurrence.
    port = None
    for i, word in enumerate(words):
        if word == '--':
            break
        if word == '--port':
            port = words[i + 1] if i + 1 < len(words) else None
        elif word.startswith('--port='):
            port = word[len('--port='):]
    return port == BAND


class ObserverParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def runtime_calls(words):
    # Supported forms: a direct executable, Python's script operand (including
    # common interpreter flags), bash/sh -c, and the repository's observer and
    # hang-guard wrappers. Never inspect arbitrary arguments of echo/other tools
    # as commands. The observer uses binary/log then REMAINDER; the guard
    # requires its own -- after the deadline and artifact directory.
    while words and (words[0] in ('if', 'then', 'elif', 'else', 'do', 'exec', 'command', 'env')
                     or re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', words[0])):
        words = words[1:]
    if not words:
        return
    executable = words[0].rsplit('/', 1)[-1]
    if executable == 'test_runtime.py':
        yield words[1:]
    elif PYTHON.fullmatch(executable):
        i = 1
        while i < len(words) and words[i] in ('-u', '-B', '-E', '-I', '-s', '-S'):
            i += 1
        if i < len(words) and words[i] == '--':
            i += 1
        elif i < len(words) and words[i] == '-m':
            return
        if i >= len(words):
            return
        script = words[i].rsplit('/', 1)[-1]
        if script == 'test_runtime.py':
            yield words[i + 1:]
        elif script == 'ci_asan_observation.py':
            # Mirror the observer's positional binary/log and REMAINDER. Its
            # command may contain a separate hang-guard -- of its own.
            parser = ObserverParser(add_help=False)
            parser.add_argument('stage', choices=('run', 'gate'))
            parser.add_argument('mode', choices=('single', 'multi', 'debug'))
            parser.add_argument('--roster')
            parser.add_argument('--shards')
            parser.add_argument('--module')
            parser.add_argument('binary')
            parser.add_argument('log')
            parser.add_argument('command', nargs=argparse.REMAINDER)
            try:
                observer = parser.parse_args(words[i + 1:])
            except ValueError:
                return
            if observer.stage == 'run':
                yield from runtime_calls(observer.command)
    elif executable in ('bash', 'sh') and len(words) > 2:
        if words[1] == '-c':
            # Bash assigns the first following argument to $0, not $1.
            positionals = words[3:] or [executable]
            for inner in commands(words[2], positionals):
                yield from runtime_calls(inner)
        elif (words[1].rsplit('/', 1)[-1] == 'ci-hang-guard.sh'
              and len(words) > 5 and words[4] == '--'):
            yield from runtime_calls(words[5:])


failed = False
for name in sys.argv[1:]:
    root = yaml.safe_load(Path(name).read_text()) or {}
    for job, spec in (root.get("jobs") or {}).items():
        for step in (spec or {}).get("steps", []):
            run = step.get("run", "") if isinstance(step, dict) else ""
            if not isinstance(run, str):
                continue
            for words in commands(run):
                for arguments in runtime_calls(words):
                    if not passes_port(arguments):
                        print(f"lint-ci-ports: {name}: job '{job}' runs test_runtime.py without --port from TEST_BASE_PORT", file=sys.stderr)
                        failed = True
sys.exit(failed)
PYPORT
then
    status=1
fi

# --- Check 3: a job that binds ports must declare a band AND pass it. ---
#
# AUD-CIPORT3 durable fix: the job set this check gates is the UNION of every
# PROPERTY signal recorded above -- job_declares_band (declares
# TEST_BASE_PORT), job_has_sweep (clears a band of stale listeners before
# running), job_passes_port (an explicit --port/TEST_NGINX_PORT/
# TEST_NGINX_RANDOMIZE marker referencing TEST_BASE_PORT). None of the three
# names a script. A job showing ANY ONE of these signals is asserting, by its
# own structure, that it is runtime-bearing -- the check's job is to catch it
# missing one of the other two, i.e. the "declares TEST_BASE_PORT xor binds a
# port" defect the packet described, not to first recognise the script that
# does the binding.
#
# The one legitimate case where job_declares_band + job_has_sweep is present
# without an explicit port marker is a script that reads TEST_BASE_PORT from
# its own environment and defaults its own --port to it (coverage.sh,
# testkit-run.sh document this in their own headers) -- for that job,
# declaring the band via env IS passing it, by construction: it swept that
# band for itself and every runtime script in this repo enforces "PORT must be
# numeric" before doing anything with it, so a job that both declares a band
# AND sweeps it is never a job that quietly runs on some OTHER port. A job
# that declares a band but does NOT sweep it, and has no explicit marker
# either, gets no free pass -- that is exactly the "band declared, never
# passed" defect check 3 exists to catch.
# A literal port counts only when it lies inside a declared band; keep the
# first such one of each job. A port between two bands is nobody's band.
declare -A job_band_literal
for key in "${!job_binds_literal[@]}"; do
    while IFS= read -r lit_entry; do
        [[ -n "$lit_entry" ]] || continue
        lit_port="${lit_entry%%|*}"
        for i in "${!interval_starts[@]}"; do
            if [[ "$lit_port" -ge "${interval_starts[$i]}" && "$lit_port" -le "${interval_ends[$i]}" ]]; then
                job_band_literal[$key]="$lit_entry"
                break 2
            fi
        done
    done <<< "${job_binds_literal[$key]}"
done

declare -A all_key_seen
for key in "${!job_declares_band[@]}" "${!job_has_sweep[@]}" "${!job_passes_port[@]}" "${!job_band_literal[@]}"; do
    [ -n "$key" ] && all_key_seen["$key"]=1
done
all_keys=("${!all_key_seen[@]}")

for key in "${all_keys[@]}"; do
    label="${job_starts_suite[$key]:-<no matching invocation line found -- see job_declares_band/job_has_sweep/job_passes_port>}"
    lit_entry="${job_band_literal[$key]:-}"
    lit_port="${lit_entry%%|*}"
    lit_line="${lit_entry#*|}"
    if [[ -n "$lit_entry" && -z "${job_declares_band[$key]:-}" ]]; then
        echo "lint-ci-ports: ${key%%:*}: job '${key#*:}' hardcodes a port inside a declared CI band instead of declaring TEST_BASE_PORT -- a literal cannot be checked for band overlap and collides the moment another job is assigned that band: $lit_line" >&2
        status=1
    elif [[ -z "${job_declares_band[$key]:-}" ]]; then
        echo "lint-ci-ports: ${key%%:*}: job '${key#*:}' binds a port (sweeps and/or passes --port/TEST_NGINX_PORT/TEST_NGINX_RANDOMIZE) but declares no TEST_BASE_PORT -- it would silently take a default port and collide with a banded runtime job: $label" >&2
        status=1
    elif [[ -z "${job_passes_port[$key]:-}" && -z "${job_has_sweep[$key]:-}" ]]; then
        echo "lint-ci-ports: ${key%%:*}: job '${key#*:}' declares TEST_BASE_PORT=${job_declares_band[$key]} but never sweeps it and never passes it as --port/TEST_NGINX_PORT/TEST_NGINX_RANDOMIZE -- it declares a band it neither clears nor runs on, which is worse than not banding at all: $label" >&2
        status=1
    fi
done

# --- Check 4: no CI band may overlap a port a test file pins as a LITERAL. ---
#
# ci/t/core/breaker-retry-count.t pins fixed upstream ports (dead peers that
# must stay unlistened, plus a specific alive peer) because ct_origin_port()
# cannot express that for a multi-peer upstream group. Those ports are real
# reservations, but they lived ONLY in a comment inside the .t file, so
# nothing stopped a new CI lane being handed a band on top of them -- which
# is exactly what happened: band 19392-19455 was assigned while
# 19420-19490 was already claimed, and it stayed invisible only because
# build-test.yml's port fence was a stale hand-typed tuple that omitted the
# new band. Deriving that fence correctly (AUD-CIPORT4) turned a latent
# clash into 41 dead preset files in one run.
#
# Reading the literals out of the test files is what makes the reservation
# checkable instead of merely documented. A test file that stops pinning
# ports simply contributes nothing here.
pinned_ports=()
while IFS= read -r pinned; do
    [ -n "$pinned" ] && pinned_ports+=("$pinned")
done < <(grep -rhoE '^our \$[A-Za-z0-9_]+[[:space:]]*=[[:space:]]*[0-9]{4,5};' ci/t 2>/dev/null \
         | grep -oE '[0-9]{4,5}' | sort -un)

if [ "${#pinned_ports[@]}" -gt 0 ]; then
    for i in "${!interval_starts[@]}"; do
        b_start="${interval_starts[$i]}"
        b_end="${interval_ends[$i]}"
        for pinned in "${pinned_ports[@]}"; do
            if [[ "$pinned" -ge "$b_start" && "$pinned" -le "$b_end" ]]; then
                echo "lint-ci-ports: CI band [$b_start-$b_end] (${interval_labels[$i]}) contains port $pinned, which a test file under ci/t pins as a fixed literal -- the port fence will bind it and the test's nginx will fail with 'Address already in use'" >&2
                status=1
            fi
        done
    done
fi

if [ "$status" -eq 0 ]; then
    echo "lint-ci-ports: OK (${#interval_starts[@]} distinct port bands, ${#all_keys[@]} runtime-bearing jobs, ${#files[@]} workflow files scanned, ${#pinned_ports[@]} test-pinned port(s) clear of every band)"
fi

exit "$status"
