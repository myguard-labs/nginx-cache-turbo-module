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
UNQUOTED_BAND = "\x04"
# Reserve NUL, which cannot occur in a Bash argument, for literal input
# bytes that otherwise collide with an inferred port-band expansion.
LITERAL_MARKERS = str.maketrans({BAND: "\0a", UNQUOTED_BAND: "\0d"})
VARIABLE = re.compile(r"\$(?:\{TEST_BASE_PORT(?::?\?)?\}|TEST_BASE_PORT(?![a-zA-Z0-9_]))")
PYTHON = re.compile(r"python(?:3(?:\.\d+)?)?$")
POSITION = re.compile(r"\$(?:([0-9])|\{([0-9]+)\})")
PORT_OPTION = re.compile(r'--p(?:o(?:r(?:t)?)?)?')
ANSI_QUOTE = re.compile(r"\$'((?:\\[\s\S]|[^'\\])*)'")
ANSI_ESCAPE = re.compile(r"\\(?:[0-7]{1,3}|x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|"
                        r"U[0-9a-fA-F]{1,8}|c.|[abeEfnrtv\\'\"?])")
ANSI_CHARS = dict(zip("abeEfnrtv\\'\"?", "\a\b\x1b\x1b\f\n\r\t\v\\'\"?"))
BACKTICKS = re.compile(r'`((?:\\[\s\S]|[^`\\])*)`')
COMMAND_PREFIXES = ('if', 'then', 'elif', 'else', 'while', 'until', 'do', '!', 'time')
BLOCK_END = {'if': 'fi', 'while': 'done', 'until': 'done', 'for': 'done',
             'select': 'done', 'case': 'esac'}
LOOP_HEADS = ('while', 'until', 'for', 'select')
SET_FLAGS = 'abefhkmnptuvxBCEHPT'
DYNAMIC_WORD = re.compile(r'[$`*?\[{}~\x02-\x04]')
COMMAND_EXPANSION = re.compile(r'[$`\x01-\x04]')
FUNCTION_GAP = r'(?:[ \t\n]|#[^\n]*\n)*'
FUNCTION_NAME = r'(?!#)[^\s();|&<>{}\'"\\$`]+'
SHELL_WORD_END = re.compile(r'[\s();|&<>]')
FUNCTION_GROUP = re.compile(
    rf'(?:({FUNCTION_NAME})[ \t]*\([ \t]*\){FUNCTION_GAP}'
    rf'|function[ \t]+({FUNCTION_NAME})[ \t]*(?:\([ \t]*\))?{FUNCTION_GAP})'
    rf'(\{{(?={SHELL_WORD_END.pattern})|\(|(?:if|while|until|for|select|case)(?={SHELL_WORD_END.pattern}))')
DYNAMIC_SHELL = ('eval', 'source', '.', 'trap')


def ansi_escape(match):
    value = match[0][1:]
    if value[0] == 'x':
        return bytes((int(value[1:], 16),))
    if value[0] in 'uU':
        code = int(value[1:], 16)
        text = chr(code) if code <= 0x10ffff else match[0]
        return text.encode('utf-8', errors='surrogatepass')
    if value[0] in '01234567':
        return bytes((int(value, 8) % 256,))
    if value[0] == 'c':
        if value[1] == '?':
            return b'\x7f'
        if value[1].isascii():
            return bytes((ord(value[1].upper()) & 31,))
        return match[0].encode()
    return ANSI_CHARS[value].encode()


def ansi_token(source, i):
    match = ANSI_QUOTE.match(source, i)
    if not match:
        raise ValueError('unterminated ANSI-C shell quote')
    return match


def ansi_text(match, *, delimiter=False):
    source = match[1].replace('\0a', BAND).replace('\0d', UNQUOTED_BAND)
    decoded, start = bytearray(), 0
    for escape in ANSI_ESCAPE.finditer(source):
        decoded.extend(source[start:escape.start()].encode('utf-8', errors='surrogateescape'))
        decoded.extend(ansi_escape(escape))
        start = escape.end()
    decoded.extend(source[start:].encode('utf-8', errors='surrogateescape'))
    # Bash strings end at a decoded NUL. Keep a literal control-A distinct
    # from the internal marker for an expanded band variable.
    text = decoded.split(b'\0', 1)[0].decode('utf-8', errors='surrogateescape')
    if delimiter:
        # Bash doubles its internal escape byte during ANSI-C quote expansion.
        text = text.replace('\x01', '\x01\x01')
    return text.translate(LITERAL_MARKERS)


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


def read_heredocs(source, i, pending):
    """Consume queued here-document bodies after their command newline."""
    bodies = []
    for delimiter, strip_tabs, delimiter_quoted in pending:
        body = []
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
            if not delimiter_quoted:
                body.append(body_line)
        else:
            raise ValueError('unterminated shell here-document')
        bodies.append('\n'.join(body))
    return i, bodies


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
        if quote is None and source.startswith("$'", i):
            token = ansi_token(source, i)
            word.append(ansi_text(token, delimiter=True))
            quoted = active = True
            i = token.end()
            continue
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
        if quote is None and source.startswith("$'", i):
            i = ansi_token(source, i).end()
            boundary = False
            continue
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
            i, _ = read_heredocs(source, i + 1, pending)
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


def expansion_commands(source, positionals, *, heredoc=False, shell_options=False):
    """Inspect substitutions in arithmetic or an expanding heredoc body."""
    quote, i = None, 0
    while i < len(source):
        c = source[i]
        if not heredoc and quote is None and source.startswith("$'", i):
            i = ansi_token(source, i).end()
            continue
        if (quote != "'" and c == "\\" and i + 1 < len(source)
                and (not heredoc or source[i + 1] in '$`\\')):
            i += 2
            continue
        if quote != "'" and source.startswith('$(', i):
            arithmetic = source.startswith('$((', i)
            end = substitution_end(source, i + 1, arithmetic)
            if arithmetic:
                yield from expansion_commands(source[i + 3:end - 1], positionals,
                                              shell_options=shell_options)
            else:
                yield from commands(source[i + 2:end], positionals,
                                    shell_options=shell_options, in_substitution=True)
            i = end + 1
            continue
        if quote != "'" and c == '`':
            match = BACKTICKS.match(source, i)
            if not match:
                raise ValueError('unterminated shell backtick substitution')
            command = re.sub(r'\\([$`\\])', r'\1', match[1])
            yield from commands(command, positionals, shell_options=shell_options,
                                in_substitution=True)
            i = match.end()
            continue
        if not heredoc and c in "'\"":
            if quote == c:
                quote = None
            elif quote is None:
                quote = c
        i += 1


def updated_positionals(words, positionals, linear):
    """Follow straight-line updates and forget uncertain positional values."""
    if words and words[0] in DYNAMIC_SHELL:
        return positionals[:1]
    if not words or words[0] not in ('set', 'shift'):
        return positionals
    if words[0] == 'set':
        if len(words) == 1:
            return positionals
        if len(words) == 2 and re.fullmatch(rf'[-+][{SET_FLAGS}]+', words[1]):
            return positionals
        if (len(words) in (2, 3) and re.fullmatch(rf'[-+][{SET_FLAGS}]*o', words[1])
                and (len(words) == 2 or re.fullmatch(r'[A-Za-z0-9_-]+', words[2]))):
            return positionals
    zero = positionals[:1]
    if not linear:
        return zero
    if words[0] == 'set':
        # An unresolved expansion can change the number of arguments.
        if words[1:2] == ['--'] and not any(DYNAMIC_WORD.search(word) for word in words[2:]):
            return (*zero, *words[2:])
        return zero
    count = words[1:]
    if not count:
        return (*zero, *positionals[2:])
    if len(count) == 1 and re.fullmatch(r'[0-9]{1,9}', count[0]):
        first = 1 + int(count[0])
        return (*zero, *positionals[first:]) if first <= len(positionals) else positionals
    return zero


def commands(source, positionals=('\x03',), *, shell_options=False, in_substitution=False):
    # Discover outer-shell mutations before checking invocations in loop
    # bodies. Substitutions have their own argument scope and their own pass.
    effects = {'loops': set(), 'shell_options': shell_options, 'functions': set(),
               'builtin_changes': False, 'in_substitution': in_substitution}
    for _ in scan_commands(source, positionals, effects, probe=True):
        pass
    if effects['shell_options'] and not shell_options:
        # A shell option discovered later can affect a preceding pipeline
        # on the next loop iteration.
        for _ in scan_commands(source, positionals, effects, probe=True):
            pass
    yield from scan_commands(source, positionals, effects, probe=False)


def scan_commands(source, positionals, effects, *, probe):
    words, word, quote = [], [], None
    quoted_words = []
    active = quoted = False
    redirect = None
    pending = []
    heredoc_positionals = []
    blocks = []
    list_positionals = {}
    defined_functions = set()
    # Substitutions can inherit functions or disabled builtins. Do not use
    # a positional update there as proof of the port.
    builtin_changes = effects['in_substitution']
    linked = ''
    redirected = False
    i = command_offset = 0

    def visible_positionals():
        args = positionals
        if (redirect and len(words) == 1 and not quoted_words[0]
                and blocks and blocks[-1][0] == words[0]):
            _, kind, saved = blocks[-1]
            if words[0] == '}':
                args = saved[:1] if kind == 'function' else saved
            elif kind != 'loop' or saved in effects['loops']:
                # Keyword compound redirects expand before their body runs.
                # An argument learned inside the body cannot prove the port.
                args = args[:1]
        head = command_start(words, preserve_blocks=True)
        mutable_header = head and head[0] in LOOP_HEADS and command_offset in effects['loops']
        if mutable_header:
            # A later iteration can enter the loop header with different arguments.
            return args[:1]
        return args

    def flush():
        nonlocal word, active, quoted, redirect
        if active:
            if redirect is not None:
                if redirect[0] == 'heredoc':
                    pending.append((''.join(word), redirect[1], quoted))
                    heredoc_positionals.append(visible_positionals())
                redirect = None
            else:
                words.append(''.join(word))
                quoted_words.append(quoted)
        word, active, quoted = [], False, False

    def close_block(end, subprocess_group=False, redirected_group=False):
        nonlocal positionals
        if blocks and blocks[-1][0] == end:
            list_positionals.pop(len(blocks), None)
            _, kind, saved = blocks.pop()
            if kind in ('scope', 'function') or (kind == 'brace' and subprocess_group):
                positionals = saved
            elif (kind == 'conditional-brace' or (kind == 'brace' and redirected_group)) and positionals != saved:
                positionals = saved[:1]
            elif kind == 'loop' and saved in effects['loops']:
                positionals = positionals[:1]
            if kind in ('conditional', 'loop') and blocks and blocks[-1][0] == '':
                list_positionals.pop(len(blocks), None)
                _, _, positionals = blocks.pop()

    def open_block(head):
        nonlocal positionals
        if head in LOOP_HEADS:
            blocks.append((BLOCK_END[head], 'loop', command_offset))
            if command_offset in effects['loops']:
                positionals = positionals[:1]
        elif head in BLOCK_END:
            blocks.append((BLOCK_END[head], 'conditional', None))

    while i < len(source):
        list_positionals.setdefault(len(blocks), positionals)
        c = source[i]
        if (quote is None and not active and redirect is None
                and not any(quoted_words) and all(part in COMMAND_PREFIXES for part in words)):
            function = FUNCTION_GROUP.match(source, i)
            if function:
                head = command_start(words, preserve_blocks=True)
                if head:
                    open_block(head[0])
                words = []
                quoted_words = []
                name = function[1] or function[2]
                defined_functions.add(name)
                if probe:
                    effects['functions'].add(name)
                body = function[3]
                closer = {'{': '}', '(': ')'}.get(body, '')
                blocks.append((closer, 'function', positionals))
                positionals = positionals[:1]
                linked = ''
                # Keyword bodies use the normal compound-command parser.
                i = function.end() if closer else function.start(3)
                command_offset = i
                continue
        if quote is None and source.startswith("$'", i):
            token = ansi_token(source, i)
            word.append(ansi_text(token, delimiter=bool(redirect and redirect[0] == 'heredoc')))
            active = quoted = True
            i = token.end()
            continue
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
            if not probe:
                if arithmetic:
                    yield from expansion_commands(source[i + 3:end - 1], visible_positionals(),
                                                  shell_options=effects['shell_options'])
                else:
                    yield from commands(source[i + 2:end], visible_positionals(),
                                        shell_options=effects['shell_options'],
                                        in_substitution=True)
            word.append('\x02')
            active = True
            i = end + 1
            continue
        if quote != "'" and c == '$' and not (redirect and redirect[0] == 'heredoc'):
            positional = POSITION.match(source, i)
            if positional:
                index = int(positional.group(1) or positional.group(2))
                args = visible_positionals()
                # With no proven IFS or globbing state, an unquoted
                # expansion does not establish a single unchanged field.
                value = args[index] if quote and index < len(args) else '\x03'
                word.append(value)
                active = True
                i = positional.end()
                continue
            end = variable_end(source, i)
            if end is not None:
                word.append(BAND if quote else UNQUOTED_BAND)
                active = True
                i = end
                continue
        if (quote is None and c == '{' and not active and redirect is None
                and SHELL_WORD_END.match(source, i + 1)):
            prefix = command_start(words)
            coprocess = (prefix[:1] == ['coproc'] and not any(quoted_words)
                         and (len(prefix) == 1 or (len(prefix) == 2 and prefix[1].isidentifier())))
            if prefix and not coprocess:
                word.append(c)
                active = True
                i += 1
                continue
            head = command_start(words, preserve_blocks=True)
            if head:
                open_block(head[0])
            words = []
            quoted_words = []
            if coprocess or (linked in ('|', '|&') and not effects['shell_options']):
                # Coprocesses and default pipeline groups have their own arguments.
                kind = 'scope'
            elif linked or (blocks and blocks[-1][1] in ('conditional', 'loop')):
                kind = 'conditional-brace'
            else:
                kind = 'brace'
            linked = ''
            blocks.append(('}', kind, positionals))
            i += 1
            command_offset = i
            continue
        if (quote is None and not active and redirect is None and source.startswith('((', i)
                and all(part in COMMAND_PREFIXES for part in words)):
            end = substitution_end(source, i, arithmetic=True)
            if not probe:
                yield from expansion_commands(source[i + 2:end - 1], visible_positionals(),
                                              shell_options=effects['shell_options'])
            # Keep control keywords for the command-boundary tracking below.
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
            redirected = True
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
                pair = source[i:i + 2]
                separator = pair if pair in ('||', '&&', '|&') else c
                if words:
                    block_start = command_start(words, preserve_blocks=True)
                    first = len(words) - len(block_start)
                    head = block_start[0] if block_start and not quoted_words[first] else ''
                    if head in BLOCK_END:
                        open_block(head)
                    else:
                        subprocess_group = separator in ('|', '|&', '&')
                        close_block(head, subprocess_group, redirected)
                    command = command_start(words)
                    computed = bool(command and COMMAND_EXPANSION.search(command[0]))
                    dynamic_shell = computed or bool(command and command[0] in DYNAMIC_SHELL)
                    conditional = head in LOOP_HEADS or (blocks and blocks[-1][1] == 'conditional')
                    forked = (separator in ('|', '|&', '&')
                              or (linked in ('|', '|&') and not effects['shell_options']))
                    if dynamic_shell or (len(command) > 1 and command[0] in ('alias', 'enable')):
                        # These commands can change which positional builtins work.
                        builtin_changes = True
                        if probe:
                            effects['builtin_changes'] = True
                    if probe and command:
                        if dynamic_shell or command[0] == 'shopt':
                            effects['shell_options'] = True
                        if not forked and (dynamic_shell or command[0] in ('set', 'shift')):
                            for _, kind, offset in reversed(blocks):
                                if kind in ('scope', 'function'):
                                    break
                                if kind == 'loop':
                                    effects['loops'].add(offset)
                    if computed and not forked:
                        # A computed name may select a builtin such as shift.
                        positionals = positionals[:1]
                    elif not forked:
                        start = 1 if words[0] == 'do' and not quoted_words[0] else 0
                        direct_words = words[start:]
                        direct = builtin_operand(direct_words)
                        repeated = head in LOOP_HEADS or any(
                            kind in ('loop', 'function') for _, kind, _ in blocks
                        )
                        functions = effects['functions'] if repeated else defined_functions
                        shadowed = bool(direct_words and direct_words[0] in functions)
                        unavailable = builtin_changes or (repeated and effects['builtin_changes'])
                        reliable = not (conditional or linked or redirected or shadowed
                                        or unavailable or command != direct)
                        positionals = updated_positionals(command, positionals, reliable)
                    if not probe:
                        yield words
                depth = len(blocks)
                if separator == '&' and depth in list_positionals:
                    # Bash forks the whole AND-OR list, including earlier
                    # commands that ran before reaching this separator.
                    positionals = list_positionals.pop(depth)
                elif separator == ';' or (separator == '\n' and (words or not linked)):
                    list_positionals.pop(depth, None)
                if words or c in ';|&':
                    linked = separator if separator in ('||', '&&', '|', '|&') else ''
                if c == '(':
                    blocks.append((')', 'scope', positionals))
                    linked = ''
                elif c == ')':
                    close_block(')')
                words = []
                quoted_words = []
                redirect = None
                redirected = False
                if c == '\n' and pending:
                    i, bodies = read_heredocs(source, i + 1, pending)
                    if not probe:
                        for body, saved in zip(bodies, heredoc_positionals):
                            yield from expansion_commands(body, saved, heredoc=True,
                                                          shell_options=effects['shell_options'])
                    pending.clear()
                    heredoc_positionals.clear()
                    command_offset = i
                    continue
                i += len(separator) - 1
                command_offset = i + 1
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
    if words and not probe:
        yield words


def passes_port(words):
    # argparse accepts unique prefixes of --port (the only --p option).
    # Its default store action uses the last occurrence.
    port = None
    for i, word in enumerate(words):
        if word == '--':
            break
        option, joined, value = word.partition('=')
        if PORT_OPTION.fullmatch(option):
            port = value if joined else words[i + 1] if i + 1 < len(words) else None
    return port in (BAND, UNQUOTED_BAND)


class ObserverParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def builtin_operand(words):
    if not words or words[0] not in ('builtin', 'command'):
        return words
    start = 1
    if words[0] == 'command':
        while start < len(words) and re.fullmatch(r'-p+', words[start]):
            start += 1
    if words[start:start + 1] == ['--']:
        start += 1
    return words[start:]


def command_start(words, *, preserve_blocks=False, runtime=False):
    while words:
        prefix = words[0]
        if preserve_blocks and prefix in BLOCK_END:
            break
        if prefix == 'time' and words[1:2] == ['-p']:
            words = words[2:]
        elif prefix in ('builtin', 'command'):
            words = builtin_operand(words)
            if (runtime and prefix == 'builtin' and words
                    and words[0] not in ('builtin', 'command', 'exec')):
                return []
        elif (prefix in (*COMMAND_PREFIXES, 'exec', 'env')
              or re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', prefix)):
            words = words[1:]
        else:
            break
    return words


def runtime_calls(words):
    # Supported forms: a direct executable, Python's script operand (including
    # common interpreter flags), bash/sh -c, and the repository's observer and
    # hang-guard wrappers. Never inspect arbitrary arguments of echo/other tools
    # as commands. The observer uses binary/log then REMAINDER; the guard
    # requires its own -- after the deadline and artifact directory.
    words = command_start(words, runtime=True)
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
            for index, value in enumerate(positionals):
                if DYNAMIC_WORD.search(value):
                    # Expansion or splitting leaves the argument count unknown.
                    positionals = positionals[:1] if index else ['\x03']
                    break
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
            if "\0" in run:
                print(f"lint-ci-ports: {name}: job '{job}' contains a literal NUL in shell source", file=sys.stderr)
                failed = True
                continue
            for words in commands(run.translate(LITERAL_MARKERS)):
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
