# Contributing

Thank you for contributing — genuinely. Small modules like this live or die
on people who show up with a patch, a bug report, or an awkward question.
You are welcome here.

That said: this document is not decoration. Every rule below exists because
someone (usually us) broke something in a way that took a weekend to clean
up. Read it once before your first PR and you will save us both a round
trip. Break the rules and CI will catch you anyway — the robots are
patient, but they do not negotiate.

If anything here is unclear, **ask**. Asking early is a sign you're doing it
right, not that you're slow. Open an issue, open a draft PR, or mail
**github@myguard.nl**. We answer, and we mentor — everyone who works on
this code started by not knowing nginx internals either.

## TL;DR checklist

- [ ] Local hook enabled once per clone (see **Before your first commit**).
- [ ] One feature or fix per PR — no stacked PRs, no drive-by refactors.
- [ ] Code follows nginx style and matches the code around it.
- [ ] Every new feature or bugfix ships a test in the same PR.
- [ ] README updated in the same PR if behaviour changed.
- [ ] All CI checks green. No skipping, no "it works on my machine".
- [ ] Commit messages: imperative subject, body explains *why*.
      No AI co-author trailers.
- [ ] A new or changed request park follows the park contract: a row in
      [ci/park-sites.tsv](ci/park-sites.tsv) (checked by
      `ci/linter/lint-park-contract.sh`), the handler swap (only for
      access/precontent parks), detach (unless the TSV detach column is `none`),
      the `CT_PARK_*` macros (`CT_PARK_ENTER` at the park, `CT_PARK_CHECK` in
      the completion path), the abort arms, and finalize before posted.

## Before your first commit

Two commands, once per clone. They install the linters CI runs and point git at
the tracked hook:

```sh
ci/linter/install-linters.sh          # apt → pipx → cpan → pinned upstream binaries
git config core.hooksPath .githooks   # NOT `pre-commit install` — see below
```

The hook lints **staged files only**, so a commit is never blocked by a finding
in a file it does not touch. Run the whole tree yourself with
`ci/linter/run-all.sh`. What each checker covers, and how to prove one still
bites, is in [ci/linter/README.md](ci/linter/README.md).

**Do not run `pre-commit install`.** It refuses while `core.hooksPath` is set,
and a `.git/hooks/pre-commit` shim written earlier is ignored once it is set:
`core.hooksPath` *replaces* `.git/hooks/` rather than adding to it. The shim is
not needed, because the tracked hook already invokes
`pre-commit run --hook-stage pre-commit` itself, so both gates fire.

### What the hook runs

Three steps, each tool exactly once:

1. `ci/linter/run-all.sh --staged` — every tool linter (flawfinder, cppcheck,
   semgrep, ast-grep, ruff, shellcheck, actionlint, the full ast-grep
   essentials pack, ...) over the staged files.
2. `pre-commit run` — hygiene fixers, merge-conflict, large-file,
   private-key and gitleaks hooks from `.pre-commit-config.yaml`. That file
   lists no tool `run-all.sh` owns; `ci/linter/selftest.sh` fails if one
   reappears.
3. `ci/tools/precommit-tests.sh --staged` — only the tests the reviewed map
   `ci/tools/precommit-test-map.tsv` names for the staged paths (never a whole
   suite; a docs-only commit selects none). Runtime tests need a build under
   `.build/`; without one the step prints a loud `SKIP`. A runtime `@area`
   group runs as up to 4 parallel `run_named.py` shards, each on its own
   64-port band from 20224 (`PRECOMMIT_TEST_SHARDS=1..8`,
   `PRECOMMIT_TEST_PORT`); every test still runs exactly once. A staged
   `src/*.c` or `src/*.h` change also runs the warning-baseline gate
   (`ci/tools/warning_baseline_gate.py`) against the build's
   `compile_commands.json`; without one it prints
   `SKIP warning-baseline: <reason>` (a failure under `require`), and a new
   warning always fails. `PRECOMMIT_BUILD_DIR` may be relative (it is made
   absolute once validated). The default port band is checked only when an
   `@area` group runs; an explicit `PRECOMMIT_TEST_PORT` or
   `PRECOMMIT_TEST_SHARDS` that leaves the safe range exits 2 even for a
   docs-only commit. A change under `src/`, `config` or
   `ci/prober-scenarios/` also runs the pull-request prober scenarios
   (`TESTKIT_SCENARIOS_PLAIN`) on the testkit build made by
   `ci/tools/testkit-stage.sh`. Only a plain stage
   (`nginx-<version>-testkit`, not an `-asan`, `-coverage` or `-valgrind` one)
   counts. It needs a `nginx-module-testkit` checkout beside the repo or in
   `TESTKIT_ROOT`, and `redis-server` and `redis-cli` on `PATH`. Without the
   build, the checkout or either tool it prints a loud `SKIP` (a failure under
   `require`); a build older than `src/*.c`, `src/*.h` or `config` fails.

Pre-commit wall budgets are advisory, one per `@area` group, in
`ci/tools/precommit-area-budgets.tsv` (area, budget_s, measured_s, date,
runner note). A budget is `ceil((measured warm wall + 7) * 1.2)`: the measured
test wall, about 7 seconds of hook overhead and 20% headroom. The area wall is
the whole `@area` row (test enumeration, fault gating, every shard and the log
replay), not the other rows or linters. When the wall is strictly greater than
the budget (equal is within budget) `precommit-tests.sh` prints one stderr
`WARN area <area> wall <s>s exceeds budget <n>s (source ...)` line; an area with
no row prints a note, a missing or malformed budget file a `WARN`. Neither a
budget nor its report changes the exit code or skips a test. An over-budget area
is never fixed by narrowing a mapping or dropping a test; re-measure instead:
load the pins with `source .github/versions.env` and build once with
`ci/tools/ci-build.sh nginx "$NGINX_VERSION" nginx` in a quiet container
(`eilandert/goldenimage:ci`, uid 1000, no CI run in progress), then run
`ci/tools/precommit-tests.sh --files <file mapped to the area>` twice (a run
under 2 seconds is not a measurement; a stale build now fails the hook), take
the larger `area <name> wall` line and update the row.
`PRECOMMIT_AREA_BUDGETS=<file>` selects another budget file.

The L2 HTTP/2 abort arms (`*_h2_*`, `*_http2`) and the `hostile_http2` matrix
need `--with-http_v2_module`, which `ci-build.sh`'s `nginx` mode clears. On such
a build `@area l2` and `@area hostile_http2` print one `*** SKIP *** (NOT RUN)
http2-only <test>` line per dropped test and exit 0; under
`PRECOMMIT_TESTS=require` the group fails. The set is a name rule in
`h2_only_names` (`run_all` has no such gate). Measure those two areas on an
HTTP/2 build, for example `ci/tools/ci-build.sh nginx "$NGINX_VERSION" debug`.
An empty `measured_s` or `date` field appears as `?` in the WARN line.

In `--staged` mode (the hook) the selected tests run against the working tree,
so when any test is selected and a tracked path differs between the index and
the working tree (an unstaged edit, or a path staged for deletion whose copy is
still on disk) the hook fails (exit 1) and lists up to 10 such paths: stage
the edits or set them aside. Untracked and ignored files (such as `.build`) do
not count; `--files` mode is unchanged; `PRECOMMIT_TESTS=off` is the only
opt-out.

Knobs: an existing build older than `src/*.c`, `src/*.h` or `config` fails the
hook in every mode but `off` (rebuild with `ci/tools/ci-build.sh`);
`PRECOMMIT_TESTS=require` turns a missing build or tool into a failure,
`PRECOMMIT_TESTS=off` skips step 3. `AST_GREP_ESSENTIALS=<dir>` points step 1 at
a checkout of `myguard-labs/ast-grep-essentials` (default
`/opt/myguard/labs/ast-grep-essentials`; a missing pack is exit 2, not a pass).
The pack blocks on severity `error` only; warnings and info are printed.

Bypass in an emergency with `git commit --no-verify`, and expect the Static job
(`static.yml`) to catch on the PR what you skipped locally — it runs the same `run-all.sh`.

## How CI works here

Every PR runs one workflow, `ci.yml`, which calls the rest. It is the single
`pull_request:` entry point — no member carries a `pull_request:` or `push:`
trigger of its own, so each runs exactly once per change rather than twice (once
on the PR and again on the merge commit, against an identical tree). There is
deliberately no `push:` trigger anywhere: the merge commit is the tree the PR
already tested.

A member may still keep its own *cadence*. `codeql.yml` and `ci-deep.yml` carry
a `schedule:`, which is independent of the PR lane and is why
`ci/linter/lint-ci-cadence.sh` allows `schedule:` while failing the build on a
member that grows a second PR-facing entry point.

The gates it calls, and the classes of bug they exist to catch:

- **Lint** (`static.yml`, Static job) — the same `ci/linter/run-all.sh` your commit hook
  runs, so a clone that never enabled the hook still cannot land a regression.
  The fastest feedback in the suite.
- **Build & Test** (`build-test.yml`) builds the module, runs native unit tests,
  and runs the runtime driver and preset suite. **Static** (`static.yml`) runs
  the selected 32-bit unit checks. **A/UBSan** (`asan.yml`) runs the sanitized
  nginx runtime checks.
  AddressSanitizer and UndefinedBehaviorSanitizer are compiler
  instrumentation that make memory bugs (use-after-free, buffer overflows,
  signed overflow) crash loudly at the exact line instead of corrupting
  memory silently. If ASan complains, the bug is real — fix it, don't
  suppress it.
- **Security scanners** (`static.yml`, Static job) — flawfinder, clang-tidy
  (tracked `cert-*`/`clang-analyzer-security.*` policy), the selected GCC
  `-fanalyzer` diagnostics gate, and semgrep over the module sources.
  CI Deep runs a separate advisory GCC analyzer job.
- **Fuzzing** (`static.yml` and `ci-deep.yml`) — affected PRs build the
  sanitizer-backed targets and check absent and empty Cookie headers. Scheduled
  and manual CI Deep runs own recorded replay and timed exploration.

Two other checks run outside the required PR workflow:

- **Valgrind** (`valgrind.yml`) — a short Memcheck soak, now
  `workflow_dispatch` only. ASan/UBSan already covers memory errors on the PR
  leg, and `ci-deep.yml` runs the full 600s Memcheck soak. Dispatch it by hand
  for a quick check on a suspect branch.
- **CodeQL** (`codeql.yml`) — semantic analysis over the module's own
  translation units, publishing to the repository's code-scanning alerts. It
  keeps its own monthly `schedule:` and is no longer called from `ci.yml`,
  where it overlapped the security-scanners job.

The expensive versions of these — hours-long fuzzing per target, a full
600s Memcheck soak, and the nginx/angie compatibility matrix — run monthly
and on manual dispatch in
`ci-deep.yml`, not on your PR. The badge row and the `## CI` table at the top
of the README list the full set, and `ci/linter/lint-docs-drift.sh` fails the
build if that table and `.github/workflows/` ever disagree.

Your PR merges when **all** checks are green. If a gate fails and you
believe the gate is wrong, say so in the PR — with evidence, not vibes.

### Dynamic and static coverage map

| Lens | Reachable surface and evidence | Deliberate limit |
|---|---|---|
| ASan + UBSan | nginx request/runtime suites plus extracted production units; regression fixtures and mutation controls prove the targeted paths execute | does not model cross-process shared-memory races |
| 32-bit unit run | the width-sensitive production TTL/SWR math, Cache-Control parser, Vary generation/encoding, and exact shipped TTL macro with 32-bit pointers, `size_t`, `long`, and `time_t`; catches width-only truncation and overflow | no 32-bit live nginx or crypto-linked integration leg |
| libFuzzer | affected PRs build registered targets and run sanitizer smoke | scheduled or manually dispatched CI Deep runs recorded replay and timed exploration |
| Memcheck | on-demand short soak and monthly 600-second deep soak | slower than sanitizers, so not duplicated on every PR |
| clang-tidy | every `src/*.c` through the real captured compile database; checks are pinned in `.clang-tidy` | module translation units only, not upstream nginx |
| GCC `-fanalyzer` | every `src/*.c` through the captured compile database; Static gates selected diagnostics against a tracked baseline | the separate CI Deep analyzer job is advisory |
| CodeQL | monthly/manual semantic scan of every module translation unit | not duplicated on the PR lane |
| TSan / Helgrind / DRD | not applicable to the principal shared-memory race model: nginx workers are separate processes using `ngx_shmtx`, while these tools model pthread-style in-process synchronization | concurrency invariants use focused multiprocess stress, mutation controls, and lock-seam checks instead |

Every active lens above has a reachable source surface. A new parser, source
file, or synchronization mechanism must either widen the matching row and its
tests or document why the tool cannot model it; a green tool with zero covered
translation units is a CI failure.

### Coverage base profile

The lost-coverage check compares each unchanged site's coverage in a base
profile with the candidate's (`ci/coverage/gate/sitemap.py`, then
`baseline.py`). The base profile must come from the same compiler, testkit,
flags and test selection as the candidate. A caller can use the coverage
helpers locally. CI Deep integration is still pending.
`ci/coverage/gate/baseprofile.py prepare` checks out the base commit in a
fresh worktree outside the candidate checkout, the coverage capture runs there
with the same toolchain and testkit checkout, and
`baseprofile.py check BASE_PLAN CANDIDATE_PLAN` exits non-zero unless both
capture plans match. It compares platform, compiler/linker/gcov/gcovr/dependency
tool hashes, compiler and gcovr versions, flags, testkit commit, test commands,
selected tests and merge recipe, and requires that the base profile was
captured at the commit the candidate names as its base. Each side's own
checkout path is the only text allowed to differ, and only for paths that stay
inside it (no `.`, `..` or empty segment after it). Any other path, such as
the testkit checkout, must be the same absolute path outside both checkouts. A
mismatch is an error, never a skipped comparison. The caller chooses the base
commit.

`ci/coverage/gate/lostcov.py` runs the lost-coverage comparison itself: it takes
the base and candidate gcovr JSON profiles plus their checkout roots, and exits
0 only when no unchanged site was lost (1 on a loss, 2 on unusable input or an
empty mapping).

A prior run's artifact was rejected as the base source. Deep has no run at an
arbitrary base commit, artifacts expire, runner image updates move the
compiler between runs (that would fail closed, but routinely), and trusting
another run's bytes needs separate run provenance.

Cost against the 125-minute CI Deep target: the current instrumented
build-and-suite step took 982 s (scheduled run 47519320963) and 985 s (manual
run 47338317924) in D-fuzz-a. One more such step would bring that job to
about 5871 s and 5875 s of job time. The last jobs in those runs ended at
7378 s (D-soak) and 7686 s (D-compat), so D-fuzz-a stays off the critical
path with roughly 1500 s to spare. A capture run disables ccache and records
every step, so its own time is not measured yet; the step that wires the base
build into Deep must measure it.

Before pushing a parser or fuzz-harness change, fuzz locally first:
`ci/fuzz/build.sh` builds every target registered in `ci/fuzz/targets.tsv`, so a stale
harness signature fails right there instead of in CI.

## Coding conventions

- **nginx style.** This is an nginx module: follow the
  [nginx style guide](https://nginx.org/en/docs/dev/development_guide.html#code_style)
  — 4-space indents, `ngx_` types (`ngx_int_t`, `ngx_str_t`, …), K&R-ish
  bracing as used by nginx core, `/* comments */`.
- **Match the surrounding code.** When in doubt, the file you are editing
  is the style guide. A patch that reads like the code around it is a
  patch we can review quickly.
- **Memory comes from pools.** Allocate from the request/config pool
  (`ngx_palloc`) unless you have a documented reason not to. If you
  `malloc`, you own the cleanup handler.
- **Handle every error path.** nginx runs for months; "can't happen"
  happens. Check return values, log with `ngx_log_error`, fail closed.
- **Comments explain *why*, not *what*.** A surprising nginx-internals
  fact, a footgun, a rejected alternative — write it down at the call
  site or in the README. No undocumented behaviour ships.

## Tests

Every function and every feature gets a test **in the same PR** that adds
it. Not a follow-up PR. Not "later". Same PR.

- New parser or handler → a unit or runtime test exercising it, including
  the ugly inputs (empty, oversized, malformed, truncated).
- Bug fix → a regression test that **fails before the fix and passes
  after**. That's the proof the test actually tests something.
- New input parser → a libFuzzer target in `ci/fuzz/`.

Where tests live varies slightly per module (unit suites, `t/*.t`
Test::Nginx files, runtime suites under `tools/`) — look at the existing
tests in this repo and put yours next to them. A PR that adds code without
a test will not be merged, and yes, we check.

### Parked requests need an abort test

Every `r->main->count++` park (`rg -n 'r->main->count\+\+' src/`) needs a test
that aborts the request while it is parked (client close, timeout, worker exit)
and proves the resume path neither leaks the count nor touches a freed request.
A new park without such an abort test fails review. The resume order itself
(finalize first, `ngx_http_run_posted_requests(c)` last, `c` hoisted before the
finalize) is enforced mechanically by `ci/linter/lint-resume-order.sh`.

### Running the runtime test suite

The end-to-end test suite (`ci/tools/test_runtime.py`) requires the module to be
built with the test-faults build flag. It will fail at nginx startup with
`unknown directive "cache_turbo_test_*"` if this flag is missing.

Build a test-enabled binary with:

```sh
ci/tools/ci-build.sh nginx 1.31.1 debug
```

This passes `-DNGX_HTTP_CACHE_TURBO_TEST_FAULTS=1` automatically. A production
build (without this flag) will reject the test directives emitted by the test
config builder and cannot run the suite.

`test_runtime.py --shard I/N` runs one of N groups of the suite; the groups are
balanced with the test times in `ci/tools/runtime-timings.tsv`. To refresh them,
save the log of a CI run with `--timings` and run
`python3 ci/tools/runtime_split.py update debug LOG` (`single` or `multi` for the
logs of the ASan jobs).

## Pull requests

- **One feature or issue per PR.** The title says what it does. If a PR
  grows a second concern, split it.
- **No stacked PRs.** Every PR branches from and targets the default
  branch independently. Stacks fall over the moment PR #1 gets review
  changes, and untangling them costs more than the stacking saved.
- **Open an issue first** for anything non-trivial; the PR references it
  (`Closes #N`).
- **Keep it reviewable in one sitting.** Small PRs merge fast; 2000-line
  PRs grow moss while we find an afternoon to do them justice.
- **Update the README in the same PR** when behaviour, directives, or
  defaults change. The README must never lag the default branch.
- **Update [the technical readme](docs/technical-readme.md) in the same PR**
  when behaviour, architecture, defaults or CI change.
- The default branch is protected by convention: changes land via PR with
  green CI, not direct push.

## Commits

- Imperative subject line ("add X", "fix Y"), ≤ 72 chars.
- Body explains *why* — the design choice made and what was rejected.
- No AI co-author trailers. None.

## Ask for help

Stuck on nginx internals? Not sure where a test belongs? Fuzzer output
looks like hieroglyphics? Ask. Open a draft PR with what you have and say
what you're unsure about — a draft PR full of questions is a perfectly
good contribution. We would much rather spend ten minutes pointing you in
the right direction than review a week of effort aimed at the wrong wall.

## Contact

Questions, security reports, or anything that doesn't fit an issue:
**github@myguard.nl**
