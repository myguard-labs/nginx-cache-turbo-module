# CI

Two workflows start on their own, plus the weekly version bump. Everything else is
a `workflow_call` file that both of them use, so no job exists twice.

- **`ci.yml`, on a pull request:** quick checks of what the change touches, on nginx
  mainline. A documentation change runs only the linters.
- **`ci-deep.yml`, monthly and by hand:** everything slow, on every supported
  server. Run it on a branch before a release or a risky merge:
  `gh workflow run ci-deep.yml --ref BRANCH`, with `-f part=fuzz` for one part.

| Workflow | Pull request | CI Deep |
| --- | --- | --- |
| `lint.yml` | always: the `ci/linter/` checks, gitleaks, the checks of scripts and documentation (`ci/tools/lint-suite.sh`), the tests of the CI tooling and the negative controls of the analyzers | the same; gitleaks reads the whole history |
| `build-test.yml` | nginx mainline: unit tests with ASan and TSan, strict compile, the whole runtime suite in eight groups, backend outage log, presets | also nginx stable, Angie and the legacy nginx, and a compile for the old stable nginx |
| `security-scanners.yml` | cppcheck, flawfinder (4 and up), semgrep (WARNING and up), clang-tidy, `gcc -fanalyzer`, compiler warnings, hardened build, builds without zlib; all block | and `clang --analyze` |
| `asan.yml` | source changes: the `pr` list of the runtime suite under ASan and UBSan, with several workers | the whole suite in one piece, eight times with several workers and once in one process, and clients that go away during a lookup |
| `fuzzing.yml` | source changes: replay the seeds and past crashes | and an hour per target |
| `testkit.yml` | source changes: scenarios of nginx-module-testkit on a plain build | also with ASan, Valgrind and Angie |
| `valgrind.yml` | | 600 s of mixed traffic under Memcheck, with Redis and memcached |
| `codeql.yml` | | the security queries of CodeQL, and our own for the lifetime of a request |
| `stats-scrapers.yml` | changes of the captured statistics: pinned collectors read them ([ci/stats-scrapers.md](../ci/stats-scrapers.md)) | the same |
| in `ci-deep.yml` | | 32-bit unit tests, coverage report (never a gate), hit ratio benchmark |
| `bump.yml` | | weekly instead: opens a pull request with newer versions |

`ci/tools/ci-changes.sh` decides what a change touches; a path it does not know runs
everything. Require only the check `gate` in branch protection: it is red when a
selected job did not pass or did not run, and its name stays when jobs change.

A failure is a red run plus an uploaded artifact. A failed monthly run also goes to
Discord.

## Reading a red run

Open the log of `gate` first: it names each job with another result than expected.
Then open the first failing step of that job.

| Failure | Look at | Reproduce with |
| --- | --- | --- |
| Linters | the step "Run linters" | `ci/linter/run-all.sh` |
| Tooling tests | the failing test | `python3 -m pytest FILE`, `ci/tests/tools/run.sh` |
| Security scanners | artifact `security-reports` | the command of the step |
| Unit tests | the step log | `ci/tests/unit/run.sh` |
| Runtime suite | artifact `runtime-hang-capture-*` | `ci/tools/run_named.py` |
| ASan or UBSan | first report in the log of the group | `ci/tools/ci-build.sh` with `nginx VERSION asan` |
| Presets | output of `prove` | `prove -r ci/t/` |
| Fuzzing | artifact `fuzz-crashes-*` | `ci/fuzz/build.sh`, then the target with the file |
| Testkit | TAP output | `ci/tools/testkit-stage.sh`, `ci/tools/testkit-run.sh` |
| CodeQL | artifact `codeql-lifetime-sarif`, code scanning | the queries in `ci/codeql/` |

## Rules

- A `workflow_call` file has no other trigger, and `pull_request_target` is never used
  (`ci/linter/lint-ci-cadence.sh`, `ci/linter/lint-ci-runners.sh`).
- Each job that opens ports has its own range of ports, frees it and checks it first
  (`ci/linter/lint-ci-ports.sh`). Jobs of one repository can share a host.
- Every workflow is named in this file (`ci/linter/lint-docs-drift.sh`).
- A fixture that did not start fails the job. Tests that need it would skip, and the
  suite would stay green.
- GitHub runs the workflow files of the pull request itself. The approval setting for
  outside contributors is what protects the self-hosted runners, so read a change of
  `.github/` and `ci/` before you approve a run.
- Before a merge, check that the branch contains the current `main`: CI tested the
  merge with the `main` of that moment.

## The runtime suite

`ci/tools/test_runtime.py` starts a real nginx for each group of tests, with an
origin, Redis, memcached and clients that abort. CI cuts the ordered list of tests
into groups of about equal time with `ci/tools/runtime-timings.tsv`, and each group
has 64 ports. A receipt of every group must add up to the whole list, so a group that
did not run cannot pass. Refresh the times from the logs of a run:

```sh
python3 ci/tools/runtime_split.py update debug LOG   # or multi, single
```

`--outcome-dir DIR` records the result of each test in a new directory below `DIR`.
The driver prints the path and exits nonzero for `UNKNOWN` or `FAILURE`.

## Testkit scenarios

[nginx-module-testkit](https://github.com/myguard-labs/nginx-module-testkit) loads a
probe next to this module. The scenario `consumer-cache-turbo` compares two quiet
snapshots around one served request: the counters of the cycle pool and the open files
of worker and master must be the same. It first requires `X-Cache: HIT`, so a filter
that does nothing cannot pass. It says nothing about concurrency, and nothing about
memory that belongs to a connection or a cycle.

```sh
git clone https://github.com/myguard-labs/nginx-module-testkit ../nginx-module-testkit
ci/tools/testkit-stage.sh          # one build with both modules
ci/tools/testkit-run.sh            # the scenario
ci/tools/testkit-run.sh --expect-skip --version 1.30.4   # nothing was built: must skip
```

`testkit-stage.sh` finds `../nginx-module-testkit`; `--testkit DIR` or `$TESTKIT_ROOT`
names another place. It refuses a `.so` that is older than its sources. A skipped
scenario counts as passed in TAP, so CI checks both: a built tree must assert, and a
tree that does not exist must skip.

`--sanitizer` and `--valgrind` use trees of their own, so all three can exist at the
same time:

- **ASan and UBSan:** both scripts search the built files for the sanitizer runtime
  and refuse a tree without it. `detect_leaks` stays off here: nginx never frees its
  configuration pool, so `nginx -t` would fail before the first check. Do not use an
  LSan suppression file instead. `leak:ngx_create_pool` and `leak:main` both hide real
  leaks of the module.
- **Valgrind:** a debug build with `NGX_DEBUG_PALLOC=1` and without sanitizers, which
  do not work under Valgrind. The options are those of the testkit's own
  `valgrind-scenarios.sh`.

Scenarios that need knowledge of this module are in `ci/prober-scenarios/`, and
`testkit-run.sh` looks there first. `l2-cross-instance-fill` starts a second nginx with
an empty cache on the same Redis: it must serve an object that the first one cached,
without a visit to the origin.

## Traps

- **An ASan build has the module inside** (`--add-module`). A sanitizer runtime must be
  linked into the program; a plain nginx that loads an instrumented `.so` does not
  start, or checks nothing.
- **Leak detection stays on in `asan.yml`.** The module exempts the three allocations
  of nginx itself by pointer.
- **`TEST_NGINX_TIMEOUT: "20"`.** The default of about 2 s is too short on a busy
  runner. The suite then fails with many `client socket timed out` and no failed
  assertion.
- **Helgrind and TSan do not see races between processes.** The workers share memory
  between processes, so only the TSan unit tests and the scenario
  `shm-coherence-varidx` look at that.
- **No compiler cache and no cache of a build tree.** The first took longer than the
  build. The second could give a sanitizer job objects without instrumentation.
