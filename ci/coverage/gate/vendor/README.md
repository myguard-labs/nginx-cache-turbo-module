# Vendored changed-coverage consumer

`changed-coverage` is a byte-identical copy of the superrepo tool
`tools/changed-coverage` at superrepo commit `99a1e26925c19515295441aceb5a0197828e817a`
(sha256 `f51418ecd2c65f037acb0f0cade0efacd669668c14c594facf12f4cf89758f1d`).

The file carries no header so that it stays byte-identical. Do not edit it
here: re-copy it from the superrepo and update `CONSUMER_SHA256` in
`ci/tests/test_coverage_consumer.py`. On a host that has the superrepo,
`test_vendored_consumer_matches_host_tool` fails when the copy drifts.

The `vendor/` path is excluded from linting by `LINT_EXCLUDE_RE` in
`ci/linter/lib.sh` and by the top-level exclude in `.pre-commit-config.yaml`.
