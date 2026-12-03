# Vendored changed-coverage consumer

`changed-coverage` is a byte-identical copy of the superrepo tool
`tools/changed-coverage` at superrepo commit `a78ea1f8b`
(sha256 `6210362f0aa6bb0d143d0c163f25509e58962086d5cd875c2c8877ffc1b61466`).

The file carries no header so that it stays byte-identical. Do not edit it
here: re-copy it from the superrepo and update `CONSUMER_SHA256` in
`ci/tests/test_coverage_consumer.py`. On a host that has the superrepo,
`test_vendored_consumer_matches_host_tool` fails when the copy drifts.

The `vendor/` path is excluded from linting by `LINT_EXCLUDE_RE` in
`ci/linter/lib.sh` and by the top-level exclude in `.pre-commit-config.yaml`.
