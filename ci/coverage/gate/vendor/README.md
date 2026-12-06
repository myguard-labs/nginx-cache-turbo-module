# Vendored changed-coverage consumer

`changed-coverage` is a byte-identical copy of the superrepo tool
`tools/changed-coverage` at superrepo commit `6da3126a5`
(sha256 `218410b0f08ead3baba40a08fd7ec41984aa5ab916faf8a5c7f5622ea0d79be6`).

The file carries no header so that it stays byte-identical. Do not edit it
here: re-copy it from the superrepo and update `CONSUMER_SHA256` in
`ci/tests/test_coverage_consumer.py`. On a host that has the superrepo,
`test_vendored_consumer_matches_host_tool` fails when the copy drifts.

The `vendor/` path is excluded from linting by `LINT_EXCLUDE_RE` in
`ci/linter/lib.sh` and by the top-level exclude in `.pre-commit-config.yaml`.
