# Vendored changed-coverage consumer

`changed-coverage` is a byte-identical copy of the superrepo tool
`tools/changed-coverage` at superrepo commit `50a1ef823`
(sha256 `f4f6b61ffac548f91cea92cbe96b623d5ddc1f86a19fa5bead97264011e546be`).

The file carries no header so that it stays byte-identical. Do not edit it
here: re-copy it from the superrepo and update `CONSUMER_SHA256` in
`ci/tests/test_coverage_consumer.py`. On a host that has the superrepo,
`test_vendored_consumer_matches_host_tool` fails when the copy drifts.

The `vendor/` path is excluded from linting by `LINT_EXCLUDE_RE` in
`ci/linter/lib.sh` and by the top-level exclude in `.pre-commit-config.yaml`.
