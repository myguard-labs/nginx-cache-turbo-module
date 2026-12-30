# fixture: member-called-only

A `workflow_call` member without another trigger: `cadence` must stay green. Without
it, the red of `member-with-push` and `member-with-schedule` could come from the shape
of the fixture.

Workflow: `.github/workflows/build-test.yml`.
