# fixture: member-with-schedule

A `workflow_call` member with a `schedule:` of its own. It would run beside CI Deep and
outside its verdict, so nobody notices when it is red. `cadence` must go red here.

Workflow: `.github/workflows/build-test.yml`.
