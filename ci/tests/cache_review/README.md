# Cache review regression cases

These opt-in checks assert the desired behavior for the December 2026 review.
They fail on the original revision. Run the relevant cases with each fix
and promote the runtime cases into the corresponding standard test area.
The normal Python suite checks inventory only.

Use Python 3.11 or newer and a fresh dynamic nginx build in an isolated
container with loopback. Configure nginx with an absolute module path.
Set CT_BUILD to the configured nginx source directory, CT_NGINX to the
nginx executable and CT_MODULE to the corresponding module shared object.
From this directory, select a finding by its ID.

```sh
python3 -B -m unittest -v -k test_H1_ http_checks
python3 -B -m unittest -v -k test_C5_ source_checks
python3 -B -m unittest -v http_checks source_checks
# Combined command for the authorized backend test lane only
python3 -B -m unittest -v http_checks source_checks purge_checks
```

The HTTP cases start temporary nginx workers and a loopback origin.
The burst case checks response bodies and origin calls. Its timings
are diagnostic. Source checks look for specific implementation patterns
and wording. Review those guards when the implementation changes and
measure costs separately. The build check uses GNU make in dry-run mode.

The purge_checks module compiles purge_cases.c against the existing
digest-order shim and extracted production functions. L1 exercises the
no-tag backend with and without a local marker. L2 uses the standard
C unit cases for failed walk allocations and Redis launch after successful
deletes. These doubles do not prove cross-node behavior. Keep backend cases
in the authorized test lane.
