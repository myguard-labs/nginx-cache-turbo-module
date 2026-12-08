#!/usr/bin/env python3
"""Fail the required CI check unless selection and every lane verdict agree.

Input is toJSON(needs) on stdin. The changes and Static jobs must succeed;
other lanes must succeed if selected and skip only if explicitly unaffected.
"""

import argparse
import json
import sys

from ci_impact import FLAGS

REQUIRED = {"changes", "static"}
CONDITIONAL = {"asan": "asan", "build-test": "build", "lifetime": "lifetime",
               "stats-scrapers": "stats"}


def verdict(blob):
    """Return diagnostic lines for malformed data or inconsistent results."""
    if not isinstance(blob, dict) or blob.keys() != REQUIRED | CONDITIONAL.keys():
        return ["needs does not contain exactly the expected jobs"]
    if not all(isinstance(entry, dict) for entry in blob.values()):
        return ["needs contains a malformed job entry"]
    impact = blob["changes"].get("outputs")
    if not isinstance(impact, dict) or impact.keys() != FLAGS:
        return ["change detection did not provide all expected flags"]
    if any(value not in ("true", "false") for value in impact.values()):
        return ["change detection provided an invalid flag"]
    expected = dict.fromkeys(REQUIRED, "success")
    expected.update({job: "success" if impact[flag] == "true" else "skipped"
                     for job, flag in CONDITIONAL.items()})
    return [f"{name}: expected {expected[name]}, got {blob[name].get('result')!r}"
            for name in sorted(expected) if blob[name].get("result") != expected[name]]


def main():
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    try:
        failures = verdict(json.load(sys.stdin))
    except ValueError as exc:
        failures = [f"needs is not valid JSON: {exc}"]
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    if failures:
        return 1
    print("All expected CI lanes succeeded or were explicitly unaffected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
