#!/usr/bin/env python3
"""Cut the runtime roster into groups that can run side by side.

A group is a contiguous slice of the roster, so its tests keep their order and
their neighbours. The cut positions come from recorded test times. Every root of
the roster is in exactly one slice, whatever the times say: a test without a
recorded time only makes the balance less exact.

Refresh the times from a job log that has the "TIMING test_x 1.234s" lines:
    python3 ci/tools/runtime_split.py update debug build-test.log
Show a cut:
    python3 ci/tools/runtime_split.py show debug 4
    python3 ci/tools/runtime_split.py show single 3 --roster pr
"""

import argparse
import math
import re
from pathlib import Path

PROFILES = ("debug", "single", "multi")
TIMES = Path(__file__).with_name("runtime-timings.tsv")
MAX_GROUPS = 16
PORT_BAND = 64  # ports of one group; ci/tools/lint-ci-ports.sh uses the same width
HEADER = ("# Seconds per runtime test, used only to balance the groups of test_runtime.py --shard.\n"
          "# Refresh: python3 ci/tools/runtime_split.py update PROFILE LOG\n")
TIMING = re.compile(r"(?:^|\s)TIMING (test_\w+) ([0-9.]+)s\s*$")


def parse_shard(text):
    """Read I/N, with 1 <= I <= N."""
    match = re.fullmatch(r"([0-9]{1,2})/([0-9]{1,2})", text)
    if not match or not 1 <= int(match[1]) <= int(match[2]) <= MAX_GROUPS:
        raise argparse.ArgumentTypeError(
            f"expected I/N with 1 <= I <= N <= {MAX_GROUPS}, got {text!r}")
    return int(match[1]), int(match[2])


def _read(path=TIMES):
    rows = {}
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        name, *cells = line.split("\t")
        if name in rows or len(cells) != len(PROFILES):
            raise ValueError(f"{path}:{number}: repeated test or wrong number of columns")
        row = {}
        for profile, cell in zip(PROFILES, cells, strict=True):
            if cell != "-":
                row[profile] = float(cell)
                if not math.isfinite(row[profile]) or row[profile] < 0:
                    raise ValueError(f"{path}:{number}: invalid time {cell!r}")
        rows[name] = row
    return rows


def read_times(profile, path=TIMES):
    """Seconds per test for one profile. Tests without a time are left out."""
    if profile not in PROFILES:
        raise ValueError(f"unknown timing profile {profile!r}")
    return {name: row[profile] for name, row in _read(path).items() if profile in row}


def split(roots, times, count):
    """Return count nonempty slices whose concatenation is exactly roots."""
    if len(roots) != len(set(roots)):
        raise ValueError("cannot split a roster with a repeated test")
    if not 1 <= count <= len(roots):
        raise ValueError(f"cannot split {len(roots)} tests into {count} groups")
    known = [times[name] for name in roots if name in times]
    default = sum(known) / len(known) if known else 1.0
    weights = [times.get(name, default) for name in roots]
    total = sum(weights)
    cuts, position, before = [0], 0, 0.0
    for group in range(1, count):
        # Cut before the test whose middle passes this group's share, but leave
        # at least one test for this group and for each group after it.
        first, last = cuts[-1] + 1, len(roots) - (count - group)
        while position < last and (
                position < first
                or before + weights[position] / 2 < total * group / count):
            before += weights[position]
            position += 1
        cuts.append(position)
    cuts.append(len(roots))
    return [roots[start:end] for start, end in zip(cuts, cuts[1:], strict=False)]


def _full_roster():
    import test_runtime

    config = {**test_runtime.REQUESTED, "full_roster": True}
    return test_runtime._expected_roots(Path(test_runtime.__file__).read_bytes(), config)


def update(profile, log, path=TIMES):
    """Take one profile's times from a log. Keep only tests that are in the roster."""
    roster = set(_full_roster())
    found = {}
    for line in Path(log).read_text(encoding="utf-8", errors="replace").splitlines():
        match = TIMING.search(line)
        if match and match[1] in roster:
            found[match[1]] = float(match[2])
    if not found:
        raise ValueError(f"no TIMING lines of roster tests in {log}")
    rows = _read(path) if Path(path).exists() else {}
    lines = []
    for name in sorted(roster):
        row = dict(rows.get(name, {}))
        if name in found:
            row[profile] = found[name]
        if row:
            lines.append("\t".join(
                [name, *(f"{row[key]:.2f}" if key in row else "-" for key in PROFILES)]))
    Path(path).write_text(HEADER + "\n".join(lines) + "\n", encoding="utf-8")
    return len(found)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("update", "show"))
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("value", help="the log to read, or the number of groups to show")
    parser.add_argument("--roster", choices=("full", "pr"), default="full",
                        help="roster tier to show (default: full)")
    args = parser.parse_args()
    if args.action == "update":
        if args.roster != "full":
            parser.error("--roster pr is only supported by show")
        print(f"{update(args.profile, args.value)} times recorded for {args.profile}")
        return 0
    from ci_asan_observation import _expected_roots_of, _roster

    times = read_times(args.profile)
    roots = _expected_roots_of(args.roster)
    print(f"ROSTER {args.roster} {_roster(roots)['sha256']}")
    print(f"{len(roots)} tests, {sum(name not in times for name in roots)} without a time")
    for index, group in enumerate(split(roots, times, int(args.value)), 1):
        seconds = sum(times.get(name, 0) for name in group)
        print(f"{index}: {len(group)} tests, {seconds:.0f}s, {group[0]} .. {group[-1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
