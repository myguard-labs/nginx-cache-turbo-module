#!/usr/bin/env python3
"""Fail CI when README.md's Prometheus metrics table drifts from the stats contract.

The README table ("| Metric | Type | Meaning |") is hand-written. 21 of the 52
families the endpoint exports were missing from it because nothing compared the
table with the stats contract; a metric added to the schema was documented only
if the author remembered to. Same defect class as lint-doc-preset-count.py:
documentation asserting a fact about the source with no mechanical link to it.

ci/tests/stats-contract.json is the authority (its `prometheus_families` list is
cross-checked against src/ngx_http_cache_turbo_stats_schema.h by
ci/tests/unit/test_stats_schema.py). The set exported on the Prometheus endpoint
is the union of `prometheus_families`, `vhost_registry.families`, and
`crawler.families`.

Three checks:

  1. SET -- every contract family has a README row (else "missing") and every
     README row is a contract family (else "extra").
  2. TYPE -- each row's Type cell equals the contract `type`.
  3. DUPLICATES -- a family appears in at most one row.

The table is located by its header row, never by line number. A README with no
such table is a failure, not a pass: a lint that finds nothing to compare must
not report green. Meaning text is not compared (prose), only the family set
and type.

Usage: ci/tools/lint-readme-metrics.py [repo-root]
Exit 0 + "OK" line when in sync; exit 1 naming every drift. No side effects.
"""

import json
import re
import sys
from pathlib import Path

HEADER = re.compile(r"^\|\s*Metric\s*\|\s*Type\s*\|\s*Meaning\s*\|\s*$")
DELIM = re.compile(r"^\|\s*:?-+:?\s*\|\s*:?-+:?\s*\|\s*:?-+:?\s*\|\s*$")
FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")


def contract_families(root):
    data = json.loads((root / "ci/tests/stats-contract.json").read_text())
    fams = {}
    for fam in (data["prometheus_families"] + data["vhost_registry"]["families"]
                + data["crawler"]["families"]):
        fams[fam["name"]] = fam["type"]
    return fams


def readme_rows(text):
    """Return (rows, found): rows is a list of (name, type) for every data row
    of the metrics table, whatever its first cell holds (backticks optional);
    found is False when no rendered metrics table (header plus GFM delimiter
    row) exists. Lines inside a fenced code block are literal text, not a
    table, and are ignored."""
    rows = []
    in_table = False
    found = False
    fence = None  # (char, length) of the open fence, or None
    pending = False  # header seen, GFM delimiter row not yet confirmed
    for line in text.splitlines():
        m = FENCE.match(line)
        if fence:
            # Close only on the opener's char, at least as long, nothing after.
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1] \
                    and not m.group(2).strip():
                fence = None
            continue
        if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
            fence = (m.group(1)[0], len(m.group(1)))
            in_table = pending = False
            continue
        if pending:
            # A rendered table needs the delimiter row right after the header.
            pending = False
            if DELIM.match(line):
                in_table = found = True
            continue
        if not in_table:
            if HEADER.match(line):
                pending = True
            continue
        if not line.startswith("|"):
            in_table = False
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        rows.append((cells[0].strip("`").strip(), cells[1] if len(cells) > 1 else ""))
    return rows, found


def check(root):
    errors = []
    fams = contract_families(root)
    rows, found = readme_rows((root / "README.md").read_text())
    if not found:
        return ["README.md: no '| Metric | Type | Meaning |' table found"], 0, len(fams)
    seen = {}
    for name, typ in rows:
        if name in seen:
            errors.append(f"README.md: duplicate metrics row `{name}`")
            continue
        seen[name] = typ
    for name in sorted(set(fams) - set(seen)):
        errors.append(f"README.md: missing metrics row `{name}` (in stats contract)")
    for name in sorted(set(seen) - set(fams)):
        errors.append(f"README.md: extra metrics row `{name}` (not in stats contract)")
    for name in sorted(set(seen) & set(fams)):
        if seen[name] != fams[name]:
            errors.append(
                f"README.md: `{name}` type is '{seen[name]}', contract says '{fams[name]}'"
            )
    return errors, len(seen), len(fams)


def main(argv):
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parents[2]
    errors, n_rows, n_fams = check(root)
    if errors:
        for e in errors:
            print(e)
        print(f"FAIL: {len(errors)} README metrics drift(s)")
        return 1
    print(f"OK: README metrics table matches the stats contract ({n_rows} rows, {n_fams} families)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
