#!/usr/bin/env python3
"""Fail CI when README.md's CMS-preset claims drift from the C source.

README.md:572 said "it named 3 of the 29 presets that now exist" while
ngx_http_cache_turbo_backend_names[] held 34 distinct preset bits. The count had
rotted silently across several preset-adding PRs -- nothing in CI reads a doc
sentence, so a hand-written number in prose is only ever correct on the day it is
typed. Same defect class as the DOC-A/DOC-C rows: documentation asserting a fact
about the source with no mechanical link to it.

The array is the ONLY authority. It is the table the config parser walks, so a
name absent from it is a config error however the README spells it, and a bit
present in it is a shipped preset however the README counts.

Two checks, both derived from the array rather than from a second hardcoded list:

  1. COUNT -- every "<N> presets that now exist"-shaped claim in README.md must
     equal the number of DISTINCT preset bits, excluding the NONE sentinel.
     Distinct BITS, not rows: `mantis`/`mantisbt` are two spellings of one
     preset, and counting rows would inflate the number by the alias count.

  2. COVERAGE -- every accepted spelling in the array (excluding `none`) must
     appear somewhere in README.md as `backtick-quoted` text. This catches the
     other half of the drift: a preset added to the source and never documented
     at all, which no count check can see because the author updates the number
     from the source and the name list from nothing.

Deliberately NOT checked: that the directive-table list is in array order, or
that each name appears in a specific section. Both would fail on harmless
editorial reordering and train --no-verify, which costs more than the drift.

  3. NEEDLES -- the per-preset "| Check | Values |" table in docs/<spelling>.md
     is compared, as a set, with the needle arrays of the matching row in
     src/ngx_http_cache_turbo_presets.c. Checked rows: "URI prefixes" (uris),
     "Query args" (args), "Cookie substrings" / "Cookie header substrings"
     (cookies) and "Request headers" (headers). A needle documented but absent
     from the array, or in the array but missing from the table, fails.
     Inclusion rules, chosen so the check has no false positives:
       - docs/<stem>.md is checked only when <stem> is an accepted preset
         spelling in backend_names[] (so frameworks.md, react.md, preset-review.md
         and plugin docs are never touched; mantisbt.md maps via `mantisbt`).
       - only a cell made up SOLELY of `backtick-quoted` items separated by
         commas, or the single dash (documented as empty), is compared. A
         cell with any prose ("none", "see below", "(also catches ...)",
         brace-expansions) is skipped, because its needle set is not
         unambiguously stated.
       - a row that is absent from a doc table is skipped.
     NOT checked: needles mentioned in prose or code blocks, the cookie value
     predicate / key-cookie rows, needle order, and the table row order.

Usage: ci/tools/lint-doc-preset-count.py [repo-root]
Exit 0 + "OK" line on a clean run; exit 1 naming every drifted claim,
undocumented preset and drifted needle on a regression. No side effects.

Extend here: if a second doc surface grows a preset count (docs/README.md, the
published guide), add its path to DOC_PATHS -- the count regex is deliberately
shaped around the claim's wording, not around README.md specifically.
"""

import re
import sys
from pathlib import Path

SRC = Path("src/ngx_http_cache_turbo_conf.c")
PRESETS_SRC = Path("src/ngx_http_cache_turbo_presets.c")
DOCS_DIR = Path("docs")
# Table row label -> field of the preset row (cookies, uris, args, headers).
NEEDLE_ROWS = {
    "URI prefixes": "uris",
    "Query args": "args",
    "Cookie substrings": "cookies",
    "Cookie header substrings": "cookies",
    "Request headers": "headers",
}
DOC_PATHS = [Path("README.md")]

# The array's rows: { "name", NGX_HTTP_CACHE_TURBO_BACKEND_BIT, implies },
# possibly wrapped across lines between the `= {` and the closing `};`.
ARRAY_RE = re.compile(
    r"ngx_http_cache_turbo_backend_names\[\]\s*=\s*\{(.*?)\n\};", re.S
)
# The name charset is deliberately `[^"]+` rather than `[a-z0-9]+`: every preset
# spelled today is lowercase alphanumeric, but a future one with a `_` or `-`
# would not match a narrow class, and the failure is silent in the direction that
# matters -- the row vanishes from BOTH the count and the coverage arm, so the
# lint under-counts and never checks whether the new preset is documented.
ROW_RE = re.compile(r'\{\s*"([^"]+)"\s*,\s*(NGX_HTTP_CACHE_TURBO_BACKEND_[A-Z0-9_]+)')

# "3 of the 29 presets that now exist" -- capture the number, allow any prose
# between it and the trailing phrase so a rewording does not silently disable
# the check.
#
# Matched against the WHOLE file, not line by line: the claim is inside a
# blockquote and wraps mid-phrase ("...that now\n>   exist"), so a per-line scan
# finds nothing and reports the sentence as reworded. `\s` therefore has to
# tolerate the newline plus the "> " continuation marker.
COUNT_RE = re.compile(r"(\d+)[\s>]+presets[\s>]+that[\s>]+now[\s>]+exist")


PRESET_ROW_RE = re.compile(
    r"\{\s*(NGX_HTTP_CACHE_TURBO_BACKEND_[A-Z0-9_]+)\s*,\s*(\w+)\s*,\s*(\w+)"
    r"\s*,\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*\}"
)
CSTR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)


def parse_needles(root):
    """bit -> {"cookies": set, "uris": set, "args": set, "headers": set}."""
    text = COMMENT_RE.sub("", (root / PRESETS_SRC).read_text(encoding="utf-8"))
    arrays = {}
    for m in re.finditer(r"\b(ct_\w+)\[\]\s*=\s*\{(.*?)\};", text, re.S):
        arrays[m.group(1)] = {
            c.replace('\\"', '"').replace("\\\\", "\\")
            for c in CSTR_RE.findall(m.group(2))
        }
    out = {}
    # A preset row may carry NULL in any needle slot; every row must parse, or
    # that preset's doc table would be skipped silently.
    for m in PRESET_ROW_RE.finditer(text):
        bit, cookies, uris, args, _preds, _keys, headers = m.groups()
        sets = {}
        for field, arr in (("cookies", cookies), ("uris", uris),
                           ("args", args), ("headers", headers)):
            if arr == "NULL":
                sets[field] = set()
            elif arr in arrays:
                sets[field] = arrays[arr]
            else:
                sys.exit(f"{PRESETS_SRC}: array {arr} for {bit} not found")
        out[bit] = sets
    if not out:
        sys.exit(f"{PRESETS_SRC}: ngx_http_cache_turbo_presets[] parsed to zero rows")
    return out


def doc_needles(text):
    """field -> (label, set of needles), only for unambiguous table cells."""
    lines = text.split("\n")
    found = {}
    for i, line in enumerate(lines):
        if not line.startswith("| Check | Values |"):
            continue
        j = i + 2
        while j < len(lines) and lines[j].startswith("|"):
            cells = [c.strip() for c in lines[j].strip().strip("|").split(" | ")]
            j += 1
            if len(cells) != 2 or cells[0] not in NEEDLE_ROWS:
                continue
            val = cells[1]
            items = re.findall(r"`([^`]*)`", val)
            rest = re.sub(r"`[^`]*`", "", val)
            rest = re.sub(r"[,\s]", "", rest)
            if items and rest == "":
                found[NEEDLE_ROWS[cells[0]]] = (cells[0], set(items))
            elif not items and rest == "\u2014":
                found[NEEDLE_ROWS[cells[0]]] = (cells[0], set())
        if found:
            break
    return found


def check_needles(root, spelling_to_bit):
    errors = []
    checked = 0
    src = parse_needles(root)
    for bit in sorted(b for b in set(spelling_to_bit.values()) if not b.endswith("_NONE")):
        if bit not in src:
            errors.append(
                f"{PRESETS_SRC}: preset {bit} is in backend_names[] but its row "
                "did not parse (unexpected row shape); its docs would go unchecked"
            )
    for doc in sorted((root / DOCS_DIR).glob("*.md")):
        bit = spelling_to_bit.get(doc.stem)
        if bit is None or bit not in src:
            continue
        for field, (label, got) in doc_needles(doc.read_text(encoding="utf-8")).items():
            want = src[bit][field]
            checked += 1
            for n in sorted(got - want):
                errors.append(
                    f"{DOCS_DIR / doc.name}: {label} documents `{n}` which is not "
                    f"in the {field} array of {PRESETS_SRC}"
                )
            for n in sorted(want - got):
                errors.append(
                    f"{DOCS_DIR / doc.name}: {label} is missing `{n}` which is in "
                    f"the {field} array of {PRESETS_SRC}"
                )
    return errors, checked


def parse_presets(root):
    text = (root / SRC).read_text(encoding="utf-8")
    m = ARRAY_RE.search(text)
    if not m:
        sys.exit(
            f"{SRC}: ngx_http_cache_turbo_backend_names[] not found -- the lint "
            "cannot verify anything, so this is a hard failure, not a skip"
        )
    rows = ROW_RE.findall(m.group(1))
    if not rows:
        sys.exit(f"{SRC}: backend_names[] parsed to zero rows")
    names = [n for n, _ in rows if n != "none"]
    bits = {b for _, b in rows if not b.endswith("_NONE")}
    return names, bits, dict(rows)


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    names, bits, spelling_to_bit = parse_presets(root)
    expected = len(bits)
    errors = []

    for doc in DOC_PATHS:
        path = root / doc
        text = path.read_text(encoding="utf-8")

        claims = 0
        for m in COUNT_RE.finditer(text):
            claims += 1
            got = int(m.group(1))
            if got != expected:
                lineno = text.count("\n", 0, m.start()) + 1
                errors.append(
                    f"{doc}:{lineno}: claims {got} presets, "
                    f"backend_names[] has {expected} distinct bits"
                )
        if claims == 0:
            errors.append(
                f"{doc}: no '<N> presets that now exist' claim found -- either "
                "the sentence was reworded (update COUNT_RE) or the count check "
                "is silently doing nothing"
            )

        for name in names:
            if f"`{name}`" not in text:
                errors.append(
                    f"{doc}: preset `{name}` is accepted by backend_names[] but "
                    "is not documented"
                )

    needle_errors, needle_rows = check_needles(root, spelling_to_bit)
    errors.extend(needle_errors)
    if needle_rows == 0:
        errors.append(
            "docs/: no per-preset needle table row was compared -- the table "
            "shape changed or the needle check is silently doing nothing"
        )

    if errors:
        for e in errors:
            print(e, file=sys.stderr)
        return 1

    print(f"OK: {expected} presets, {len(names)} accepted spellings, all documented, "
          f"{needle_rows} doc needle rows match presets.c")
    return 0


if __name__ == "__main__":
    sys.exit(main())
