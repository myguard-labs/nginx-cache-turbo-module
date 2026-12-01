#!/usr/bin/env python3
"""Check the descriptor budget's frozen schema, type widths and allocation path.

Bounds and bytes share one descriptor walk; there is no prose estimate or
hand-counted multiplier. Executable maxima, escaping and one-byte-short controls
live in ci/tests/unit/test_stats_schema.py and are run by the unit CI lane.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TABLE = "ngx_http_cache_turbo_stats_descriptors[] = {"


def descriptor_entries(schema):
    """Every top-level comma-separated initializer entry, braced or not.

    A macro row such as `EXTRA_ROW,` is returned as its own text, so the
    caller rejects it as unparsed instead of comparing only the braced rows.
    """
    start = schema.index(TABLE) + len(TABLE)
    entries, depth, begin, quoted, escaped = [], 0, start, False, False
    for index in range(start, len(schema)):
        char = schema[index]
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "({":
            depth += 1
        elif char in ")}":
            if depth == 0:
                if char == ")":
                    raise ValueError("unbalanced descriptor initializer")
                # C allows one trailing comma after the last entry.
                tail = schema[begin:index].strip()
                if tail:
                    entries.append(tail)
                return entries
            depth -= 1
        elif char == "," and depth == 0:
            entries.append(schema[begin:index].strip())
            begin = index + 1
    raise ValueError("unterminated descriptor initializer")


def main() -> int:
    schema = (ROOT / "src/ngx_http_cache_turbo_stats_schema.h").read_text()
    admin = (ROOT / "src/ngx_http_cache_turbo_admin.c").read_text()
    contract = json.loads((ROOT / "ci/tests/stats-contract.json").read_text())
    failures = []
    literal = r'"(?:[^"\\]|\\.)*"'
    strings = "(" + literal + r"(?:\s*" + literal + ")*)"
    pattern = (r'\{ ngx_string\(' + strings + r'\),\s*ngx_string\(' + strings
               + r'\),\s*ngx_string\(' + strings + r'\),\s*CT_STATS_(\w+),\s*'
               r'offsetof\(ngx_http_cache_turbo_stats_t, (\w+)\), (0|[1-9][0-9]*) \}')
    # One ordered pass binds the time-only row to its real table position.
    time_row = (r'\{ ngx_string\(("[a-z_]+")\), ngx_null_string, ngx_null_string,\s*'
                r'CT_STATS_TIME, 0, 0 \}')
    rows = []
    keys = []
    try:
        entries = descriptor_entries(schema)
    except ValueError as err:
        print(f"lint-admin-buffer-budget: {err}", file=sys.stderr)
        return 1
    matches = []
    for entry in entries:
        match = re.fullmatch(pattern + "|" + time_row, entry)
        if match is None:
            failures.append("unparsed descriptor entry: " + " ".join(entry.split())[:80])
        else:
            matches.append(match)
    try:
        for match in matches:
            if match[7] is not None:
                keys.append(json.loads(match[7]))
                continue
            row = tuple("".join(json.loads(token) for token in re.findall(literal, value))
                        for value in match.groups()[:3]) + match.groups()[3:6]
            rows.append(row)
            keys.append(row[0])
    except json.JSONDecodeError:
        print("lint-admin-buffer-budget: unsupported descriptor string escape", file=sys.stderr)
        return 1
    if keys != contract["json_keys"]:
        failures.append("JSON descriptor names/order/count differ from frozen contract")
    families = []
    for key, name, help_text, kind, member, _order in sorted(rows, key=lambda row: int(row[5])):
        if member != key:
            failures.append(f"{key}: snapshot member mismatch: {member}")
        allowed_kinds = ("STATE",) if key == "breaker_state" else ("COUNTER", "GAUGE")
        if kind not in allowed_kinds:
            failures.append(f"{key}: unrecognized descriptor type {kind}")
        families.append({"name": name, "help": help_text,
                         "type": "counter" if kind == "COUNTER" else "gauge"})
    if families != contract["prometheus_families"]:
        failures.append("Prometheus descriptors differ from frozen names/HELP/types/order")
    if sorted(int(row[5]) for row in rows) != list(range(len(rows))):
        failures.append("Prometheus descriptor order must be a dense unique permutation")
    # Bind the typed time-only descriptor and full-width measurement branches.
    required = (
        '{ ngx_string("lock_ttl"), ngx_null_string, ngx_null_string,\n      CT_STATS_TIME, 0, 0 }',
        'ngx_http_cache_turbo_stats_write(&w, NULL, NGX_TIME_T_LEN);',
        'ngx_http_cache_turbo_stats_write(&w, NULL, NGX_ATOMIC_T_LEN);',
        'ngx_http_cache_turbo_stats_write(&w, NULL, sizeof("half-open") - 1);',
        'len > w->capacity - w->len',
        'ngx_http_cache_turbo_stats_escape(&w, zone, 0);',
    )
    for text in required:
        if text not in schema:
            failures.append(f"missing schema bound invariant: {text}")
    reply = admin[admin.index("ngx_http_cache_turbo_admin_stats_reply("):
                  admin.index("/* Stats dispatch.")]
    # Measure into NULL (measure=1), allocate that bound, then render into the
    # real buffer (measure=0): the writer rejects a measuring call with a buffer.
    frame = r"ngx_http_cache_turbo_admin_stats_frame\(snapshot, zone, format, "
    for label, text in (
            ("measure into NULL", frame + r"1,\s*NULL, \(size_t\) -1, &capacity\)"),
            ("render into body.data", frame + r"0,\s*body\.data, capacity, &body\.len\)"),
            ("allocate the measured bound", r"ngx_pnalloc\(r->pool, capacity\)")):
        if re.search(text, reply) is None:
            failures.append(f"admin must measure, allocate and render the same bound: {label}")
    # Plain and every compound assignment (arithmetic, bitwise, shift);
    # comparisons such as <=, >=, == and != are reads.
    if re.search(r"capacity\s*(?:=(?!=)|(?:[-+*/%&|^]|<<|>>)=)|capacity\s*(?:--|\+\+)"
                 r"|(?:--|\+\+)\s*capacity\b", reply):
        failures.append("admin must not adjust the derived capacity")
    for failure in failures:
        print(f"lint-admin-buffer-budget: {failure}", file=sys.stderr)
    if failures:
        return 1
    print(f"lint-admin-buffer-budget: OK ({len(keys)} JSON / {len(rows)} Prometheus descriptors; derived bounds)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
