"""Self-test for ci/tools/lint-readme-metrics.py.

Builds a minimal tree (README with a metrics table + stats contract) in a tmp
dir: the matching tree is green; a removed row, an extra row, a wrong type, a
duplicate row and a missing table are each red and name the offending family.
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

LINT = Path(__file__).resolve().parents[1] / "tools/lint-readme-metrics.py"

CONTRACT = {
    "prometheus_families": [
        {"name": "cache_turbo_hits_total", "help": "h", "type": "counter"},
        {"name": "cache_turbo_entries", "help": "e", "type": "gauge"},
    ],
    "vhost_registry": {
        "families": [
            {"name": "cache_turbo_vhost_requests_total", "help": "v",
             "type": "counter", "labels": ["zone"]},
        ]
    },
    "crawler": {
        "families": [
            {"name": "cache_turbo_crawler_last_duration_ms", "help": "c",
             "type": "gauge", "labels": []},
        ],
    },
}

ROWS = {
    "hits": "| `cache_turbo_hits_total` | counter | Hits. |",
    "entries": "| `cache_turbo_entries` | gauge | Entries. |",
    "vhost": "| `cache_turbo_vhost_requests_total` | counter | Vhost. |",
    "crawler": "| `cache_turbo_crawler_last_duration_ms` | gauge | Crawl. |",
}


def readme(rows, table=True):
    head = "# Demo\n\nSome prose mentioning `cache_turbo_zzz_total`.\n\n"
    if not table:
        return head
    return (head + "| Metric | Type | Meaning |\n| --- | --- | --- |\n"
            + "\n".join(rows) + "\n\nAfter the table.\n")


def run(tmp_path, text):
    (tmp_path / "ci/tests").mkdir(parents=True)
    (tmp_path / "ci/tests/stats-contract.json").write_text(json.dumps(CONTRACT))
    (tmp_path / "README.md").write_text(text)
    return subprocess.run([sys.executable, str(LINT), str(tmp_path)],
                          capture_output=True, text=True)


def test_in_sync_is_green(tmp_path):
    r = run(tmp_path, readme(ROWS.values()))
    assert r.returncode == 0, r.stdout
    assert "OK" in r.stdout


def test_removed_row_is_red(tmp_path):
    r = run(tmp_path, readme([ROWS["hits"], ROWS["vhost"], ROWS["crawler"]]))
    assert r.returncode == 1
    assert "missing metrics row `cache_turbo_entries`" in r.stdout


def test_missing_crawler_row_is_red(tmp_path):
    r = run(tmp_path, readme([value for key, value in ROWS.items() if key != "crawler"]))
    assert r.returncode == 1
    assert "missing metrics row `cache_turbo_crawler_last_duration_ms`" in r.stdout


def test_extra_row_is_red(tmp_path):
    extra = "| `cache_turbo_ghost_total` | counter | Ghost. |"
    r = run(tmp_path, readme(list(ROWS.values()) + [extra]))
    assert r.returncode == 1
    assert "extra metrics row `cache_turbo_ghost_total`" in r.stdout


def test_wrong_type_is_red(tmp_path):
    bad = "| `cache_turbo_entries` | counter | Entries. |"
    r = run(tmp_path, readme([ROWS["hits"], bad, ROWS["vhost"], ROWS["crawler"]]))
    assert r.returncode == 1
    assert "`cache_turbo_entries` type is 'counter', contract says 'gauge'" in r.stdout


def test_unbackticked_extra_row_is_red(tmp_path):
    extra = "| cache_turbo_ghost_total | counter | Ghost. |"
    r = run(tmp_path, readme(list(ROWS.values()) + [extra]))
    assert r.returncode == 1
    assert "extra metrics row `cache_turbo_ghost_total`" in r.stdout


def test_fenced_table_is_not_a_table(tmp_path):
    r = run(tmp_path, "```\n" + readme(ROWS.values()) + "```\n")
    assert r.returncode == 1
    assert "no '| Metric | Type | Meaning |' table" in r.stdout


def test_duplicate_row_is_red(tmp_path):
    r = run(tmp_path, readme(list(ROWS.values()) + [ROWS["hits"]]))
    assert r.returncode == 1
    assert "duplicate metrics row `cache_turbo_hits_total`" in r.stdout


def test_missing_table_is_red(tmp_path):
    r = run(tmp_path, readme([], table=False))
    assert r.returncode == 1
    assert "no '| Metric | Type | Meaning |' table" in r.stdout


def test_longer_opener_not_closed_by_shorter_fence(tmp_path):
    # A 3-backtick line inside a 4-backtick fence does not close it: the table
    # after it is still literal text.
    r = run(tmp_path, "````\n```\n" + readme(ROWS.values()) + "````\n")
    assert r.returncode == 1
    assert "no '| Metric | Type | Meaning |' table" in r.stdout


def test_tilde_fence_not_closed_by_backticks(tmp_path):
    r = run(tmp_path, "~~~\n```\n" + readme(ROWS.values()) + "~~~\n")
    assert r.returncode == 1
    assert "no '| Metric | Type | Meaning |' table" in r.stdout


def test_fence_closed_by_longer_same_char_then_table_is_found(tmp_path):
    text = "```\ncode\n`````\n" + readme(ROWS.values())
    r = run(tmp_path, text)
    assert r.returncode == 0, r.stdout


def test_missing_delimiter_row_is_red(tmp_path):
    text = readme(ROWS.values()).replace("| --- | --- | --- |\n", "")
    r = run(tmp_path, text)
    assert r.returncode == 1
    assert "no '| Metric | Type | Meaning |' table" in r.stdout


def test_aligned_delimiter_row_is_green(tmp_path):
    text = readme(ROWS.values()).replace("| --- | --- | --- |", "|:---|---:|:---:|")
    r = run(tmp_path, text)
    assert r.returncode == 0, r.stdout


def test_minimal_hyphen_delimiter_row_is_green(tmp_path):
    # GFM needs only one hyphen per delimiter cell.
    text = readme(ROWS.values()).replace("| --- | --- | --- |", "| - | - | - |")
    r = run(tmp_path, text)
    assert r.returncode == 0, r.stdout


def test_two_cell_delimiter_row_is_red(tmp_path):
    text = readme(ROWS.values()).replace("| --- | --- | --- |", "| --- | --- |")
    r = run(tmp_path, text)
    assert r.returncode == 1


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
