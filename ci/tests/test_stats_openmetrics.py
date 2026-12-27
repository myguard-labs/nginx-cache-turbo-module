"""Frozen exposition bytes plus an independent OpenMetrics 1.0 parser."""

import importlib
import importlib.util
import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def exposition_binary(tmp_path_factory):
    spec = importlib.util.spec_from_file_location(
        "stats_adapter_build", ROOT / "ci/tests/unit/test_stats_adapter.py"
    )
    adapter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(adapter)
    output = tmp_path_factory.mktemp("stats-exposition")
    adapter.run(output)
    return output / "test_stats_adapter"


def body(binary, mode):
    return subprocess.check_output([str(binary), mode + "-body"], text=True)


@pytest.mark.parametrize("mode", ["prometheus", "openmetrics"], ids=str)
def test_frozen_exposition_bytes(exposition_binary, mode):
    expected = (ROOT / "ci/tests/fixtures" / f"stats-{mode}.txt").read_text()
    assert body(exposition_binary, mode) == expected, f"{mode} frozen exposition changed"


# OpenMetrics 1.0 ABNF: HELP carries an escaped-string whose normal-char
# excludes LF, '"' and backslash; those appear only as \n, \" and \\.
HELP_ESCAPED_STRING = re.compile(r'(?:[^\n"\\]|\\[n"\\])*')


def test_openmetrics_help_is_escaped_string(exposition_binary):
    helps = [line.split(" ", 3)[3] for line in body(exposition_binary, "openmetrics").splitlines()
             if line.startswith("# HELP ")]
    assert len(helps) == 60
    bad = [h for h in helps if not HELP_ESCAPED_STRING.fullmatch(h)]
    assert not bad, f"OpenMetrics HELP is not an escaped-string: {bad}"
    # Prometheus 0.0.4 HELP escapes only backslash and LF: '"' stays raw.
    assert any('"*"' in line for line in body(exposition_binary, "prometheus").splitlines()
               if line.startswith("# HELP cache_turbo_refuse_vary_unsafe_total "))


def strict_parser():
    """Skip locally without prometheus_client; fail (never skip) under CI."""
    name = "prometheus_client.openmetrics.parser"
    if os.environ.get("GITHUB_ACTIONS") == "true":
        return importlib.import_module(name)
    return pytest.importorskip(name)


def test_openmetrics_strict_parser(exposition_binary):
    parser = strict_parser()
    families = list(parser.text_string_to_metric_families(body(exposition_binary, "openmetrics")))
    assert len(families) == 60
    by_name = {family.name: family for family in families}
    for name, sample_name in (
        ("cache_turbo_hits", "cache_turbo_hits_total"),
        ("cache_turbo_vhost_registry_drops", "cache_turbo_vhost_registry_drops_total"),
        ("cache_turbo_vhost_requests", "cache_turbo_vhost_requests_total"),
        ("cache_turbo_vhost_backend_errors", "cache_turbo_vhost_backend_errors_total"),
        ("cache_turbo_vhost_key_nodes_created", "cache_turbo_vhost_key_nodes_created_total"),
        ("cache_turbo_crawler_runs", "cache_turbo_crawler_runs_total"),
        ("cache_turbo_crawler_fetch_failures", "cache_turbo_crawler_fetch_failures_total"),
    ):
        assert by_name[name].type == "counter"
        assert {sample.name for sample in by_name[name].samples} == {sample_name}
    runs = by_name["cache_turbo_crawler_runs"].samples
    assert {frozenset(sample.labels.items()) for sample in runs} == {
        frozenset({"result": result}.items())
        for result in ("done", "cap", "sitemap_failed", "nomem", "aborted", "superseded")
    }
    duration = by_name["cache_turbo_crawler_last_duration_ms"]
    assert duration.type == "gauge"
    assert [sample.labels for sample in duration.samples] == [{}]
    # The historical metadata must fail this independent parser, proving it
    # discriminates the advertised OpenMetrics counter-family contract.
    with pytest.raises(ValueError, match="Clashing name"):
        list(parser.text_string_to_metric_families(body(exposition_binary, "prometheus") + "# EOF\n"))
