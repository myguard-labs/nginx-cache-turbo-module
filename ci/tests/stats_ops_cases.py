# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Emit deterministic promtool test rules for the operator examples."""

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = Path(__file__).with_name("fixtures") / "stats-prometheus.txt"
ZONE = '{zone="zone"}'
VHOST = '{zone="zone",vhost="example.test"}'
AT = "10m"
STEPS = 10
INCREMENTS = {
    "hits_total": 3,
    "misses_total": 9,
    "l2_hits_total": 6,
    "l2_misses_total": 12,
    "evictions_total": 6060,
    "vhost_registry_drops_total": 6,
    "zone_alloc_failures_total": 6,
    "refresh_failures_total": 12,
    "varidx_drops_total": 6,
    "tag_index_drops_total": 12,
    "tag_cap_drops_total": 18,
}
GAUGES = {
    "regen_cost_ms": 34,
    "autotuned_beta": 1700,
    "used_bytes": 60,
    "zone_reserved_bytes": 91,
    "zone_size_bytes": 100,
    "entries": 5,
    "bg_inflight": 8,
    "breaker_state": 1,
    "crawler_last_completed_timestamp_seconds": 1_700_000_000,
    "crawler_last_duration_ms": 432,
}
BACKEND_STEPS = {
    ("origin", "transport"): 6,
    ("origin", "http_5xx"): 12,
    ("redis", "connect"): 18,
    ("memcached", "timeout"): 24,
    ("redis", "backoff"): 30,
}
HEALTHY_STEPS = {"hits_total": 180, "misses_total": 60, "evictions_total": 6060}
BOUNDARY_STEPS = {"hits_total": 3, "misses_total": 9, "evictions_total": 6000}
BOUNDARY_GAUGES = {"zone_reserved_bytes": 90, "breaker_state": 2, "bg_inflight": 7}
ALERTS = {
    "VhostLowHitRatio": [(VHOST, "Low cache hit ratio for example.test in zone")],
    "VhostBackendErrors": [
        (
            f'{VHOST[:-1]},backend="{backend}",reason="{reason}"}}',
            f"{backend} {reason} for example.test in zone",
        )
        for backend, reason in [
            ("origin", "transport"), ("origin", "http_5xx"), ("redis", "connect"),
            ("memcached", "timeout"),
        ]
    ] + [
        (
            '{job="second",zone="zone",vhost="example.test",backend="origin",reason="transport"}',
            "origin transport for example.test in zone",
        )
    ],
    "ZoneHighReservation": [(ZONE, "High slab reservation in zone")],
    "ZoneAllocationFailures": [(ZONE, "Terminal slab allocations failed in zone")],
    "EvictionThrashing": [(ZONE, "High evictions and low L1 hit ratio in zone")],
    "RefreshFailures": [(ZONE, "Background refreshes failed in zone")],
    "BreakerOpen": [(ZONE, "Circuit breaker remains open in zone")],
    "DroppedIndexes": [(ZONE, "Cache index or tag drops in zone")],
    "BackgroundRefreshSaturated": [(ZONE, "Background refresh cap reached in zone")],
}


def input_series(series, first, step=0):
    return {"series": series, "values": f"{first}+{step}x{STEPS}"}


def labels(series):
    return dict(re.findall(r'(\w+)="([^"]*)"', series))


def vhost_inputs(series, value, name, boundary):
    tags = labels(series)
    if name == "vhost_requests_total":
        hit = tags["result"] == "hit"
        step = 30 if hit else 90
        second_step = 90 if hit else 30
        yield input_series(series.replace("example.test", "idle.test"), 0, step // 6)
        yield input_series(series[:-1] + ',job="second"}', 0, second_step)
        yield input_series(series, value, second_step if boundary else step)
    else:
        backend, reason = tags["backend"], tags["reason"]
        step = 0 if boundary and reason != "backoff" else BACKEND_STEPS.get((backend, reason), 0)
        if (backend, reason) == ("origin", "transport"):
            yield input_series(series[:-1] + ',job="second"}', 0, 0 if boundary else 18)
        yield input_series(series, value, step)


def fixture_inputs(boundary=False):
    """Keep the fixture names/labels and drive time with known, linear inputs."""
    for line in FIXTURE.read_text().splitlines():
        if not line.startswith("cache_turbo_"):
            continue
        series, value = line.rsplit(" ", 1)
        name = series.split("{")[0].removeprefix("cache_turbo_")
        if name in {"vhost_requests_total", "vhost_backend_errors_total"}:
            yield from vhost_inputs(series, int(value), name, boundary)
            continue
        step = (BOUNDARY_STEPS if boundary else INCREMENTS).get(name, 0)
        start = GAUGES.get(name, int(value))
        if boundary:
            start = BOUNDARY_GAUGES.get(name, start)
        if name in HEALTHY_STEPS:
            # High eviction alone must not page a zone with a healthy ratio.
            yield input_series(series.replace('zone="zone"', 'zone="healthy"'), start,
                               HEALTHY_STEPS[name])
        if name in {"hits_total", "misses_total", "l2_hits_total", "l2_misses_total"}:
            yield input_series(series.replace('zone="zone"', 'zone="quiet"'), start)
        if name in {"crawler_last_completed_timestamp_seconds", "crawler_last_duration_ms"}:
            yield input_series(series + '{instance="idle"}', 0)
            completed = start if name == "crawler_last_completed_timestamp_seconds" else 0
            yield input_series(series + '{instance="zero-ms"}', completed)
        yield input_series(series, start, step)


def alert_case(name, expected, eval_time=AT):
    return {
        "alertname": "CacheTurbo" + name,
        "eval_time": eval_time,
        "exp_alerts": [
            {"exp_labels": labels(series), "exp_annotations": {"summary": summary}}
            for series, summary in expected
        ],
    }


def query_case(expr, expected):
    return {
        "expr": expr,
        "eval_time": AT,
        "exp_samples": [{"labels": series, "value": value} for series, value in expected],
    }


def fixture_families():
    contract = json.loads((ROOT / "ci/tests/stats-contract.json").read_text())
    families = {f["name"]: {"zone"} for f in contract["prometheus_families"]}
    families.update({f["name"]: set(f["labels"]) for f in contract["vhost_registry"]["families"]})
    families.update({f["name"]: set(f["labels"]) for f in contract["crawler"]["families"]})
    fixture_names = {series["series"].split("{")[0] for series in fixture_inputs()}
    return {name: tags for name, tags in families.items() if name in fixture_names}


PROMQL_STRING = r""""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`]*`"""
METRIC_NAME = r"(?<![\w:])cache_turbo_\w+(?![\w:])"
PROMQL_LABEL_LIST = r"\b(?:by|without|on|ignoring|group_left|group_right)\s*\([\w\s,]*\)"


def without_promql_comments(expr):
    """Keep comment markers inside quoted PromQL strings."""
    tokens = rf"({PROMQL_STRING})|#[^\n]*"
    return re.sub(tokens, lambda match: match[1] or "", expr)


def selector_families(expr, families):
    # Strings and modifier labels cannot select a metric. Keep matcher offsets.
    unquoted = re.sub(PROMQL_STRING, lambda match: " " * len(match[0]), expr)
    vectors = re.sub(PROMQL_LABEL_LIST, lambda match: " " * len(match[0]), unquoted)
    selectors = list(re.finditer(rf"({METRIC_NAME})(?:\s*\{{([^}}]*)\}})?", vectors))
    if len(selectors) != len(re.findall(METRIC_NAME, vectors)) or not selectors:
        raise ValueError(f"missing series selector: {expr}")
    if vectors.count("{") != sum(selector[2] is not None for selector in selectors):
        raise ValueError(f"matcher block without named cache_turbo selector: {expr}")
    for selector in selectors:
        name = selector[1]
        matchers = expr[selector.start(2):selector.end(2)] if selector[2] is not None else ""
        labels = list(re.finditer(r"(?:^|,)\s*(\w+)\s*(!=|!~|=~|=)", selector[2] or ""))
        keys = {label[1] for label in labels}
        if name not in families or keys - families[name]:
            raise ValueError(f"undeclared dashboard family or label: {name} {{{matchers}}}")
        if "zone" in families[name] and not any(
            label.groups() == ("zone", "=~")
            and re.match(r'\s*"\$zone"\s*(?:,|$)', matchers[label.end():])
            for label in labels
        ):
            raise ValueError(f"missing dashboard zone filter: {expr}")
        yield name


def dashboard_values():
    return {
        "L1 hit ratio": [0.25],
        "L2 hit ratio": [1 / 3],
        "Vhost request ratio by result": [[
            (VHOST[:-1] + ',result="hit"}', 0.25), (VHOST[:-1] + ',result="miss"}', 0.75),
            ('{zone="zone",vhost="idle.test",result="hit"}', 0.25),
            ('{zone="zone",vhost="idle.test",result="miss"}', 0.75),
            ('{job="second",zone="zone",vhost="example.test",result="hit"}', 0.75),
            ('{job="second",zone="zone",vhost="example.test",result="miss"}', 0.25),
        ]],
        "Zone slab bytes": [[("cache_turbo_" + name + ZONE, GAUGES[name])]
                            for name in ("used_bytes", "zone_reserved_bytes", "zone_size_bytes")],
        "Origin transport errors and HTTP 5xx/s": [[
            (VHOST[:-1] + ',reason="transport"}', 0.1),
            (VHOST[:-1] + ',reason="http_5xx"}', 0.2),
            (VHOST[:-1] + ',job="second",reason="transport"}', 0.3),
        ]],
        "Breaker state": [[("cache_turbo_breaker_state" + ZONE, 1)]],
        "Background refreshes in flight": [[("cache_turbo_bg_inflight" + ZONE, 8)]],
        "Last crawl completion": [[
            ("{}", 1_700_000_000_000), ('{instance="idle"}', 0),
            ('{instance="zero-ms"}', 1_700_000_000_000),
        ]],
        "Last crawl duration": [[
            ("cache_turbo_crawler_last_duration_ms", 432),
            ('cache_turbo_crawler_last_duration_ms{instance="zero-ms"}', 0),
        ]],
    }


def target_cases(expr, title, samples):
    selected = expr.replace("$zone", "zone")
    yield query_case(f"count({selected}) > bool 0", [("{}", 1)])
    if "$zone" in expr:
        yield query_case(expr.replace("$zone", "absent"), [])
    if title in {"L1 hit ratio", "L2 hit ratio"}:
        quiet = expr.replace("$zone", "quiet")
        # The series exists, but its zero denominator yields NaN.
        yield query_case(f"({quiet}) == bool ({quiet})", [("{}", 0)])
    if samples is not None:
        yield query_case(selected, samples if isinstance(samples, list) else [("{}", samples)])


def dashboard_cases(dashboard):
    families = fixture_families()
    query = dashboard["templating"]["list"][0]["query"]
    variable = re.fullmatch(r"label_values\((cache_turbo_\w+), (\w+)\)", query)
    if not variable or variable[2] not in families.get(variable[1], set()):
        raise ValueError(f"undeclared dashboard variable: {query}")
    expected = dashboard_values()
    queries = []
    seen = set()
    for panel in dashboard["panels"]:
        values = expected.get(panel["title"])
        for index, target in enumerate(panel["targets"]):
            expr = without_promql_comments(target["expr"])
            seen.update(selector_families(expr, families))
            queries.extend(target_cases(expr, panel["title"], values[index] if values else None))
    required = {
        "vhost_requests_total", "vhost_backend_errors_total", "used_bytes",
        "zone_reserved_bytes", "zone_size_bytes", "entries", "zone_alloc_failures_total",
        "evictions_total", "refresh_failures_total", "breaker_state", "bg_inflight",
        "varidx_drops_total", "tag_index_drops_total", "tag_cap_drops_total",
        "crawler_runs_total", "crawler_pages_fetched_total", "crawler_pages_fresh_total",
        "crawler_fetch_failures_total", "crawler_items_dropped_cap_total",
        "crawler_items_dropped_doc_total", "crawler_last_completed_timestamp_seconds",
        "crawler_last_duration_ms",
    }
    if missing := {"cache_turbo_" + name for name in required} - seen:
        raise ValueError(f"missing dashboard coverage: {sorted(missing)}")
    return queries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", help="Path to alert rules as seen by promtool")
    parser.add_argument("--dashboard", type=Path, default=ROOT / "contrib/grafana-dashboard.json")
    args = parser.parse_args()
    dashboard = json.loads(args.dashboard.read_text())
    positive = [alert_case(name, expected) for name, expected in ALERTS.items()]
    pending = [alert_case(name, [], "5m") for name in ("VhostLowHitRatio", "EvictionThrashing")]
    boundary = [alert_case(name, []) for name in ALERTS]
    tests = [
        {"input_series": list(fixture_inputs()), "alert_rule_test": positive + pending,
         "promql_expr_test": dashboard_cases(dashboard)},
        {"input_series": list(fixture_inputs(boundary=True)), "alert_rule_test": boundary},
    ]
    print(json.dumps({"rule_files": [args.rules], "evaluation_interval": "1m",
                      "fuzzy_compare": True, "tests": tests}, indent=2))


if __name__ == "__main__":
    main()
