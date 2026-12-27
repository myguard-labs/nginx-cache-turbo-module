# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Every family in stats-contract.json must appear in all three captured fixtures.

The fixtures are written by capture_stats_fixtures.py from a running module
build. This test reads them without nginx and fails, naming the family, when a
contract family is missing from the Prometheus, OpenMetrics or JSON fixture,
when a fixture has no zone, vhost or backend labelled samples, when the three
formats disagree on a value, or when the provenance sidecar is incomplete.
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
from stats_crawler_cases import crawler_samples, crawler_values

FIXTURES = HERE / "fixtures" / "stats-capture"
CONTRACT = json.loads((HERE / "stats-contract.json").read_text())
# Prometheus family name suffix -> JSON key where the two differ.
RENAMED = {"regen_cost_ms": "cost_ms", "zone_alloc_failures": "alloc_failures"}
VHOST_FAMILIES = {f["name"] for f in CONTRACT["vhost_registry"]["families"]
                  if f["labels"] != ["zone"]}
# Zone-only registry families (labels == ["zone"]) are scalars in the JSON too.
SCALAR_FAMILIES = CONTRACT["prometheus_families"] + [
    f for f in CONTRACT["vhost_registry"]["families"] if f["labels"] == ["zone"]]
BREAKER = {"closed": 0, "open": 1, "half-open": 2}
CRAWLER_FAMILIES = CONTRACT["crawler"]["families"]
CRAWLER_NAMES = {family["name"] for family in CRAWLER_FAMILIES}
SAMPLE = re.compile(r'^(?P<name>cache_turbo_\w+)(?:\{(?P<labels>[^}]*)\})? (?P<value>\d+)$')
NAMES = ("prometheus.txt", "openmetrics.txt", "stats.json", "capture.json")


def json_key(name: str) -> str:
    key = name.removeprefix("cache_turbo_").removesuffix("_total")
    return RENAMED.get(key, key)


def samples(text: str) -> dict:
    """Return {(name, labels-text): int} for every sample line."""
    found = {}
    for line in text.splitlines():
        match = SAMPLE.match(line)
        if not match and line.startswith("cache_turbo_"):
            raise ValueError(f"unparsed sample line {line!r}")
        if match:
            key = (match["name"], match["labels"] or "")
            if key in found:
                raise ValueError(f"duplicate sample {key[0]}{{{key[1]}}}")
            found[key] = int(match["value"])
    return found


def bool_paths(node: object, path: str = "") -> list[str]:
    """Paths of JSON booleans: True == 1 would pass every numeric comparison."""
    if isinstance(node, bool):
        return [path or "<root>"]
    if isinstance(node, dict):
        return [p for k, v in node.items() for p in bool_paths(v, f"{path}.{k}" if path else k)]
    if isinstance(node, list):
        return [p for i, v in enumerate(node) for p in bool_paths(v, f"{path}[{i}]")]
    return []


def json_problems(values: dict) -> list[str]:
    problems: list[str] = [f"stats.json: boolean value at {p}" for p in bool_paths(values)]
    registry = CONTRACT["vhost_registry"]
    for key in CONTRACT["json_keys"] + registry["json_keys"]:
        if key not in values:
            problems.append(f"stats.json: missing contract key {key}")
    if values.get("crawler") != crawler_values(CONTRACT):
        problems.append("stats.json: crawler fields/results must be present and zero without a crawler")
    for family in CONTRACT["prometheus_families"]:
        if json_key(family["name"]) not in values:
            problems.append(f"stats.json: family {family['name']} has no key {json_key(family['name'])}")
    slots = values.get("vhosts", [])
    if not slots:
        problems.append("stats.json: no vhost samples")
    for slot in slots:
        if not slot.get("vhost"):
            problems.append("stats.json: vhost slot without a vhost label")
        if not slot.get("requests"):
            problems.append("stats.json: vhost slot without requests")
        for backend, reasons in registry["backend_errors"].items():
            if list(slot.get("backend_errors", {}).get(backend, {})) != reasons:
                problems.append(f"stats.json: backend {backend} reasons missing")
    # The capture drove real traffic: counters that stay zero mean nothing ran.
    for key in ("hits", "misses", "stores", "entries", "origin_failures"):
        if not values.get(key):
            problems.append(f"stats.json: {key} is zero, capture did not exercise it")
    for slot in slots:
        origin = slot.get("backend_errors", {}).get("origin", {})
        for reason in ("transport", "http_5xx"):
            if origin.get(reason) != 1:
                problems.append(f"stats.json: vhost {slot.get('vhost')} origin {reason} "
                                f"is {origin.get(reason)}, capture drives exactly one")
    if slots and not any(v for s in slots for v in s.get("requests", {}).values()):
        problems.append("stats.json: vhost requests all zero")
    names = [s.get("vhost") for s in slots]
    if len(names) != len(set(names)):
        problems.append(f"stats.json: duplicate vhost slots {names}")
    for slot in slots:
        if slot.get("requests") != {"hit": 2, "miss": 4}:
            problems.append(f"stats.json: vhost {slot.get('vhost')} requests "
                            f"{slot.get('requests')}, capture drives hit 2 and miss 4")
    return problems


def structure_problems(fixture: str, text: str) -> list[str]:
    problems: list[str] = []
    openmetrics = fixture.endswith("openmetrics.txt")
    found = samples(text)
    families = [(f["name"], f["type"]) for f in CONTRACT["prometheus_families"]]
    families += [(f["name"], f["type"]) for f in CONTRACT["vhost_registry"]["families"]]
    families += [(f["name"], f["type"]) for f in CRAWLER_FAMILIES]
    lines = text.splitlines()
    for name, kind in families:
        if not any(key[0] == name for key in found):
            problems.append(f"{fixture}: missing family {name}")
        family = name.removesuffix("_total") if openmetrics else name
        if f"# TYPE {family} " not in text or f"# HELP {family} " not in text:
            problems.append(f"{fixture}: missing HELP/TYPE for {name}")
        elif f"# TYPE {family} {kind}" not in lines:
            problems.append(f"{fixture}: {name} not declared as {kind}")
    for key in found:
        if key[0] not in CRAWLER_NAMES and 'zone="' not in key[1]:
            problems.append(f"{fixture}: sample without zone label: {key[0]}")
    if not any('vhost="' in k[1] for k in found):
        problems.append(f"{fixture}: no vhost-labelled samples")
    if not any('backend="' in k[1] and 'vhost="' in k[1] for k in found):
        problems.append(f"{fixture}: no backend-labelled samples")
    if openmetrics and not text.endswith("# EOF\n"):
        problems.append(f"{fixture}: missing # EOF")
    return problems


def agreement_problems(fixture: str, found: dict, values: dict) -> list[str]:
    """Values must equal the JSON capture of the same moment."""
    problems: list[str] = []
    for family in SCALAR_FAMILIES:
        name, key = family["name"], json_key(family["name"])
        if key not in values:
            continue
        want = BREAKER[values[key]] if key == "breaker_state" else values[key]
        got = {k[1]: v for k, v in found.items() if k[0] == name}
        if got != {'zone="zone"': want}:
            problems.append(f"{fixture}: {name} {got} != json {want} for zone")
    expected = {}
    for slot in values.get("vhosts", []):
        tag = f'zone="zone",vhost="{slot["vhost"]}"'
        for result, value in slot.get("requests", {}).items():
            expected[("cache_turbo_vhost_requests_total", f'{tag},result="{result}"')] = value
        for backend, reasons in slot.get("backend_errors", {}).items():
            for reason, value in reasons.items():
                expected[("cache_turbo_vhost_backend_errors_total",
                          f'{tag},backend="{backend}",reason="{reason}"')] = value
        if "key_nodes_created" in slot:
            expected[("cache_turbo_vhost_key_nodes_created_total", tag)] = \
                slot["key_nodes_created"]
    actual = {k: v for k, v in found.items() if k[0] in VHOST_FAMILIES}
    for key in sorted(expected.keys() | actual.keys()):
        if expected.get(key) != actual.get(key):
            problems.append(f"{fixture}: {key[0]}{{{key[1]}}} text {actual.get(key)} "
                            f"!= json {expected.get(key)}")
    crawler = values.get("crawler")
    if crawler == crawler_values(CONTRACT):
        for family in CRAWLER_FAMILIES:
            want = crawler_samples(family, crawler)
            actual = {key: value for key, value in found.items() if key[0] == family["name"]}
            if want != actual:
                problems.append(f"{fixture}: {family['name']} {actual} != json {want}")
    return problems


def exercised_vhost() -> str:
    """The vhost the capture script configures and drives traffic through."""
    return load_capture().VHOST


def check(directory: Path) -> list[str]:
    """Return one problem string per violated expectation (empty when sound)."""
    values = json.loads((directory / "stats.json").read_text())
    problems = json_problems(values)
    # Consistent renaming across formats still agrees with itself; only the
    # exercised vhost is the correct label.
    for slot in values.get("vhosts", []):
        if slot.get("vhost") != exercised_vhost():
            problems.append(f"stats.json: vhost label {slot.get('vhost')!r} is not "
                            f"the exercised vhost {exercised_vhost()!r}")
    for fixture in ("prometheus.txt", "openmetrics.txt"):
        text = (directory / fixture).read_text()
        problems += structure_problems(fixture, text)
        problems += agreement_problems(fixture, samples(text), values)
    prov = json.loads((directory / "capture.json").read_text())
    for field in ("command", "module_commit", "nginx", "traffic", "normalized",
                  "zone", "vhost", "formats"):
        if not prov.get(field):
            problems.append(f"capture.json: missing {field}")
    fixtures = {"prometheus.txt", "openmetrics.txt", "stats.json"}
    formats = prov.get("formats")
    if formats and (not isinstance(formats, dict) or set(formats) != fixtures):
        shown = sorted(formats) if isinstance(formats, dict) else formats
        problems.append(f"capture.json: formats maps {shown!r}, "
                        f"expected a map over {sorted(fixtures)}")
    if not re.fullmatch(r"[0-9a-f]{40}", prov.get("module_commit", "")):
        problems.append("capture.json: module_commit is not a full commit id")
    return problems


def test_committed_fixtures_cover_contract():
    assert check(FIXTURES) == []


@pytest.fixture
def copy(tmp_path):
    for name in NAMES:
        shutil.copy(FIXTURES / name, tmp_path / name)
    return tmp_path


@pytest.mark.parametrize("fixture", ("prometheus.txt", "openmetrics.txt"))
@pytest.mark.parametrize("family", ("cache_turbo_hits_total", "cache_turbo_regen_cost_ms",
                                    "cache_turbo_vhost_backend_errors_total"))
def test_missing_text_family_is_named(copy, fixture, family):
    text = (copy / fixture).read_text()
    kept = [ln for ln in text.splitlines(keepends=True)
            if not ln.startswith((family + "{", family + " "))]
    assert len(kept) < len(text.splitlines())
    (copy / fixture).write_text("".join(kept))
    assert any(family in p and fixture in p for p in check(copy))


def test_missing_json_key_is_named(copy):
    values = json.loads((copy / "stats.json").read_text())
    del values["l2_neg_skips"]
    (copy / "stats.json").write_text(json.dumps(values))
    assert any("l2_neg_skips" in p for p in check(copy))


@pytest.mark.parametrize("label", ('vhost="', 'backend="'))
def test_missing_label_class_fails(copy, label):
    for fixture in ("prometheus.txt", "openmetrics.txt"):
        text = (copy / fixture).read_text()
        kept = [ln for ln in text.splitlines(keepends=True) if ln.startswith("#") or label not in ln]
        (copy / fixture).write_text("".join(kept))
    assert any(label.split("=")[0] in p and "labelled" in p for p in check(copy))


def test_empty_vhosts_json_fails(copy):
    values = json.loads((copy / "stats.json").read_text())
    values["vhosts"] = []
    (copy / "stats.json").write_text(json.dumps(values))
    assert any("no vhost samples" in p for p in check(copy))


def test_format_disagreement_fails(copy):
    text = (copy / "prometheus.txt").read_text()
    text = text.replace('cache_turbo_hits_total{zone="zone"} 2', 'cache_turbo_hits_total{zone="zone"} 9')
    (copy / "prometheus.txt").write_text(text)
    assert any("cache_turbo_hits_total" in p for p in check(copy))


def test_zone_only_registry_family_disagreement_fails(copy):
    path = copy / "prometheus.txt"
    line = 'cache_turbo_vhost_registry_drops_total{zone="zone"} 0'
    text = path.read_text()
    assert line in text
    path.write_text(text.replace(line, line[:-1] + "9"))
    problems = check(copy)
    assert any("cache_turbo_vhost_registry_drops_total" in p and "prometheus" in p
               for p in problems)


def test_every_zone_only_registry_family_is_compared():
    zone_only = {f["name"] for f in CONTRACT["vhost_registry"]["families"]
                 if f["labels"] == ["zone"]}
    assert zone_only
    assert zone_only <= {f["name"] for f in SCALAR_FAMILIES}
    values = json.loads((FIXTURES / "stats.json").read_text())
    assert all(json_key(name) in values for name in zone_only)


class FakeNginx:
    def __init__(self, stubborn):
        self.stubborn, self.calls = stubborn, []

    def terminate(self):
        self.calls.append("terminate")

    def kill(self):
        self.calls.append("kill")

    def wait(self, timeout):
        self.calls.append("wait")
        if self.stubborn and "kill" not in self.calls:
            raise subprocess.TimeoutExpired("nginx", timeout)


class FakeOrigin:
    stopped = False

    def stop(self):
        self.stopped = True


def load_capture():
    sys.path.insert(0, str(HERE))
    try:
        import capture_stats_fixtures
    finally:
        sys.path.remove(str(HERE))
    return capture_stats_fixtures


def test_stubborn_nginx_is_killed_and_origin_stopped():
    process, origin = FakeNginx(stubborn=True), FakeOrigin()
    load_capture().stop_nginx(process, origin)
    assert process.calls == ["terminate", "wait", "kill", "wait"]
    assert origin.stopped


def test_polite_nginx_is_not_killed():
    process, origin = FakeNginx(stubborn=False), FakeOrigin()
    load_capture().stop_nginx(process, origin)
    assert process.calls == ["terminate", "wait"]
    assert origin.stopped


def test_origin_stops_even_if_kill_reap_fails():
    class Hopeless(FakeNginx):
        def wait(self, timeout):
            raise subprocess.TimeoutExpired("nginx", timeout)

    origin = FakeOrigin()
    with pytest.raises(subprocess.TimeoutExpired):
        load_capture().stop_nginx(Hopeless(stubborn=True), origin)
    assert origin.stopped


def test_duplicate_sample_is_rejected(copy):
    path = copy / "prometheus.txt"
    text = path.read_text()
    line = 'cache_turbo_hits_total{zone="zone"} 2\n'
    assert line in text
    path.write_text(text.replace(line, line.replace(" 2", " 9") + line))
    with pytest.raises(ValueError, match="duplicate sample cache_turbo_hits_total"):
        check(copy)


def test_extra_vhost_sample_is_rejected(copy):
    path = copy / "prometheus.txt"
    path.write_text(path.read_text() +
                    'cache_turbo_vhost_requests_total{zone="zone",vhost="ghost.test",result="hit"} 1\n')
    assert any("ghost.test" in p for p in check(copy))


def test_wrong_zone_label_is_rejected(copy):
    path = copy / "openmetrics.txt"
    text = path.read_text()
    line = 'cache_turbo_hits_total{zone="zone"} 2'
    assert line in text
    path.write_text(text.replace(line, line.replace('"zone"', '"other"')))
    assert any("cache_turbo_hits_total" in p for p in check(copy))


def test_decimal_duplicate_is_rejected(copy):
    path = copy / "prometheus.txt"
    path.write_text(path.read_text() + 'cache_turbo_hits_total{zone="zone"} 9.0\n')
    with pytest.raises(ValueError, match="unparsed sample line"):
        check(copy)


def test_zero_origin_error_is_rejected(copy):
    values = json.loads((copy / "stats.json").read_text())
    values["vhosts"][0]["backend_errors"]["origin"]["transport"] = 0
    (copy / "stats.json").write_text(json.dumps(values))
    assert any("origin transport" in p for p in check(copy))


def test_incomplete_provenance_fails(copy):
    prov = json.loads((copy / "capture.json").read_text())
    prov["module_commit"] = "abc"
    (copy / "capture.json").write_text(json.dumps(prov))
    assert any("module_commit" in p for p in check(copy))


@pytest.mark.parametrize("fixture", ("prometheus.txt", "openmetrics.txt"))
def test_wrong_metric_type_is_named(copy, fixture):
    name = "cache_turbo_hits" if fixture == "openmetrics.txt" else "cache_turbo_hits_total"
    text = (copy / fixture).read_text()
    old = f"# TYPE {name} counter\n"
    assert old in text
    (copy / fixture).write_text(text.replace(old, f"# TYPE {name} gauge\n"))
    assert any("cache_turbo_hits_total" in p and "counter" in p for p in check(copy))


def test_json_boolean_counter_fails(copy):
    values = json.loads((copy / "stats.json").read_text())
    values["vhosts"][0]["backend_errors"]["origin"]["transport"] = True
    (copy / "stats.json").write_text(json.dumps(values))
    assert any("boolean" in p and "transport" in p for p in check(copy))


def test_missing_vhost_hit_fails(copy):
    values = json.loads((copy / "stats.json").read_text())
    del values["vhosts"][0]["requests"]["hit"]
    (copy / "stats.json").write_text(json.dumps(values))
    assert any("hit 2" in p for p in check(copy))


def test_duplicate_vhost_slot_fails(copy):
    values = json.loads((copy / "stats.json").read_text())
    values["vhosts"].append(json.loads(json.dumps(values["vhosts"][0])))
    (copy / "stats.json").write_text(json.dumps(values))
    assert any("duplicate vhost" in p for p in check(copy))


def test_renamed_vhost_is_rejected(copy):
    for name in ("prometheus.txt", "openmetrics.txt", "stats.json"):
        path = copy / name
        path.write_text(path.read_text().replace("example.test", "renamed.test"))
    assert any("renamed.test" in p and "exercised vhost" in p for p in check(copy))


def test_exercised_vhost_is_the_capture_script_vhost():
    assert exercised_vhost() == "example.test"
    assert {s["vhost"] for s in json.loads((FIXTURES / "stats.json").read_text())["vhosts"]} \
        == {exercised_vhost()}


@pytest.mark.parametrize("field", ("zone", "vhost", "formats"))
def test_missing_provenance_field_is_named(copy, field):
    prov = json.loads((copy / "capture.json").read_text())
    del prov[field]
    (copy / "capture.json").write_text(json.dumps(prov))
    assert f"capture.json: missing {field}" in check(copy)


def test_provenance_format_map_must_cover_every_fixture(copy):
    prov = json.loads((copy / "capture.json").read_text())
    del prov["formats"]["stats.json"]
    (copy / "capture.json").write_text(json.dumps(prov))
    assert any("capture.json: formats maps" in p for p in check(copy))


def test_stale_logs_are_cleared_before_a_reused_run(tmp_path, monkeypatch):
    capture = load_capture()

    class Stop(Exception):
        pass

    class StopAtOrigin:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            raise Stop()

    (tmp_path / "error.log").write_text("2026/01/01 [alert] earlier failed run\n")
    (tmp_path / "stderr.log").write_text("[emerg] earlier failed run\n")
    monkeypatch.setattr(capture, "Origin", StopAtOrigin)
    args = argparse.Namespace(output=tmp_path, module=None, nginx_binary=Path("/nonexistent"),
                              port=1)
    with pytest.raises(Stop):
        capture.capture(args)
    assert not (tmp_path / "error.log").exists()
    assert not (tmp_path / "stderr.log").exists()


def raw_texts(used=1024, reserved=45056, cost=7):
    zone = load_capture().ZONE
    values = json.dumps({"cost_ms": cost, "used_bytes": used, "zone_reserved_bytes": reserved})
    lines = (f'cache_turbo_regen_cost_ms{{zone="{zone}"}} {cost}\n'
             f'cache_turbo_used_bytes{{zone="{zone}"}} {used}\n'
             f'cache_turbo_zone_reserved_bytes{{zone="{zone}"}} {reserved}\n')
    return values, lines, lines


def test_raw_volatile_values_that_agree_normalize():
    capture = load_capture()
    values, prom, om = raw_texts(used=2048, reserved=50000, cost=7)
    json_out, prom_out, om_out = capture.normalize(values, prom, om)
    assert "2048" not in prom_out and "50000" not in om_out and " 7\n" not in prom_out
    assert "cache_turbo_used_bytes{zone=\"zone\"} 1024\n" in prom_out
    assert "cache_turbo_regen_cost_ms{zone=\"zone\"} 40\n" in om_out
    assert json.loads(json_out)["zone_reserved_bytes"] == 45056


@pytest.mark.parametrize("which", ("prom", "om"))
def test_raw_disagreement_is_caught_before_normalization(which):
    capture = load_capture()
    values, prom, om = raw_texts()
    if which == "prom":
        prom = prom.replace('cache_turbo_used_bytes{zone="zone"} 1024',
                            'cache_turbo_used_bytes{zone="zone"} 1025')
    else:
        om = om.replace('cache_turbo_zone_reserved_bytes{zone="zone"} 45056',
                        'cache_turbo_zone_reserved_bytes{zone="zone"} 45057')
    with pytest.raises(RuntimeError, match="raw-format-disagreement"):
        capture.normalize(values, prom, om)


def test_provenance_formats_as_a_list_is_rejected(copy):
    prov = json.loads((copy / "capture.json").read_text())
    prov["formats"] = sorted(prov["formats"])
    (copy / "capture.json").write_text(json.dumps(prov))
    assert any("capture.json: formats maps" in p for p in check(copy))


def test_non_integer_raw_json_is_rejected_before_truncation():
    capture = load_capture()
    values, prom, om = raw_texts()
    doc = json.loads(values)
    doc["used_bytes"] = 1024.5
    with pytest.raises(RuntimeError, match="raw-json-not-integer"):
        capture.normalize(json.dumps(doc), prom, om)
