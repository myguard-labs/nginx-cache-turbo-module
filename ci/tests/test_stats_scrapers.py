# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Docker-free checks of the stats scraper harness (ci/tools/stats_scrapers.py).

The pinned collectors run in the `Stats scrapers` CI job. These tests cover what
needs no Docker: the image pin gate, the fixture-derived expectations, the
malformed copies, the accept and reject oracles (each with a named negative
control), the Remote Write decoder and the CLI refusal paths.
"""

import importlib.util
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "ci/tools/stats_scrapers.py"
spec = importlib.util.spec_from_file_location("stats_scrapers", TOOL)
ss = importlib.util.module_from_spec(spec)
sys.modules["stats_scrapers"] = ss
spec.loader.exec_module(ss)

# The c1157 platform digests, repeated so an edited pin cannot pass silently.
C1157 = {
    "prometheus": "4b05278adfb2e2781063781edd7ca88cc649ea5270cea1696618886a37eeb298",
    "vmagent": "b9975928894d258ccc3aa17eba092f4e35c97b61a3489e8f2b761d69b9cc38b8",
    "alloy": "c67c59eb06be20cf1cf49b9049af91278d27e5740f864c9dc934b374b03c59d4",
    "otel-contrib": "3a457b435f530121ad979771bc23d11f7ddd2cc7be219d27db0e6c3751750118",
    "telegraf": "fce59f7435a59b96a2e2253232287155c705300dc44cd0b0e4893b4eb6d650ba",
}


def observation(expected, fmt_has_up=True, bad=None, bad_up=0.0):
    """A collector result that satisfies the accept oracle (and `bad` if given)."""
    obs = ss.Observation()
    for key, value in expected.items():
        obs.add(ss.GOOD, key[0], key[1], value)
    if fmt_has_up:
        obs.add(ss.GOOD, "up", (), 1.0)
        obs.add(ss.BAD, "up", (), bad_up)
    for key, value in (bad or {}).items():
        obs.add(ss.BAD, key[0], key[1], value)
    return obs


@pytest.fixture(scope="module")
def text():
    return ss.build_bodies("text")


# --- pin gate ---------------------------------------------------------------

def test_pins_are_the_c1157_platform_digests():
    assert {name: ref.rsplit("@sha256:", 1)[1] for name, ref in ss.PINS.items()} == C1157
    for ref in ss.PINS.values():
        assert ss.require_pin(ref) == ref


@pytest.mark.parametrize("ref", [
    "docker.io/prom/prometheus:v3.5.1",
    "docker.io/prom/prometheus:latest",
    "prom/prometheus",
    "docker.io/prom/prometheus@sha256:" + "0" * 64,
    "docker.io/prom/prometheus@sha256:" + C1157["prometheus"][:-1],
    "docker.io/prom/prometheus@sha256:" + C1157["prometheus"].upper(),
    "",
    None,
])
def test_unpinned_or_unknown_reference_is_refused(ref):
    with pytest.raises(ss.PinError):
        ss.require_pin(ref)


def test_cli_refuses_unpinned_image_before_touching_docker():
    run = subprocess.run([sys.executable, str(TOOL), "run", "--image",
                          "prometheus=docker.io/prom/prometheus:v3.5.1"],
                         capture_output=True, text=True, check=False)
    assert run.returncode == ss.EXIT_USAGE
    assert "refusing unpinned" in run.stderr


def test_cli_rejects_unknown_leg_and_collector():
    for flag, value in (("--leg", "nope"), ("--collector", "nope")):
        run = subprocess.run([sys.executable, str(TOOL), "run", flag, value],
                             capture_output=True, text=True, check=False)
        assert run.returncode == 2, run.stderr


def test_legs_and_configs_are_consistent():
    assert len(ss.LEGS) == len(set(ss.LEG_NAMES)) == 11
    assert {leg.collector for leg in ss.LEGS} == set(ss.PINS)
    for leg in ss.LEGS:
        assert (ss.CONFIGS / leg.config).is_file(), leg.name
        assert leg.bad in ("whole", "omit", "accept-all")
        assert leg.mode in ("negotiate", "explicit")
        assert any(leg.config_target in arg for arg in leg.args), leg.name
    # vmagent accepts or omits rather than rejecting the whole target.
    assert {leg.name: leg.bad for leg in ss.LEGS if leg.collector == "vmagent"} == {
        "vmagent-text": "omit", "vmagent-openmetrics": "accept-all"}
    # Only collectors that offer OpenMetrics in Accept are marked negotiating.
    assert {leg.collector for leg in ss.LEGS if leg.mode == "explicit"} == {"vmagent", "telegraf"}
    for config in ss.CONFIGS.iterdir():
        assert "127.0.0.1:18080" in config.read_text(), config.name


# --- expectations derived from the captured fixtures -------------------------

def test_expected_set_is_parsed_from_the_fixture(text):
    raw = (ss.FIXTURES / "prometheus.txt").read_bytes()
    lines = [x for x in raw.splitlines() if x and not x.startswith(b"#")]
    assert len(text["expected"]) == len(lines) > 60
    key = ss.sample_key("cache_turbo_hits_total", [("zone", "zone")])
    assert text["expected"][key] == 2.0
    assert any(len(labels) == 3 for _, labels in text["expected"])  # vhost+backend+reason


def test_text_and_openmetrics_fixtures_carry_the_same_samples(text):
    assert ss.build_bodies("openmetrics")["expected"] == text["expected"]


def test_json_expectation_flattens_numbers_only():
    expected = ss.build_bodies("json")["expected"]
    doc = json.loads((ss.FIXTURES / "stats.json").read_bytes())
    assert expected[("hits", ())] == doc["hits"]
    assert ("breaker_state", ()) not in expected
    assert expected[("vhosts_0_requests_hit", ())] == doc["vhosts"][0]["requests"]["hit"]
    with pytest.raises(ValueError, match="boolean"):
        ss.flatten_json({"flag": True})


def test_duplicate_or_unparsable_sample_lines_are_errors():
    with pytest.raises(ValueError, match="duplicate"):
        ss.parse_samples(b'cache_turbo_a{zone="z"} 1\ncache_turbo_a{zone="z"} 2\n')
    with pytest.raises(ValueError, match="unparsed"):
        ss.parse_samples(b"cache_turbo_a{zone=z} 1 2 3\n")


def test_malformed_copies_differ_in_exactly_the_documented_way():
    raw = (ss.FIXTURES / "prometheus.txt").read_bytes()
    bad, key = ss.corrupt_text(raw)
    assert bad.count(b"not-a-number") == 1 and key in ss.parse_samples(raw)
    assert len(bad.splitlines()) == len(raw.splitlines())
    om = (ss.FIXTURES / "openmetrics.txt").read_bytes()
    assert om.endswith(b"# EOF\n")
    assert ss.corrupt_openmetrics(om)[0] == om[:-len(b"# EOF\n")]
    js = (ss.FIXTURES / "stats.json").read_bytes()
    bad_js = ss.corrupt_json(js)[0]
    assert bad_js[:-2] == js[:-2] and bad_js.endswith(b"!\n")
    for call, body in ((ss.corrupt_openmetrics, b"x\n"), (ss.corrupt_json, b"[]\n")):
        with pytest.raises(ValueError):
            call(body)


def test_controls_change_only_the_intended_body(text):
    valid = ss.build_bodies("text", "valid-as-bad")
    assert valid["bad"] == valid["good"] == text["good"] != text["bad"]
    dropped = ss.build_bodies("text", "drop-sample")
    assert dropped["bad"] == text["bad"] and dropped["expected"] == text["expected"]
    assert ss.parse_samples(dropped["good"]).keys() < text["expected"].keys()
    assert len(ss.parse_samples(dropped["good"])) == len(text["expected"]) - 1
    om = ss.build_bodies("openmetrics", "corrupt-value")
    assert om["bad"].endswith(b"# EOF\n") and b"not-a-number" in om["bad"]
    jc = ss.build_bodies("json", "corrupt-value")
    assert jc["bad"] == ss.build_bodies("json")["bad"]
    js = ss.build_bodies("json", "drop-sample")
    assert len(json.loads(js["good"])) == len(json.loads((ss.FIXTURES / "stats.json").read_bytes())) - 1
    with pytest.raises(ValueError, match="unknown control"):
        ss.build_bodies("text", "bogus")


# --- accept oracle and its negative controls ---------------------------------

def test_accept_oracle_green_on_the_exact_set(text):
    assert ss.accept_failures(observation(text["expected"]), text["expected"], True) == []


def test_accept_oracle_red_when_one_sample_is_missing(text):  # control: drop-sample
    expected = dict(text["expected"])
    gone = next(iter(expected))
    obs = observation({k: v for k, v in expected.items() if k != gone})
    failures = ss.accept_failures(obs, expected, True)
    assert failures == [f"missing sample {ss.key_text(gone)}"]


@pytest.mark.parametrize("mutate", ["value", "extra", "down", "no-up", "error"])
def test_accept_oracle_red_on_other_defects(text, mutate):
    expected = dict(text["expected"])
    obs = observation(expected)
    key = next(iter(expected))
    if mutate == "value":
        obs.add(ss.GOOD, key[0], key[1], expected[key] + 1)
    elif mutate == "extra":
        obs.add(ss.GOOD, "cache_turbo_extra", (), 1.0)
    elif mutate == "down":
        obs.add(ss.GOOD, "up", (), 0.0)
    elif mutate == "no-up":
        obs.up[ss.GOOD].clear()
    else:
        obs.errors.append("boom")
    assert ss.accept_failures(obs, expected, True)


def test_accept_oracle_ignores_staleness_nan_and_up_when_absent(text):
    obs = observation(text["expected"], fmt_has_up=False)
    obs.add(ss.GOOD, "cache_turbo_hits_total", (("zone", "zone"),), float("nan"))
    assert ss.accept_failures(obs, text["expected"], False) == []


# --- reject oracles and their negative controls ------------------------------

def test_whole_target_reject_green_then_red_on_valid_as_bad(text):
    expected = text["expected"]
    assert ss.reject_failures(observation(expected), expected, "whole", None, True) == []
    # control: valid fixture delivered where the malformed one belongs
    valid = observation(expected, bad=expected, bad_up=1.0)
    failures = ss.reject_failures(valid, expected, "whole", None, True)
    assert len(failures) == len(expected) + 1 and "not down" in failures[-1]


def test_whole_target_reject_needs_up_zero_or_a_log_error(text):
    expected = text["expected"]
    assert ss.reject_failures(observation(expected, bad_up=1.0), expected, "whole", None, True)
    no_up = observation(expected, fmt_has_up=False)
    assert ss.reject_failures(no_up, expected, "whole", None, False) == [
        "no collector error names the bad target"]
    no_up.log_errors.add(ss.BAD)
    assert ss.reject_failures(no_up, expected, "whole", None, False) == []


def test_omit_reject_names_exactly_the_corrupted_sample(text):
    expected, corrupted = text["expected"], text["corrupted"]
    kept = {k: v for k, v in expected.items() if k != corrupted}
    good = observation(expected, bad=kept, bad_up=1.0)
    assert ss.reject_failures(good, expected, "omit", corrupted, True) == []
    # control: valid fixture as the bad target (nothing omitted) turns it red
    valid = observation(expected, bad=expected, bad_up=1.0)
    assert ss.reject_failures(valid, expected, "omit", corrupted, True) == [
        f"unexpected sample {ss.key_text(corrupted)}"]
    # whole-target rejection is not what omit means
    assert ss.reject_failures(observation(expected), expected, "omit", corrupted, True)
    assert ss.reject_failures(good, expected, "omit", None, True) == [
        "omit oracle needs the corrupted sample key"]


def test_accept_all_reject_mode_pins_non_rejection(text):
    expected = text["expected"]
    valid = observation(expected, bad=expected, bad_up=1.0)
    assert ss.reject_failures(valid, expected, "accept-all", None, True) == []
    one_short = {k: v for k, v in list(expected.items())[1:]}
    short = observation(expected, bad=one_short, bad_up=1.0)
    assert ss.reject_failures(short, expected, "accept-all", None, True)  # control: corrupt-value
    assert ss.reject_failures(observation(expected), expected, "accept-all", None, True)
    with pytest.raises(ValueError, match="unknown reject mode"):
        ss.reject_failures(valid, expected, "bogus", None, True)


# --- request and negotiation checks ------------------------------------------

def request(path, accept, content_type, status=200):
    return {"path": path, "status": status, "accept": accept, "content_type": content_type}


def test_negotiation_requires_openmetrics_to_be_preferred():
    leg = next(x for x in ss.LEGS if x.name == "prometheus-openmetrics")
    om = ss.CONTENT_TYPES[ss.OPENMETRICS]
    good = "application/openmetrics-text;version=1.0.0;q=0.6,text/plain;version=0.0.4;q=0.3"
    seen = [request(p, good, om) for p in ("/good", "/bad") for _ in range(3)]
    assert ss.negotiation_failures(leg, seen) == []
    flipped = "text/plain;version=0.0.4;q=0.6,application/openmetrics-text;version=1.0.0;q=0.3"
    assert ss.negotiation_failures(
        leg, [request(p, flipped, om) for p in ("/good", "/bad") for _ in range(3)])
    assert ss.negotiation_failures(leg, seen[:5])  # too few scrapes
    # One wrong content type on an otherwise passing set: only the format check can fail.
    wrong = [dict(r) for r in seen]
    wrong[0]["content_type"] = "text/plain"
    assert ss.negotiation_failures(leg, wrong) == ["/good answered 200 text/plain"]


OM_ACCEPT = "application/openmetrics-text;version=1.0.0;q=0.6,text/plain;version=0.0.4;q=0.3"


def closed(path, accept=OM_ACCEPT):
    return {"path": path, "status": "client_closed", "accept": accept,
            "content_type": ss.CONTENT_TYPES[ss.OPENMETRICS], "error": "BrokenPipeError"}


def test_client_closed_records_are_judged_explicitly():
    leg = next(x for x in ss.LEGS if x.name == "prometheus-openmetrics")
    om = ss.CONTENT_TYPES[ss.OPENMETRICS]
    paths = ("/good", "/bad")
    done = [request(p, OM_ACCEPT, om) for p in paths for _ in range(4)]
    assert ss.negotiation_failures(leg, done + [closed(p) for p in paths]) == []
    # Closed records never count toward the three-scrape minimum.
    two = [request(p, OM_ACCEPT, om) for p in paths for _ in range(2)]
    assert ss.negotiation_failures(leg, two + [closed(p) for p in paths for _ in range(2)])
    # Closed must stay below completed.
    three = [request(p, OM_ACCEPT, om) for p in paths for _ in range(3)]
    assert ss.negotiation_failures(leg, three + [closed("/good") for _ in range(3)]) == [
        "/good client closed 3 of 6 requests"]
    # A closed record still has its Accept checked.
    flipped = "text/plain;version=0.0.4;q=0.6,application/openmetrics-text;version=1.0.0;q=0.3"
    assert ss.negotiation_failures(leg, done + [closed("/good", flipped)]) == [
        f"/good Accept did not prefer OpenMetrics: {flipped}"]
    # Any other non-200 status stays red; no closed records gives today's result.
    assert ss.negotiation_failures(leg, done + [request("/bad", "x", om, status=500)])
    assert ss.negotiation_failures(leg, done) == []


class _Peer:
    """Handler server stub: BaseRequestHandler runs the whole request in __init__."""


def _drive(body, read_response):
    bodies = {"good": body, "bad": body}
    handler = ss.make_handler("openmetrics", "negotiate", bodies, {ss.OPENMETRICS, ss.TEXT})
    near, far = socket.socketpair()
    far.sendall(f"GET /good HTTP/1.1\r\nHost: x\r\nAccept: {OM_ACCEPT}\r\n\r\n".encode())
    received = b""
    if read_response:
        far.settimeout(10)
        chunks = []

        def pull():
            while True:
                data = far.recv(65536)
                if not data:
                    return
                chunks.append(data)

        reader = threading.Thread(target=pull)
        reader.start()
    else:
        far.close()
    try:
        handler(near, ("peer", 0), _Peer())
    finally:
        near.close()
    if read_response:
        reader.join(10)
        far.close()
        received = b"".join(chunks)
    return received


def test_handler_records_a_client_close_without_a_traceback(monkeypatch, capfd):
    records = []
    monkeypatch.setattr(ss, "emit", records.append)
    _drive(b"x" * (4 << 20), read_response=False)
    assert [(r["path"], r["status"]) for r in records] == [("/good", "client_closed")]
    assert records[0]["error"] in ("BrokenPipeError", "ConnectionResetError")
    assert capfd.readouterr().err == ""


def test_handler_serves_a_complete_200_to_a_reading_peer(monkeypatch):
    records = []
    monkeypatch.setattr(ss, "emit", records.append)
    body = b"metric 1\n" * 1000
    raw = _drive(body, read_response=True)
    head, _, got = raw.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.0 200") or head.startswith(b"HTTP/1.1 200")
    assert got == body
    assert [(r["path"], r["status"]) for r in records] == [("/good", 200)]


def test_negotiate_picks_the_highest_weighted_offer():
    offered = {ss.OPENMETRICS, ss.TEXT}
    both = "application/openmetrics-text;version=1.0.0;q=0.7,text/plain;version=0.0.4;q=0.4"
    assert ss.negotiate(both, offered) == ss.OPENMETRICS
    assert ss.negotiate(both, {ss.TEXT}) == ss.TEXT
    assert ss.negotiate("application/json;version=1", offered) is None


# --- collector output parsers -------------------------------------------------

def test_sink_observation_filters_names_and_checks_instance(text):
    key = next(iter(text["expected"]))
    row = {"labels": {"__name__": key[0], "job": ss.GOOD, "instance": ss.INSTANCE, **dict(key[1])},
           "values": [text["expected"][key], "NaN"], "timestamps": [1000, 2000]}
    other = {"labels": {"__name__": "scrape_duration_seconds", "job": ss.GOOD,
                        "instance": ss.INSTANCE}, "values": [0.1], "timestamps": [1000]}
    wrong = {"labels": {"__name__": key[0], "job": ss.GOOD, "instance": "elsewhere:1"},
             "values": [1.0], "timestamps": [1000]}
    obs = ss.observe_sink([{"path": "/write", "series": [row, other]}])
    assert obs.series[ss.GOOD] == {key: {1000: [text["expected"][key]]}} and not obs.errors
    assert ss.observe_sink([{"path": "/write", "series": [wrong]}]).errors
    assert ss.observe_sink([{"path": "/write", "error": "bad frame"}]).errors == ["bad frame"]


def test_counter_family_aliases_map_back_to_the_sample_name(text):
    aliases = ss.counter_aliases(text["expected"])
    assert aliases["cache_turbo_hits"] == "cache_turbo_hits_total"
    assert "cache_turbo_regen_cost_ms" not in aliases


def test_telegraf_points_are_split_by_url_and_errors_name_the_target(text):
    key = ss.sample_key("cache_turbo_hits_total", [("zone", "zone")])
    point = {"name": "openmetric", "fields": {"cache_turbo_hits": 2}, "timestamp": 1,
             "tags": {"url": f"http://{ss.INSTANCE}/good", "zone": "zone"}}
    log = json.dumps(point) + f"\n2026-01-01T00:00:00Z E! error reading http://{ss.INSTANCE}/bad: EOF\n"
    obs = ss.observe_telegraf(log, {key: 2.0}, "openmetrics")
    assert obs.series[ss.GOOD] == {key: {1: [2.0]}} and obs.log_errors == {ss.BAD}
    stray = json.dumps(dict(point, tags={"url": "http://elsewhere/good"}))
    assert ss.observe_telegraf(stray, {key: 2.0}, "openmetrics").errors


BAD_URL, GOOD_URL = f"http://{ss.INSTANCE}/bad", f"http://{ss.INSTANCE}/good"


@pytest.mark.parametrize("line", [
    f"2026-01-01T00:00:00Z E! [inputs.prometheus] error reading {BAD_URL}: EOF",
    f"2026-01-01T00:00:00Z E! [outputs.file] write {BAD_URL} failed",
])
def test_telegraf_e_level_line_naming_the_bad_url_counts(line):
    obs = ss.observe_telegraf(line, {}, "openmetrics")
    assert obs.log_errors == {ss.BAD}


@pytest.mark.parametrize("line", [
    f"2026-01-01T00:00:00Z I! [agent] error cache check {BAD_URL} ok",   # info, word "error"
    f"2026-01-01T00:00:00Z W! [inputs.prometheus] error hint for {BAD_URL}",  # warning
    f"2026-01-01T00:00:00Z E! [inputs.prometheus] error reading {GOOD_URL}: EOF",  # good target
    json.dumps({"name": "openmetric", "fields": {"cache_turbo_hits": 2}, "timestamp": 1,
                "tags": {"url": BAD_URL, "note": "error"}}),  # JSON output point, not a log line
    f"  2026-01-01T00:00:00Z E! [x] {BAD_URL}",  # leading space: not in the timestamp position
])
def test_telegraf_non_error_or_other_target_lines_do_not_count(line):
    obs = ss.observe_telegraf(line, {}, "openmetrics")
    assert obs.log_errors == set()


# --- harness exit contract: KeyError/TypeError from parsing is exit 5 ---------

class _FakeRun:
    def __init__(self, tmp):
        self.tmp, self.images, self.log_dir = tmp, [], None

    def create(self, *_a, **_k):
        return "cid"

    def close(self):
        pass


def _main_run(monkeypatch, tmp_path, leg_fn=None, leg="prometheus-text"):
    monkeypatch.setattr(ss, "Run", lambda *_a, **_k: _FakeRun(tmp_path))
    monkeypatch.setattr(ss, "pull", lambda _ref: "ok")
    monkeypatch.setattr(ss.subprocess, "run", lambda a, **_k: subprocess.CompletedProcess(a, 0))
    if leg_fn is not None:
        monkeypatch.setattr(ss, "run_leg", leg_fn)
    saved = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        return ss.main(["run", "--leg", leg])
    finally:
        for sig, handler in saved.items():
            signal.signal(sig, handler)


def _otlp_file(tmp_path, metric_body):
    envelope = {"resourceMetrics": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": ss.GOOD}}]},
        "scopeMetrics": [{"metrics": [{"name": "cache_turbo_hits_total", **metric_body}]}]}]}
    path = tmp_path / "otel.jsonl"
    path.write_text(json.dumps(envelope) + "\n")
    return path


@pytest.mark.parametrize("metric_body", [
    {"histogram": {"dataPoints": [{"count": "1"}]}},          # OTLP histogram: no gauge/sum body
    {"gauge": {"dataPoints": [{"attributes": []}]}},          # gauge point without a value
    {"sum": {"dataPoints": [{"timeUnixNano": "1"}]}},         # sum point without a value
])
def test_otlp_parse_shape_error_is_harness_exit_5(monkeypatch, tmp_path, capsys, metric_body):
    path = _otlp_file(tmp_path, metric_body)
    code = _main_run(monkeypatch, tmp_path,
                     lambda *_a: ss.observe_otel(str(path), {}), leg="prometheus-text")
    err = capsys.readouterr().err
    assert code == ss.EXIT_HARNESS == 5
    assert err.startswith("HARNESS: ") and "Traceback" not in err


@pytest.mark.parametrize("inspect_doc", [
    "[{}]",                                   # missing HostConfig key -> KeyError
    "[1]",                                    # not an object -> TypeError
    '[{"HostConfig": "x", "State": {}}]',     # wrong type -> TypeError
])
def test_malformed_docker_inspect_is_harness_exit_5(monkeypatch, tmp_path, capsys, inspect_doc):
    def fake_docker(*args, **_kwargs):
        return inspect_doc if "inspect" in args else ""

    monkeypatch.setattr(ss, "docker", fake_docker)
    code = _main_run(monkeypatch, tmp_path)
    err = capsys.readouterr().err
    assert code == ss.EXIT_HARNESS == 5
    assert err.startswith("HARNESS: ") and "Traceback" not in err


# --- Remote Write decoder -----------------------------------------------------

def varint(n):
    out = bytearray()
    while True:
        byte = n & 127
        n >>= 7
        out.append(byte | (128 if n else 0))
        if not n:
            return bytes(out)


def field(number, payload):
    return varint(number << 3 | 2) + varint(len(payload)) + payload


def write_payload(name, value, stamp=None):
    label = field(1, field(1, b"__name__") + field(2, name.encode()))
    stamp_field = b"" if stamp is None else varint(2 << 3) + varint(stamp)
    sample = field(2, varint(1 << 3 | 1) + struct.pack("<d", value) + stamp_field)
    block = field(1, label + sample)
    assert len(block) <= 60  # short literal form: the tag carries length - 1
    return varint(len(block)) + bytes([(len(block) - 1) << 2]) + block


def test_remote_write_decoder_round_trip_and_truncation():
    series = list(ss.write_request(write_payload("cache_turbo_hits_total", 2.0)))
    assert series == [{"labels": {"__name__": "cache_turbo_hits_total"}, "values": [2.0],
                       "timestamps": [0]}]
    stamped = list(ss.write_request(write_payload("cache_turbo_hits_total", 2.0, 1700000000123)))
    assert stamped[0]["timestamps"] == [1700000000123]
    nan = list(ss.write_request(write_payload("up", float("nan"))))
    assert nan[0]["values"] == ["NaN"]
    with pytest.raises(ValueError):
        list(ss.write_request(write_payload("up", 1.0)[:-3]))


def test_names_in_repo_match_the_documented_exit_codes():
    assert re.search(r"Exit codes: 0 green, 2 .*3 accept .*4 reject .*5 harness",
                     " ".join(ss.__doc__.split()))


# --- one scrape never carries a sample twice (CodeRabbit 4835851200) ---------

def test_duplicate_sample_within_one_scrape_is_red_but_one_per_scrape_is_green(text):
    expected = text["expected"]
    key = next(iter(expected))
    # one sample at each of several timestamps: green
    scrapes = ss.Observation()
    for key_, value in expected.items():
        for stamp in (1000, 3000, 5000):
            scrapes.add(ss.GOOD, key_[0], key_[1], value, stamp)
    scrapes.add(ss.GOOD, "up", (), 1.0)
    assert ss.accept_failures(scrapes, expected, True) == []
    # the same sample twice at one timestamp: red (control: duplicate-sample)
    scrapes.add(ss.GOOD, key[0], key[1], expected[key], 3000)
    failures = ss.accept_failures(scrapes, expected, True)
    assert failures == [f"duplicate sample {ss.key_text(key)} x2 at timestamp 3000"]


def test_duplicate_on_the_bad_target_is_red_for_omit_and_accept_all(text):
    expected, corrupted = text["expected"], text["corrupted"]
    kept = {k: v for k, v in expected.items() if k != corrupted}
    for mode, delivered, bad_key in (("omit", kept, corrupted), ("accept-all", expected, None)):
        obs = observation(expected, bad=delivered, bad_up=1.0)
        assert ss.reject_failures(obs, expected, mode, bad_key, True) == []
        key = next(iter(delivered))
        obs.add(ss.BAD, key[0], key[1], delivered[key])
        assert ss.reject_failures(obs, expected, mode, bad_key, True) == [
            f"duplicate sample {ss.key_text(key)} x2 at timestamp None"]


def test_otel_and_telegraf_points_keep_their_timestamps(text):
    key = ss.sample_key("cache_turbo_hits_total", [("zone", "zone")])
    point = {"name": "openmetric", "fields": {"cache_turbo_hits": 2}, "timestamp": 7,
             "tags": {"url": f"http://{ss.INSTANCE}/good", "zone": "zone"}}
    obs = ss.observe_telegraf("\n".join([json.dumps(point)] * 2), {key: 2.0}, "openmetrics")
    assert obs.series[ss.GOOD] == {key: {7: [2.0, 2.0]}}
    assert ss.duplicate_failures(obs.series[ss.GOOD])


# --- label escapes are decoded before comparing (CodeRabbit 4835851195) ------

def test_label_escapes_are_decoded_and_plain_labels_untouched():
    raw = b'cache_turbo_a{zone="a\\\\b",vhost="q\\"r",backend="x\\ny",reason="plain"} 1\n'
    (name, labels), = ss.parse_samples(raw)
    assert name == "cache_turbo_a"
    assert dict(labels) == {"zone": "a\\b", "vhost": 'q"r', "backend": "x\ny", "reason": "plain"}
    assert ss.unescape_label(b"a\\\\nb") == "a\\nb"  # an escaped backslash then a literal n
    assert ss.unescape_label(b"plain") == "plain"


# --- cleanup sweeps every resource (CodeRabbit 4835851206) -------------------

def test_close_sweeps_everything_when_one_removal_times_out(monkeypatch, tmp_path):
    calls = []

    def fake_docker(*args, check=True, timeout=120):
        calls.append(args)
        if args[:2] == ("rm", "-fv") and args[2] == "second":
            raise subprocess.TimeoutExpired(["docker", *args], timeout)
        return ""

    monkeypatch.setattr(ss, "docker", fake_docker)
    monkeypatch.chdir(tmp_path)
    run = ss.Run(None, True)
    run.containers, run.images = ["first", "second", "third"], ["img-a", "img-b"]
    scratch = run.tmp
    with pytest.raises(RuntimeError, match="cleanup incomplete: remove container second"):
        run.close()
    removed = [c[2] for c in calls if c[:2] == ("rm", "-fv")]
    assert removed == ["third", "second", "first"]  # the timeout did not stop the sweep
    assert [c[2] for c in calls if c[:2] == ("image", "rm")] == ["img-a", "img-b"]
    assert not scratch.exists()


def test_close_is_quiet_when_every_removal_works(monkeypatch):
    monkeypatch.setattr(ss, "docker", lambda *a, **k: "")
    run = ss.Run(None, False)
    run.containers = ["only"]
    run.close()
    assert not run.tmp.exists()


# --- the early collector log is kept (CodeRabbit 4835851212) -----------------

def test_collector_log_is_saved_before_the_early_exit_error(tmp_path):
    leg = ss.LEGS[0]
    run = ss.Run(tmp_path / "logs", False)
    try:
        with pytest.raises(RuntimeError, match="stopped or never scraped"):
            ss.check_collector(run, leg, True, "false", "line one\n" * 400 + "last line\n")
        saved = (tmp_path / "logs" / f"{leg.name}.collector.log").read_text()
        assert saved.count("line one") == 400 and saved.endswith("last line\n")  # not truncated
        ss.check_collector(run, leg, True, "true", "ok\n")  # running and scraped: no error
    finally:
        run.close()


# --- --image must be the pin of its own collector (CodeRabbit 4835851221/26) -

def cli(*args):
    return subprocess.run([sys.executable, str(TOOL), "run", *args],
                          capture_output=True, text=True, check=False)


def test_image_option_must_equal_its_own_pin():
    other = ss.PINS["vmagent"]
    result = cli("--image", f"prometheus={other}")
    assert result.returncode == ss.EXIT_USAGE and "not the pin of prometheus" in result.stderr
    assert ss.validate_image("prometheus", ss.PINS["prometheus"]) == ss.PINS["prometheus"]
    with pytest.raises(ss.PinError):
        ss.validate_image("prometheus", other)


def test_every_repeated_image_option_is_validated():
    good = f"prometheus={ss.PINS['prometheus']}"
    for bad in (f"vmagent={ss.PINS['alloy']}", "alloy=docker.io/grafana/alloy:latest"):
        for order in ((good, bad), (bad, good)):
            args = [x for item in order for x in ("--image", item)]
            result = cli(*args)
            assert result.returncode == ss.EXIT_USAGE, (order, result.stderr)
    with pytest.raises(SystemExit) as exc:
        ss.main(["run", "--image", good, "--image", f"telegraf={ss.PINS['alloy']}"])
    assert exc.value.code == 2


# --- cancellation: signals unwind through the cleanup (CodeRabbit 4835851180) -

def test_ci_run_id_labels_every_container(monkeypatch):
    seen = []
    monkeypatch.setattr(ss, "docker", lambda *a, **k: seen.append(a) or "")
    run, plain = ss.Run(None, False, "77-1"), ss.Run(None, False)
    run.create("holder", "img", ())
    plain.create("holder", "img", ())
    args = seen[0]
    at = args.index("myguard.ci-run=77-1")
    assert args[at - 1] == "--label" and f"myguard.run={run.tag}" in args
    assert not any("myguard.ci-run" in str(x) for x in seen[1])
    run.close()
    plain.close()


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT])
def test_a_signal_mid_run_still_runs_the_cleanup(monkeypatch, signum):
    closed = []

    class FakeRun:
        def __init__(self, *_a):
            self.images = []

        def close(self):
            os.kill(os.getpid(), signum)  # a second signal must not abort the sweep
            closed.append(True)

    def fake_pull(_ref):
        os.kill(os.getpid(), signum)
        return "never"

    monkeypatch.setattr(ss, "Run", FakeRun)
    monkeypatch.setattr(ss, "pull", fake_pull)
    monkeypatch.setattr(ss.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 1))
    saved = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        code = ss.main(["run", "--leg", "prometheus-text"])
    finally:
        for sig, handler in saved.items():
            signal.signal(sig, handler)
    assert closed == [True] and code == 128 + signum


def test_ci_run_id_option_is_validated():
    assert cli("--ci-run-id", "bad id").returncode == ss.EXIT_USAGE
    assert cli("--ci-run-id", "$(x)").returncode == ss.EXIT_USAGE
    assert ss.ci_run_id("12345-2") == "12345-2"


def test_workflow_removes_only_this_runs_labelled_containers_even_on_cancel():
    text = (ROOT / ".github/workflows/stats-scrapers.yml").read_text()
    assert text.count("${{ github.run_id }}-${{ github.run_attempt }}") == 2
    assert '--ci-run-id "$STATS_CI_RUN_ID"' in text
    step = text.split("Remove this run's containers", 1)[1]
    assert "if: ${{ always() }}" in step.split("run:", 1)[0]
    assert '--filter "label=myguard.ci-run=${STATS_CI_RUN_ID}"' in step
    assert "xargs -r docker rm -fv" in step
    assert "docker ps -aq --filter" in step and "docker ps -a |" not in step
