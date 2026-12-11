#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Ingest the captured /stats fixtures through digest-pinned collectors in Docker.

`run` serves ci/tests/fixtures/stats-capture/ from a fixture server that lives
in the loopback-only network namespace of a disposable holder container. Each
collector joins that namespace (`--network container:<holder>`), so it can
reach nothing but the fixture server. Every leg scrapes a valid target (`/good`)
and a malformed copy of the same fixture (`/bad`):

  text         prometheus.txt, malformed copy: one sample value `not-a-number`
  openmetrics  openmetrics.txt, malformed copy: trailing `# EOF` removed
  json         stats.json, malformed copy: closing brace replaced by `!`

Accept oracle: every sample of the fixture (name, labels, value) arrives exactly
once with its exact value; the expected set is parsed from the fixture itself.
Reject oracle: the collector's documented reaction to the malformed copy:

  whole        no sample of the bad target arrives and the target is down (`up`
               is 0) or, for Telegraf, an error names the bad URL
  omit         vmagent on malformed text drops only the bad sample, forwards
               every other one and reports up=1. This is sample omission, NOT
               whole-target rejection.
  accept-all   vmagent on OpenMetrics without `# EOF` forwards every sample and
               reports up=1. The collector does not reject it; the oracle pins
               that observed behaviour and is not a rejection claim.

Images are referenced only as `repo@sha256:<digest>` (PINS); any other reference
is refused before Docker is touched. Exit codes: 0 green, 2 unpinned image or
usage, 3 accept oracle red, 4 reject oracle red, 5 harness or Docker failure,
128+N when signal N (SIGINT or SIGTERM) stopped the run after its cleanup. Every
container carries `myguard.run=<tag>`; `--ci-run-id <id>` adds `myguard.ci-run=<id>`
so a workflow step can remove this run's containers even when the harness is killed.
`--control valid-as-bad` serves the valid body where the malformed one belongs
(the reject oracle must go red, exit 4; not on the `accept-all` leg, which accepts
the valid body too, so use `corrupt-value` there); `--control drop-sample` withholds one
sample from the valid target (the accept oracle must go red, exit 3).
`--control corrupt-value` serves a text/OpenMetrics copy with one bad value as
the bad target: the `accept-all` oracle (vmagent OpenMetrics) must go red. JSON
legs keep their default malformed body under this control.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FIXTURES = ROOT / "ci/tests/fixtures/stats-capture"
CONFIGS = HERE / "stats-scrapers"
SERVER = ("127.0.0.1", 18080)
INSTANCE = "127.0.0.1:18080"
GOOD, BAD = "ct_good", "ct_bad"
OPENMETRICS = "application/openmetrics-text;version=1.0.0"
TEXT = "text/plain;version=0.0.4"
CONTENT_TYPES = {
    OPENMETRICS: "application/openmetrics-text; version=1.0.0; charset=utf-8",
    TEXT: "text/plain; version=0.0.4; charset=utf-8",
}
CONTROLS = ("valid-as-bad", "drop-sample", "corrupt-value")
EXIT_OK, EXIT_USAGE, EXIT_ACCEPT, EXIT_REJECT, EXIT_HARNESS = 0, 2, 3, 4, 5
CI_RUN_LABEL = "myguard.ci-run"
CI_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")

# Linux amd64 platform manifests resolved in the c1157 prerequisites record.
PINS = {
    "prometheus": "docker.io/prom/prometheus@sha256:"
                  "4b05278adfb2e2781063781edd7ca88cc649ea5270cea1696618886a37eeb298",
    "vmagent": "docker.io/victoriametrics/vmagent@sha256:"
               "b9975928894d258ccc3aa17eba092f4e35c97b61a3489e8f2b761d69b9cc38b8",
    "alloy": "docker.io/grafana/alloy@sha256:"
             "c67c59eb06be20cf1cf49b9049af91278d27e5740f864c9dc934b374b03c59d4",
    "otel-contrib": "docker.io/otel/opentelemetry-collector-contrib@sha256:"
                    "3a457b435f530121ad979771bc23d11f7ddd2cc7be219d27db0e6c3751750118",
    "telegraf": "docker.io/library/telegraf@sha256:"
                "fce59f7435a59b96a2e2253232287155c705300dc44cd0b0e4893b4eb6d650ba",
}
PIN_FORMAT = re.compile(r"[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}")


class PinError(ValueError):
    """An image reference that is not an exact known digest pin."""


def require_pin(ref):
    if not isinstance(ref, str) or not PIN_FORMAT.fullmatch(ref) or ref not in PINS.values():
        raise PinError(f"refusing unpinned or unknown image reference {ref!r}")
    return ref


class Leg:
    """One collector run: a collector, an input format and its reject behaviour."""

    def __init__(self, name, collector, fmt, mode, source, bad, config, args,
                 has_up=True, tmpfs=("/scratch",)):
        self.name, self.collector, self.fmt, self.mode = name, collector, fmt, mode
        self.source, self.bad, self.config, self.args = source, bad, config, args
        self.has_up, self.tmpfs = has_up, tmpfs

    @property
    def config_target(self):
        return f"/cfg/{self.config}"


PROM_ARGS = ("--config.file=/cfg/prometheus.yml", "--storage.tsdb.path=/scratch/tsdb",
             "--web.listen-address=127.0.0.1:19090")
VM_ARGS = ("-promscrape.config=/cfg/vmagent.yml", "-httpListenAddr=127.0.0.1:18429",
           f"-remoteWrite.url=http://{INSTANCE}/write", "-remoteWrite.forcePromProto",
           "-remoteWrite.tmpDataPath=/scratch/vmagent", "-remoteWrite.flushInterval=1s")
ALLOY_ARGS = ("run", "--server.http.listen-addr=127.0.0.1:12345", "--storage.path=/scratch/alloy",
              "--disable-reporting", "/cfg/alloy.alloy")
OTEL_ARGS = ("--config=/cfg/otel-contrib.yml",)


def telegraf_args(config):
    return ("--config", f"/cfg/{config}", "--debug")


LEGS = (
    # mode "negotiate": the fixture server picks the format from the Accept
    # header, so the collector must ask for it. mode "explicit": the fixture
    # server answers with the leg's format whatever was asked (vmagent and
    # Telegraf never offer OpenMetrics), which tests the parser only.
    Leg("prometheus-text", "prometheus", "text", "negotiate", "sink", "whole",
        "prometheus.yml", PROM_ARGS),
    Leg("prometheus-openmetrics", "prometheus", "openmetrics", "negotiate", "sink", "whole",
        "prometheus.yml", PROM_ARGS),
    Leg("vmagent-text", "vmagent", "text", "explicit", "sink", "omit",
        "vmagent.yml", VM_ARGS),
    Leg("vmagent-openmetrics", "vmagent", "openmetrics", "explicit", "sink", "accept-all",
        "vmagent.yml", VM_ARGS),
    Leg("alloy-text", "alloy", "text", "negotiate", "sink", "whole",
        "alloy.alloy", ALLOY_ARGS, tmpfs=("/scratch", "/var/lib/alloy")),
    Leg("alloy-openmetrics", "alloy", "openmetrics", "negotiate", "sink", "whole",
        "alloy.alloy", ALLOY_ARGS, tmpfs=("/scratch", "/var/lib/alloy")),
    Leg("otel-contrib-text", "otel-contrib", "text", "negotiate", "otel", "whole",
        "otel-contrib.yml", OTEL_ARGS, tmpfs=()),
    Leg("otel-contrib-openmetrics", "otel-contrib", "openmetrics", "negotiate", "otel", "whole",
        "otel-contrib.yml", OTEL_ARGS, tmpfs=()),
    Leg("telegraf-text", "telegraf", "text", "explicit", "logs", "whole",
        "telegraf-prometheus.toml", telegraf_args("telegraf-prometheus.toml"),
        has_up=False, tmpfs=("/var/lib/telegraf",)),
    Leg("telegraf-openmetrics", "telegraf", "openmetrics", "explicit", "logs", "whole",
        "telegraf-prometheus.toml", telegraf_args("telegraf-prometheus.toml"),
        has_up=False, tmpfs=("/var/lib/telegraf",)),
    Leg("telegraf-json", "telegraf", "json", "explicit", "logs", "whole",
        "telegraf-json.toml", telegraf_args("telegraf-json.toml"),
        has_up=False, tmpfs=("/var/lib/telegraf",)),
)
LEG_NAMES = [leg.name for leg in LEGS]
FIXTURE_FILES = {"text": "prometheus.txt", "openmetrics": "openmetrics.txt", "json": "stats.json"}
# Telegraf log line: `<RFC3339 timestamp> E! [plugin] message`; the level token is E! only.
TELEGRAF_ERROR_LINE = re.compile(r"^\S+ E! ")
SAMPLE = re.compile(rb"^(?P<name>[A-Za-z_:][\w:]*)(?:\{(?P<labels>.*)\})? (?P<value>[^ ]+)$")
LABEL = re.compile(rb'(\w+)="((?:[^"\\]|\\.)*)"')
MAX_BODY = 4 * 1024 * 1024


# ---------------------------------------------------------------------------
# Fixture bodies and the expected sample set, derived from the captured files.
# ---------------------------------------------------------------------------

LABEL_ESCAPE = re.compile(rb"\\(.)", re.DOTALL)
LABEL_UNESCAPED = {b"\\": "\\", b'"': '"', b"n": "\n"}


def unescape_label(raw):
    """Decode the exposition label escapes `\\\\`, `\\"` and `\\n` (single pass)."""
    return LABEL_ESCAPE.sub(lambda m: LABEL_UNESCAPED.get(m[1], m[0].decode()).encode(), raw).decode()


def sample_key(name, labels):
    return name, tuple(sorted(labels))


def parse_samples(raw):
    """Return {(name, sorted labels): float} for every cache_turbo_ sample line."""
    found = {}
    for line in raw.splitlines():
        if not line.startswith(b"cache_turbo_"):
            continue
        match = SAMPLE.match(line)
        if not match:
            raise ValueError(f"unparsed sample line {line!r}")
        labels = [(k.decode(), unescape_label(v)) for k, v in LABEL.findall(match["labels"] or b"")]
        if len(labels) != (match["labels"] or b"").count(b'="'):
            raise ValueError(f"unparsed labels in {line!r}")
        key = sample_key(match["name"].decode(), labels)
        if key in found:
            raise ValueError(f"duplicate sample {key}")
        found[key] = float(match["value"])
    return found


def flatten_json(node, prefix=""):
    """Numeric JSON leaves keyed the way Telegraf's JSON parser names them.

    Strings are not fields and booleans are not numbers here, so a fixture that
    gained either would fail the accept oracle instead of passing silently.
    """
    if isinstance(node, bool):
        raise ValueError(f"boolean at {prefix!r} has no defined sample value")
    if isinstance(node, (int, float)):
        return {prefix: float(node)}
    if isinstance(node, dict):
        pairs = node.items()
    elif isinstance(node, list):
        pairs = enumerate(node)
    else:
        return {}
    out = {}
    for key, value in pairs:
        out.update(flatten_json(value, f"{prefix}_{key}" if prefix else str(key)))
    return out


def expected_for(fmt, raw):
    if fmt == "json":
        return {(name, ()): value for name, value in flatten_json(json.loads(raw)).items()}
    expected = parse_samples(raw)
    if not expected:
        raise ValueError("fixture has no cache_turbo_ samples")
    return expected


def corrupt_text(raw):
    """Replace the value of the first sample with `not-a-number`; return (body, key)."""
    for line in raw.splitlines(keepends=True):
        if line.startswith(b"cache_turbo_"):
            match = SAMPLE.match(line.rstrip(b"\n"))
            bad = line[:match.start("value")] + b"not-a-number" + line[match.end("value"):]
            body = raw.replace(line, bad, 1)
            assert body != raw and body.count(b"not-a-number") == 1
            key = next(iter(parse_samples(line)))
            return body, key
    raise ValueError("no sample to corrupt")


def corrupt_openmetrics(raw):
    if not raw.endswith(b"# EOF\n") or raw.count(b"# EOF") != 1:
        raise ValueError("OpenMetrics fixture must end with exactly one # EOF line")
    return raw[:-len(b"# EOF\n")], None


def corrupt_json(raw):
    if not raw.endswith(b"}\n"):
        raise ValueError("JSON fixture must end with a closing brace")
    body = raw[:-2] + b"!\n"
    try:
        json.loads(body)
    except ValueError:
        return body, None
    raise ValueError("malformed JSON copy unexpectedly parses")


CORRUPT = {"text": corrupt_text, "openmetrics": corrupt_openmetrics, "json": corrupt_json}


def drop_first_sample(fmt, raw):
    if fmt == "json":
        doc = json.loads(raw)
        del doc[next(k for k, v in doc.items() if type(v) in (int, float))]
        return json.dumps(doc, separators=(",", ":")).encode() + b"\n"
    lines = raw.splitlines(keepends=True)
    index = next(i for i, line in enumerate(lines) if line.startswith(b"cache_turbo_"))
    del lines[index]
    return b"".join(lines)


def build_bodies(fmt, control=None, fixtures=FIXTURES):
    """Return the served bodies and the oracle inputs for one format."""
    raw = (fixtures / FIXTURE_FILES[fmt]).read_bytes()
    expected = expected_for(fmt, raw)
    bad, corrupted = CORRUPT[fmt](raw)
    good = raw
    if control == "valid-as-bad":
        bad = raw
    elif control == "drop-sample":
        good = drop_first_sample(fmt, raw)
    elif control == "corrupt-value":
        # JSON keeps its default malformed body: the control is text/OpenMetrics only.
        if fmt != "json":
            bad = corrupt_text(raw)[0]
    elif control is not None:
        raise ValueError(f"unknown control {control!r}")
    return {"good": good, "bad": bad, "expected": expected, "corrupted": corrupted}


# ---------------------------------------------------------------------------
# Oracles: pure functions of an observation, so they are unit-testable.
# ---------------------------------------------------------------------------

class Observation:
    """What the collector delivered: samples per target and `up` in arrival order.

    series[target][key] maps a sample timestamp to every value delivered at it, so
    a duplicate within one scrape stays visible while one sample per scrape is fine.
    """

    def __init__(self):
        self.series = {GOOD: {}, BAD: {}}
        self.up = {GOOD: [], BAD: []}
        self.errors = []
        self.log_errors = set()

    def add(self, job, name, labels, value, timestamp=None):
        if job not in self.series:
            self.errors.append(f"unknown job {job!r}")
            return
        if value != value:  # NaN is a staleness marker, not a sample
            return
        if name == "up":
            self.up[job].append(value)
        else:
            by_time = self.series[job].setdefault(sample_key(name, labels), {})
            by_time.setdefault(timestamp, []).append(value)


def delivered(by_time):
    """Distinct values a series arrived with, across every scrape."""
    return {value for values in by_time.values() for value in values}


def duplicate_failures(series):
    """Name every sample delivered more than once at one timestamp of a target."""
    return [f"duplicate sample {key_text(key)} x{len(values)} at timestamp {stamp}"
            for key, by_time in sorted(series.items())
            for stamp, values in sorted(by_time.items(), key=lambda item: str(item[0]))
            if len(values) > 1]


def last_up(obs, job):
    return obs.up[job][-1] if obs.up[job] else None


def key_text(key):
    name, labels = key
    return name + "{" + ",".join(f'{k}="{v}"' for k, v in labels) + "}"


def accept_failures(obs, expected, has_up):
    failures = [f"harness error: {error}" for error in obs.errors]
    got = obs.series[GOOD]
    for key, want in sorted(expected.items()):
        if key not in got:
            failures.append(f"missing sample {key_text(key)}")
        elif delivered(got[key]) != {want}:
            failures.append(f"sample {key_text(key)} = {sorted(delivered(got[key]))}, want {want}")
    failures += [f"unexpected sample {key_text(key)}" for key in sorted(got.keys() - expected.keys())]
    failures += duplicate_failures(got)
    if has_up and last_up(obs, GOOD) != 1.0:
        failures.append(f"valid target not up: {obs.up[GOOD]}")
    return failures


def reject_failures(obs, expected, bad, corrupted, has_up):
    got = obs.series[BAD]
    failures = []
    if bad == "whole":
        failures += [f"bad target delivered {key_text(key)}" for key in sorted(got)]
        if has_up and last_up(obs, BAD) != 0.0:
            failures.append(f"bad target not down: {obs.up[BAD]}")
        if not has_up and BAD not in obs.log_errors:
            failures.append("no collector error names the bad target")
    elif bad in ("omit", "accept-all"):
        want = dict(expected)
        if bad == "omit":
            if corrupted is None or corrupted not in want:
                return ["omit oracle needs the corrupted sample key"]
            del want[corrupted]
        for key, value in sorted(want.items()):
            if key not in got:
                failures.append(f"sample {key_text(key)} was not forwarded")
            elif delivered(got[key]) != {value}:
                failures.append(f"sample {key_text(key)} = {sorted(delivered(got[key]))}, want {value}")
        failures += [f"unexpected sample {key_text(key)}" for key in sorted(got.keys() - want.keys())]
        failures += duplicate_failures(got)
        if last_up(obs, BAD) != 1.0:
            failures.append(f"bad target not up: {obs.up[BAD]}")
    else:
        raise ValueError(f"unknown reject mode {bad!r}")
    return failures


def parse_accept(header):
    offers = {}
    for item in header.split(","):
        media, *params = (part.strip() for part in item.split(";"))
        fields = dict(p.split("=", 1) for p in params if "=" in p)
        offers[(media, fields.get("version"))] = float(fields.get("q", "1"))
    return offers


def want_content_type(leg):
    if leg.fmt == "json":
        return "application/json"
    return CONTENT_TYPES[OPENMETRICS if leg.fmt == "openmetrics" else TEXT]


def accept_failure(leg, path, r):
    """Accept-header check for one request; the failure message or None."""
    if leg.mode != "negotiate":
        return None
    offers = parse_accept(r["accept"])
    om = offers.get(("application/openmetrics-text", "1.0.0"), 0)
    txt = offers.get(("text/plain", "0.0.4"), 0)
    if leg.fmt == "openmetrics" and not om > txt > 0:
        return f"{path} Accept did not prefer OpenMetrics: {r['accept']}"
    if leg.fmt == "text" and not txt > 0:
        return f"{path} Accept did not offer text 0.0.4: {r['accept']}"
    return None


def record_failure(leg, path, r, want_type):
    """Status, content-type and Accept check for one request; message or None."""
    if r.get("status") not in (200, "client_closed") or r.get("content_type") != want_type:
        return f"{path} answered {r.get('status')} {r.get('content_type')}"
    return accept_failure(leg, path, r)


def client_closed_counts(records):
    return {path: sum(1 for r in records if r.get("path") == path
                      and r.get("status") == "client_closed")
            for path in ("/good", "/bad")}


def negotiation_failures(leg, requests):
    """Check the requests the fixture server saw: counts, format and Accept."""
    failures = []
    want_type = want_content_type(leg)
    for path in ("/good", "/bad"):
        seen = [r for r in requests if r.get("path") == path]
        closed = [r for r in seen if r.get("status") == "client_closed"]
        completed = len(seen) - len(closed)
        if completed < 3:
            failures.append(f"{path} scraped {completed} times, want at least 3")
        if closed and len(closed) >= completed:
            failures.append(f"{path} client closed {len(closed)} of {len(seen)} requests")
        for r in seen:
            msg = record_failure(leg, path, r, want_type)
            if msg:
                failures.append(msg)
                break
    return failures


# ---------------------------------------------------------------------------
# Collector output parsers.
# ---------------------------------------------------------------------------

def counter_aliases(expected):
    """Collectors that report counter families without `_total` map back to it."""
    names = {key[0] for key in expected}
    return {name.removesuffix("_total"): name for name in names
            if name.endswith("_total") and name.removesuffix("_total") not in names}


def keep_name(name):
    return name == "up" or name.startswith("cache_turbo_")


def observe_sink(records):
    """Remote Write 1.0 posts received by the fixture server."""
    obs = Observation()
    for record in records:
        if record.get("path") != "/write":
            continue
        if record.get("error"):
            obs.errors.append(record["error"])
            continue
        for row in record["series"]:
            labels = dict(row["labels"])
            name, job = labels.pop("__name__", None), labels.pop("job", None)
            if name is None or not keep_name(name):
                continue
            if labels.pop("instance", None) != INSTANCE:
                obs.errors.append(f"unexpected instance on {name}")
                continue
            stamps = row.get("timestamps") or [None] * len(row["values"])
            for value, stamp in zip(row["values"], stamps, strict=True):
                # The fixture server writes NaN (staleness markers) as the string "NaN".
                obs.add(job, name, labels.items(), float("nan") if value == "NaN" else value, stamp)
    return obs


def json_lines(text):
    for line in text.splitlines():
        if line.startswith("{") and line.endswith("}"):
            try:
                yield json.loads(line)
            except ValueError:
                continue


def observe_otel(path, expected):
    """OTLP JSON written by the file exporter."""
    obs, aliases = Observation(), counter_aliases(expected)
    for envelope in json_lines(Path(path).read_text()):
        for res in envelope.get("resourceMetrics", []):
            resource = {a["key"]: a["value"].get("stringValue") for a in res["resource"]["attributes"]}
            job = resource.get("service.name")
            for scope in res["scopeMetrics"]:
                for metric in scope["metrics"]:
                    name = metric["name"]
                    if not keep_name(name):
                        continue
                    body = metric.get("gauge") or metric.get("sum")
                    for point in body["dataPoints"]:
                        tags = {a["key"]: a["value"]["stringValue"] for a in point.get("attributes", [])}
                        value = float(point["asDouble"] if "asDouble" in point else point["asInt"])
                        obs.add(job, aliases.get(name, name), tags.items(), value,
                                point.get("timeUnixNano"))
    return obs


def observe_telegraf(logs, expected, fmt):
    """Points printed by Telegraf's JSON output, plus its error lines."""
    obs, aliases = Observation(), counter_aliases(expected)
    for point in json_lines(logs):
        if "fields" not in point or "tags" not in point:
            continue
        tags = dict(point["tags"])
        url = tags.pop("url", "")
        if url not in (f"http://{INSTANCE}/good", f"http://{INSTANCE}/bad"):
            obs.errors.append(f"unexpected url {url!r}")
            continue
        job = GOOD if url.endswith("/good") else BAD
        for name, value in point["fields"].items():
            if fmt == "json" or keep_name(name):
                obs.add(job, name if fmt == "json" else aliases.get(name, name),
                        () if fmt == "json" else tags.items(), float(value),
                        point.get("timestamp"))
    for line in logs.splitlines():
        if TELEGRAF_ERROR_LINE.match(line) and f"{INSTANCE}/bad" in line:
            obs.log_errors.add(BAD)
    return obs


# ---------------------------------------------------------------------------
# Fixture server: runs inside the holder's loopback-only network namespace.
# ---------------------------------------------------------------------------

def varint(b, i):
    n = 0
    for shift in range(0, 70, 7):
        x = b[i]
        i += 1
        n |= (x & 127) << shift
        if x < 128:
            return n, i
    raise ValueError("bad varint")


def snappy(b):
    """Decode a raw Snappy block (Remote Write 1.0)."""
    size, i = varint(b, 0)
    if size > MAX_BODY:
        raise ValueError("oversized block")
    out = bytearray()
    while i < len(b):
        tag = b[i]
        i += 1
        kind, n = tag & 3, tag >> 2
        if kind == 0:
            if n >= 60:
                width = n - 59
                n = int.from_bytes(b[i:i + width], "little")
                i += width
            out.extend(b[i:i + n + 1])
            i += n + 1
        else:
            if kind == 1:
                offset = ((tag & 224) << 3) | b[i]
                n = 4 + ((tag >> 2) & 7)
                i += 1
            else:
                width = 2 if kind == 2 else 4
                offset = int.from_bytes(b[i:i + width], "little")
                n += 1
                i += width
            if not 0 < offset <= len(out):
                raise ValueError("bad copy offset")
            for _ in range(n):
                out.append(out[-offset])
        if len(out) > size:
            raise ValueError("block overruns its size")
    if i != len(b) or len(out) != size:
        raise ValueError("truncated block")
    return bytes(out)


def proto_fields(b):
    i = 0
    while i < len(b):
        key, i = varint(b, i)
        wire = key & 7
        if wire == 0:
            value, i = varint(b, i)
        elif wire in (1, 2, 5):
            width = {1: 8, 5: 4}.get(wire)
            if wire == 2:
                width, i = varint(b, i)
            value = b[i:i + width]
            if len(value) != width:
                raise ValueError("truncated field")
            i += width
        else:
            raise ValueError("unsupported protobuf wire type")
        yield key >> 3, value


def write_request(raw):
    for key, series in proto_fields(snappy(raw)):
        if key != 1:
            continue
        labels, values, stamps = {}, [], []
        for field, part in proto_fields(series):
            if field == 1:
                label = dict(proto_fields(part))
                labels[label[1].decode()] = label[2].decode()
            elif field == 2:
                sample = dict(proto_fields(part))
                number, = struct.unpack("<d", sample.get(1, b"\0" * 8))
                values.append(number if number == number else "NaN")
                stamps.append(sample.get(2, 0))
        yield {"labels": labels, "values": values, "timestamps": stamps}


def negotiate(accept, offered):
    best = None
    for (media, version), weight in parse_accept(accept).items():
        key = f"{media};version={version}"
        if key in offered and weight > 0 and (best is None or weight > best[0]):
            best = (weight, key)
    return best[1] if best else None


def emit(record):
    print(json.dumps(record, allow_nan=False), flush=True)


def make_handler(fmt, mode, bodies, offered):
    """Build the fixture's request handler class (module level so tests can drive it)."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # pylint: disable=invalid-name
            if self.path not in ("/good", "/bad"):
                self.send_error(404)
                return
            accept = self.headers.get("Accept", "")
            if fmt == "json":
                content_type = "application/json"
            else:
                choice = negotiate(accept, offered) if mode == "negotiate" else (
                    OPENMETRICS if fmt == "openmetrics" else TEXT)
                if choice is None:
                    emit({"path": self.path, "status": 406, "accept": accept})
                    self.send_error(406)
                    return
                content_type = CONTENT_TYPES[choice]
            body = bodies["good" if self.path == "/good" else "bad"]
            try:
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError) as exc:
                # The collector dropped the connection: record it, never as a scrape.
                self.close_connection = True
                emit({"path": self.path, "status": "client_closed", "accept": accept,
                      "content_type": content_type, "error": type(exc).__name__})
                return
            emit({"path": self.path, "status": 200, "accept": accept,
                  "content_type": content_type, "sha256": hashlib.sha256(body).hexdigest()})

        def do_POST(self):  # pylint: disable=invalid-name
            if self.path != "/write":
                self.send_error(404)
                return
            size = int(self.headers.get("Content-Length", "0"))
            try:
                if not 0 < size <= MAX_BODY or self.headers.get("Content-Encoding") != "snappy":
                    raise ValueError("unexpected remote write framing")
                series = list(write_request(self.rfile.read(size)))
                emit({"path": "/write", "series": series})
            except (ValueError, KeyError, IndexError, struct.error) as exc:
                emit({"path": "/write", "error": f"remote write: {exc}"})
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_args):
            pass

    return Handler


def serve(fmt, mode, control):
    bodies = build_bodies(fmt, control)
    assert {name for _, name in socket.if_nameindex()} == {"lo"}, "fixture server is not isolated"
    offered = {OPENMETRICS, TEXT} if fmt == "openmetrics" else {TEXT}

    httpd = HTTPServer(SERVER, make_handler(fmt, mode, bodies, offered))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    emit({"event": "ready", "ifaces": sorted(name for _, name in socket.if_nameindex()),
          "fmt": fmt, "mode": mode, "control": control})
    sys.stdin.read()  # the harness closes stdin when the collector is done
    httpd.shutdown()
    return 0


# ---------------------------------------------------------------------------
# Docker orchestration.
# ---------------------------------------------------------------------------

def docker(*args, check=True, timeout=120):
    run = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout,
                         check=False)
    if check and run.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args[:3])} failed: {run.stderr.strip()[-400:]}")
    return run.stdout.strip()


def pull(ref):
    """Pull by platform digest and verify what landed."""
    docker("pull", "--platform", "linux/amd64", ref, timeout=600)
    info = json.loads(docker("image", "inspect", ref))[0]
    digest = ref.rsplit("@", 1)[1]
    if (info["Os"], info["Architecture"]) != ("linux", "amd64") or \
            not any(d.endswith("@" + digest) for d in info["RepoDigests"]):
        raise RuntimeError(f"{ref} pulled something other than the pinned linux/amd64 image")
    return info["Id"]


COMMON = ("--pull=never", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
          "--user", "65534:65534", "--log-driver", "local")


class Run:
    """Owns every container, temporary directory and image one invocation creates."""

    def __init__(self, log_dir, remove_images, ci_run_id=None):
        self.ci_run_id = ci_run_id
        self.tag = "ct-stats-" + uuid.uuid4().hex[:10]
        self.containers, self.images = [], []
        self.remove_images = remove_images
        self.tmp = Path(tempfile.mkdtemp(prefix=self.tag + "."))
        self.tmp.chmod(0o755)
        self.log_dir = Path(log_dir) if log_dir else None
        if self.log_dir:
            self.log_dir.mkdir(parents=True, exist_ok=True)

    def create(self, role, image, options, command=()):
        label = ("--label", f"myguard.run={self.tag}", "--name", f"{self.tag}-{role}")
        if self.ci_run_id:
            label += ("--label", f"{CI_RUN_LABEL}={self.ci_run_id}")
        cid = docker("create", *COMMON, *label, *options, image, *command)
        self.containers.append(cid)
        return cid

    def close(self):
        """Sweep every resource even when one removal fails; raise once at the end."""
        problems = []

        def attempt(what, call):
            try:
                return call()
            except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                problems.append(f"{what}: {exc}")
                return ""

        for cid in reversed(self.containers):
            attempt(f"remove container {cid[:12]}",
                    lambda cid=cid: docker("rm", "-fv", cid, check=False, timeout=60))
        leftovers = attempt("list leftovers", lambda: docker(
            "ps", "-aq", "--filter", f"label=myguard.run={self.tag}", check=False))
        if self.remove_images:
            for ref in self.images:
                attempt(f"remove image {ref[-12:]}",
                        lambda ref=ref: docker("image", "rm", ref, check=False, timeout=120))
        attempt("remove temporary directory", lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        if leftovers or self.tmp.exists():
            problems.append(f"left behind: {leftovers!r} {self.tmp}")
        if problems:
            raise RuntimeError("cleanup incomplete: " + "; ".join(problems))


class Fixture:
    """The fixture server process, entered into the holder's network namespace."""

    def __init__(self, holder_pid, leg, control):
        base = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "serve",
                "--fmt", leg.fmt, "--mode", leg.mode]
        if control:
            base += ["--control", control]
        if os.geteuid() == 0:
            enter = ["nsenter", f"--net=/proc/{holder_pid}/ns/net", "--"]
        else:
            enter = ["sudo", "-n", "nsenter", f"--net=/proc/{holder_pid}/ns/net",
                     "-S", str(os.getuid()), "-G", str(os.getgid()), "--"]
        self.proc = subprocess.Popen(enter + base, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True)
        self.records, self.lock = [], threading.Lock()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.proc.stdout:
            try:
                record = json.loads(line)
            except ValueError:
                continue
            with self.lock:
                self.records.append(record)

    def snapshot(self):
        with self.lock:
            return list(self.records)

    def count(self, path):
        return sum(1 for r in self.snapshot() if r.get("path") == path and r.get("status") == 200)

    def stop(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            self.proc.kill()
        self.reader.join(timeout=5)
        return self.proc.stderr.read()


def wait_for(predicate, seconds, step=0.5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return False


def save_collector_log(run, leg, logs):
    if run.log_dir:
        (run.log_dir / f"{leg.name}.collector.log").write_text(logs)


def check_collector(run, leg, scraped, running, logs):
    """Keep the full collector log, then fail when it stopped or never scraped."""
    save_collector_log(run, leg, logs)
    if not scraped or running != "true":
        raise RuntimeError(f"collector stopped or never scraped both targets:\n{logs[-1500:]}")


def run_leg(leg, control, run, images):
    """Run one collector leg and return (accept, reject, request, notes) failures."""
    image = images[leg.collector]
    cfg = run.tmp / leg.name
    cfg.mkdir()
    cfg.chmod(0o755)
    shutil.copy(CONFIGS / leg.config, cfg / leg.config)
    (cfg / leg.config).chmod(0o644)
    holder = run.create("holder-" + leg.name, images["prometheus"],
                        ("--network", "none", "--entrypoint", "/bin/sleep"), ("3600",))
    docker("start", holder)
    state = json.loads(docker("inspect", holder))[0]
    if state["HostConfig"]["NetworkMode"] != "none" or not state["State"]["Running"]:
        raise RuntimeError("holder is not a running network-less container")
    fixture = Fixture(state["State"]["Pid"], leg, control)
    failures = {"accept": [], "reject": [], "request": []}
    logs, output = "", ""
    try:
        if not wait_for(lambda: any(r.get("event") == "ready" for r in fixture.snapshot()), 20):
            raise RuntimeError("fixture server did not start: " + fixture.stop())
        ready = next(r for r in fixture.snapshot() if r.get("event") == "ready")
        if ready["ifaces"] != ["lo"]:
            raise RuntimeError(f"fixture namespace has interfaces {ready['ifaces']}")
        mounts = ["--mount", f"type=bind,source={cfg / leg.config},target={leg.config_target},readonly"]
        for path in leg.tmpfs:
            mounts += ["--tmpfs", f"{path}:rw,noexec,nosuid,nodev,size=128m,mode=1777"]
        if leg.source == "otel":
            out = run.tmp / (leg.name + ".otel.jsonl")
            out.touch()
            out.chmod(0o666)
            mounts += ["--mount", f"type=bind,source={out},target=/scratch/otel.jsonl"]
        collector = run.create(leg.name, image, ("--network", f"container:{holder}", *mounts),
                               leg.args)
        info = json.loads(docker("inspect", collector))[0]["HostConfig"]
        if info["NetworkMode"] != f"container:{holder}" or info.get("PortBindings") or \
                info["Privileged"] or not info["ReadonlyRootfs"]:
            raise RuntimeError("collector isolation flags are not as required")
        docker("start", collector)
        scraped = wait_for(lambda: fixture.count("/good") >= 4 and fixture.count("/bad") >= 4, 60)
        if scraped:
            time.sleep(3 if leg.source != "logs" else 2)  # one output flush interval
        running = docker("inspect", "--format", "{{.State.Running}}", collector)
        both = subprocess.run(["docker", "logs", collector], capture_output=True, text=True,
                              timeout=60, check=False)
        logs = both.stdout + both.stderr
        check_collector(run, leg, scraped, running, logs)
        docker("stop", "--time", "3", collector, check=False)
        if leg.source == "otel":
            output = out.read_text()
    finally:
        stderr = fixture.stop()
    records = fixture.snapshot()
    bodies = build_bodies(leg.fmt)
    expected = bodies["expected"]
    if leg.source == "sink":
        obs = observe_sink(records)
    elif leg.source == "otel":
        obs = observe_otel_text(output, expected)
    else:
        obs = observe_telegraf(logs, expected, leg.fmt)
    failures["request"] = negotiation_failures(leg, records)
    failures["accept"] = accept_failures(obs, expected, leg.has_up)
    failures["reject"] = reject_failures(obs, expected, leg.bad, bodies["corrupted"], leg.has_up)
    if (stderr or "").strip():
        failures["request"].append("fixture server stderr: " + stderr.strip()[-300:])
    if run.log_dir:
        out_dir = run.log_dir
        save_collector_log(run, leg, logs)
        (out_dir / f"{leg.name}.http.jsonl").write_text(
            "".join(json.dumps(r, allow_nan=False) + "\n" for r in records if r.get("path") != "/write"))
        (out_dir / f"{leg.name}.observed.json").write_text(json.dumps({
            "good_series": len(obs.series[GOOD]), "bad_series": len(obs.series[BAD]),
            "up": {job: sorted(set(v)) for job, v in obs.up.items()},
            "client_closed": client_closed_counts(records),
            "log_errors": sorted(obs.log_errors), "failures": failures}, sort_keys=True, indent=1))
    return failures, obs


def observe_otel_text(text, expected):
    handle, name = tempfile.mkstemp(suffix=".jsonl")
    try:
        with os.fdopen(handle, "w") as stream:
            stream.write(text)
        return observe_otel(name, expected)
    finally:
        os.unlink(name)


class Interrupted(BaseException):  # pylint: disable=invalid-name
    """SIGINT or SIGTERM arrived; unwinds through the cleanup in `cmd_run`."""

    def __init__(self, signum):
        super().__init__(signum)
        self.signum = signum


def _raise_interrupted(signum, _frame):
    raise Interrupted(signum)


def _ignore_signal(_signum, _frame):
    """During cleanup a second signal must not abort the sweep."""


def cmd_run(args):
    try:
        images = {name: validate_image(name, args.image.get(name, ref)) for name, ref in PINS.items()}
    except PinError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return EXIT_USAGE
    legs = [leg for leg in LEGS if (not args.leg or leg.name in args.leg)
            and (not args.collector or leg.collector in args.collector)]
    if not legs:
        print("FAIL: no leg selected", file=sys.stderr)
        return EXIT_USAGE
    run, code, report, signum = None, EXIT_OK, [], 0
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, _raise_interrupted)
    try:
        run = Run(args.log_dir, args.remove_images, args.ci_run_id)
        needed = {leg.collector for leg in legs} | {"prometheus"}
        for name in sorted(needed):
            # Only an image this run pulls is this run's to remove.
            if subprocess.run(["docker", "image", "inspect", images[name]], capture_output=True,
                              timeout=60, check=False).returncode != 0:
                run.images.append(images[name])
            print(f"pull {name}: {pull(images[name])}", flush=True)
        for leg in legs:
            failures, _obs = run_leg(leg, args.control, run, images)
            verdict = {k: ("GREEN" if not v else "RED") for k, v in failures.items()}
            report.append((leg.name, verdict, failures))
            print(f"{leg.name}: accept={verdict['accept']} reject={verdict['reject']} "
                  f"request={verdict['request']} ({leg.bad})", flush=True)
            for kind, items in failures.items():
                for item in items[:5]:
                    print(f"  {kind}: {item}", flush=True)
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError,
            KeyError, TypeError) as exc:
        # KeyError/TypeError: collector output or docker inspect with a missing key or wrong shape.
        print(f"HARNESS: {exc}", file=sys.stderr)
        code = EXIT_HARNESS
    except Interrupted as exc:
        signum = exc.signum
        print(f"HARNESS: stopped by signal {signum}", file=sys.stderr)
    finally:
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, _ignore_signal)
        if run is not None:
            try:
                run.close()
            except RuntimeError as exc:
                print(f"HARNESS: {exc}", file=sys.stderr)
                code = EXIT_HARNESS
    if signum:
        return 128 + signum
    if code != EXIT_OK:
        return code
    if any(f["request"] for _, _, f in report) or any(f["accept"] for _, _, f in report):
        return EXIT_ACCEPT
    if any(f["reject"] for _, _, f in report):
        return EXIT_REJECT
    return EXIT_OK


def cmd_list(_args):
    for leg in LEGS:
        print(f"{leg.name}\t{leg.fmt}\t{leg.mode}\t{leg.bad}\t{PINS[leg.collector]}")
    return EXIT_OK


def validate_image(name, ref):
    """A pin restated for `name` must be exactly PINS[name]."""
    require_pin(ref)
    if ref != PINS[name]:
        raise PinError(f"refusing {ref!r} for {name}: it is not the pin of {name}")
    return ref


def image_option(text):
    name, _, ref = text.partition("=")
    if name not in PINS or not ref:
        raise argparse.ArgumentTypeError("expected NAME=REF with a known collector name")
    try:
        validate_image(name, ref)
    except PinError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    return name, ref


def ci_run_id(text):
    if not CI_RUN_ID.fullmatch(text):
        raise argparse.ArgumentTypeError("expected an id of letters, digits, '.', '_' or '-'")
    return text


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    runner = sub.add_parser("run", help="run collector legs in Docker")
    runner.add_argument("--leg", action="append", choices=LEG_NAMES)
    runner.add_argument("--collector", action="append", choices=sorted(PINS))
    runner.add_argument("--image", action="append", type=image_option, default=[],
                        metavar="NAME=REF", help="restate a pin; any other reference is refused")
    runner.add_argument("--control", choices=CONTROLS)
    runner.add_argument("--ci-run-id", type=ci_run_id,
                        help=f"also label every container {CI_RUN_LABEL}=ID for an external cleanup step")
    runner.add_argument("--log-dir")
    runner.add_argument("--remove-images", action="store_true",
                        help="remove the images this run pulled afterwards (never a pre-existing one)")
    sub.add_parser("list", help="print the legs and their pins")
    server = sub.add_parser("serve", help="fixture server (run inside the holder namespace)")
    server.add_argument("--fmt", choices=sorted(FIXTURE_FILES), required=True)
    server.add_argument("--mode", choices=("negotiate", "explicit"), required=True)
    server.add_argument("--control", choices=CONTROLS)
    args = parser.parse_args(argv)
    if args.command == "serve":
        return serve(args.fmt, args.mode, args.control)
    if args.command == "list":
        return cmd_list(args)
    args.image = dict(args.image)
    return cmd_run(args)


if __name__ == "__main__":
    sys.exit(main())
