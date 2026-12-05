# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Focused controls for the live outage fixture."""

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


def load_fixture():
    # The native unit driver has the same basename as this live fixture.
    spec = importlib.util.spec_from_file_location(
        "backend_outage_fixture", Path(__file__).with_name("test_backend_outage_log.py"))
    if spec is None or spec.loader is None:
        raise ImportError("cannot load backend outage fixture")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fixture = load_fixture()


@pytest.mark.parametrize(("euid", "user_args"), [(0, ["-u", "nobody"]), (1000, [])])
def test_memcached_command(monkeypatch, tmp_path, euid, user_args):
    monkeypatch.setattr(fixture.os, "geteuid", lambda: euid)
    monkeypatch.setattr(fixture.shutil, "which", lambda binary: f"/test-bin/{binary}")
    daemon = fixture.Daemon("memcached", 12000, tmp_path)
    assert daemon.command() == [
        "/test-bin/memcached", "-l", "127.0.0.1", "-p", "12000", "-U", "0", *user_args,
    ]


def set_page_size(monkeypatch, page_size):
    sysconf = fixture.os.sysconf
    monkeypatch.setattr(fixture.os, "sysconf",
                        lambda name: page_size if name == "SC_PAGE_SIZE" else sysconf(name))


@pytest.mark.parametrize(("page_size", "zone_size"), [(4096, 32768), (16384, 131072),
                                                    (65536, 524288)])
def test_fixture_uses_eight_system_pages(monkeypatch, tmp_path, page_size, zone_size):
    set_page_size(monkeypatch, page_size)
    server = object.__new__(fixture.OutageServer)
    server.port, server.origin_port, server.dead_origin = 12001, 12002, 12003
    server.redis_port, server.memcached_port = 12004, 12005
    server.root, server.config = tmp_path, tmp_path / "nginx.conf"
    server.args = SimpleNamespace(module=None)
    server.configure()
    assert f"cache_turbo_zone name=tiny {zone_size};" in server.config.read_text()


@pytest.mark.parametrize(("label", "backend"), [("redisv", "redis"), ("mcv", "memcached")])
def test_healthy_probe_does_not_store(monkeypatch, tmp_path, label, backend):
    server = object.__new__(fixture.OutageServer)
    server.port, server.origin_port, server.dead_origin = 12001, 12002, 12003
    server.redis_port, server.memcached_port = 12004, 12005
    server.root, server.config = tmp_path, tmp_path / "nginx.conf"
    server.args = SimpleNamespace(module=None)
    server.configure()
    events = []
    server.failures = lambda _label, _backend: 0
    daemon = SimpleNamespace(up=lambda: events.append("up"), down=lambda: events.append("down"))
    monkeypatch.setattr(fixture, "expect", lambda _server, host, path: events.append((host, path)))
    monkeypatch.setattr(fixture, "outage_cycle", lambda *_args: events.append("outage"))
    fixture.scenario_l2(server, daemon, label, backend)
    assert events == ["up", (label, f"/healthy/{backend}"), "down", "outage"]

    config = server.config.read_text().split(f"server_name {label}.test;", 1)[1]
    locations = config.split("server {", 1)[0].split("location /")[1:]
    probe, = (location for location in locations if location.startswith("healthy/"))
    regular, = (location for location in locations if location.startswith("x/"))
    assert f"cache_turbo_{backend} " in probe
    assert "cache_turbo_no_store 1;" in probe
    assert f"cache_turbo_{backend} " in regular
    assert "cache_turbo_no_store" not in regular


@pytest.mark.parametrize(("page_size", "registered", "drops", "failure"), [
    (4096, 6, 2, None),
    (4096, 8, 0, "tiny-zone-default-registry-saturated"),
    (16384, 8, 0, None),
    (65536, 6, 2, None),
    (16384, 6, 1, "tiny-zone-refuses-only-configured-identities"),
])
def test_tiny_zone_oracle(monkeypatch, page_size, registered, drops, failure):
    set_page_size(monkeypatch, page_size)
    statuses = iter((["MISS"], ["HIT"]))
    labels = fixture.TINY_IDENTITIES[:registered]
    export = {"vhosts": [{"vhost": label} for label in labels],
              "vhost_registry_drops": drops, "entries": 1}

    def raw(_port, path, *, host):
        if host == "tiny0.test":
            return 200, ("origin-body:" + path).encode(), {"x-ct-status": next(statuses)}
        assert host == "adm.test" and path == "/tiny-stats"
        return 200, json.dumps(export).encode(), {}

    monkeypatch.setattr(fixture, "raw", raw)
    server = SimpleNamespace(port=12000)
    if failure:
        with pytest.raises(AssertionError, match=failure):
            fixture.scenario_small_zone(server)
    else:
        assert fixture.scenario_small_zone(server) == {
            "statuses": ["MISS", "HIT"], "registered": registered, "drops": drops,
        }
