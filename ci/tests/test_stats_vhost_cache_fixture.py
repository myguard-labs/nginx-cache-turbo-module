# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Focused controls for the native cache fixture's own oracles and cleanup."""

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


def _load_fixture():
    # By path: ci/tests/unit/test_stats_vhost_cache.py shares the module name.
    spec = importlib.util.spec_from_file_location(
        "stats_vhost_cache_fixture", Path(__file__).with_name("test_stats_vhost_cache.py"))
    if spec is None or spec.loader is None:
        raise ImportError("cannot load stats_vhost_cache_fixture")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fixture = _load_fixture()


@pytest.mark.parametrize("labels", [[], ["alpha"], ["alpha", "beta"]])
def test_exports_accepts_unique_rows(monkeypatch, tmp_path, labels):
    check_exports(monkeypatch, tmp_path, labels)


def test_exports_rejects_duplicate_rows(monkeypatch, tmp_path):
    with pytest.raises(AssertionError, match="cache-native-unique-vhosts"):
        check_exports(monkeypatch, tmp_path, ["alpha", "alpha"])


@pytest.mark.parametrize("expected, zone, name", [
    ({"alpha": 2, "beta": 1}, 3, None),
    ({"alpha": 1, "beta": 1}, 3, "cache-native-counter-above-expected"),
    ({"alpha": 3, "beta": 1}, 3, "cache-native-exact-vhost-key-nodes"),
    ({"alpha": 2, "beta": 1}, 4, "cache-native-exact-zone-key-nodes"),
])
def test_exports_key_node_oracle(monkeypatch, tmp_path, expected, zone, name):
    """HG-FOR-HOST-ANOMALY: exact per-vhost and zone key_nodes_created."""
    actual = {"alpha": 2, "beta": 1}
    if name is None:
        check_exports(monkeypatch, tmp_path, list(actual), (actual, zone, expected, zone))
    else:
        with pytest.raises(AssertionError, match=name):
            check_exports(monkeypatch, tmp_path, list(actual), (actual, 3, expected, zone))


def test_exports_key_node_sum_bounded_by_zone(monkeypatch, tmp_path):
    with pytest.raises(AssertionError, match="cache-native-vhost-key-nodes-at-most-zone"):
        nodes = {"alpha": 2, "beta": 2}
        check_exports(monkeypatch, tmp_path, list(nodes), (nodes, 3, nodes, 3))


def check_exports(monkeypatch, tmp_path, labels, oracle=None):
    """oracle = (nodes, zone_nodes, expected_nodes, expected_zone)."""
    nodes, zone_nodes, expected_nodes, expected_zone = oracle or (None, 0, None, 0)
    server = object.__new__(fixture.CacheServer)
    server.port, server.root = 1, tmp_path
    server.expected = {label: {"hit": 0, "miss": 0} for label in labels}
    server.zone, server.witnesses = {"hit": 0, "miss": 0}, []
    server.errors = {}
    server.nodes, server.zone_nodes = expected_nodes, expected_zone
    zero_errors = server.expected_errors()
    rows = [{"vhost": label, "requests": {"hit": 0, "miss": 0},
             "backend_errors": zero_errors[label],
             "key_nodes_created": (nodes or {}).get(label, 0)} for label in labels]
    values = {"vhosts": rows, "hits": 0, "misses": 0, "vhost_registry_drops": 0,
              "key_nodes_created": zone_nodes}
    body = json.dumps(values).encode()
    # The canned counters never move: read once instead of waiting for them.
    monkeypatch.setattr(fixture, "SETTLE_DEADLINE", 0)
    monkeypatch.setattr(fixture, "raw", lambda *args, **kwargs: (200, body, {}))
    monkeypatch.setattr(fixture, "frozen_bodies", lambda *args: {"json": body, "prometheus": body})
    server.exports()


@pytest.mark.parametrize("failure", [None, 0, 1])
def test_lifecycle_closes_held_connections(monkeypatch, failure):
    connections = []
    events = []

    class Connection:
        def close(self):
            events.append(("close", connections.index(self)))

    class Server:
        def __init__(self, *args):
            self.process = SimpleNamespace(pid=10)
            self.reloads = 0

        def configure(self, *args):
            pass

        def start(self):
            return {"zone": {"registry": {"slots": []}}}

        def request(self, *args, **kwargs):
            pass

        def reload(self, *args):
            self.reloads += 1
            return {"pid": self.reloads, "cycle_pool": str(self.reloads)}

        def exports(self):
            pass

        def hold(self, path):
            connection = Connection()
            connections.append(connection)
            return connection

        def complete(self, connection, *args):
            index = connections.index(connection)
            if index == failure:
                raise TimeoutError("completion failed")
            connection.close()

        def snapshot(self):
            return {"zone": {"registry": {"slots": []}}}

        def stop(self):
            events.append(("stop",))

    monkeypatch.setattr(fixture, "CacheServer", Server)
    monkeypatch.setattr(fixture, "children", lambda pid: {1})
    monkeypatch.setattr(fixture, "wait_for", lambda *args: None)
    args = SimpleNamespace(require_pool_retirement_log=False)
    if failure is None:
        fixture.lifecycle(args)
    else:
        with pytest.raises(TimeoutError, match="completion failed"):
            fixture.lifecycle(args)
    assert events == [("close", 0), ("close", 1), ("stop",)]
