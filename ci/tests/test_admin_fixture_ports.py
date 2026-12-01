# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Admin fixtures take their ports from the shared registry; capacity docroot is traversable."""

import ast
import importlib.util
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools"
ADMIN = TOOLS / "areas/admin.py"


def _registry():
    spec = importlib.util.spec_from_file_location("nginx_config_ports", TOOLS / "nginx_config.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.PORT_OFFSETS


def test_no_raw_port_offsets_in_admin_areas():
    tree = ast.parse(ADMIN.read_text())
    raw = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)
        and isinstance(node.left, ast.Attribute) and node.left.attr == "port"
        and isinstance(node.right, ast.Constant) and isinstance(node.right.value, int)
    ]
    assert not raw, f"unregistered literal port offsets at admin.py lines {raw}"


def test_admin_fixture_offsets_registered_and_unique():
    offsets = _registry()
    names = ("admin_zone_names", "admin_reload", "admin_capacity", "admin_capacity_origin")
    assert all(name in offsets for name in names)
    values = [offsets[name] for name in names]
    assert len(set(values)) == 4
    assert len(set(offsets.values())) == len(offsets), "registry offsets collide"


def test_capacity_docroot_is_world_traversable():
    tree = ast.parse(ADMIN.read_text())
    (func,) = [n for n in ast.walk(tree)
               if isinstance(n, ast.FunctionDef) and n.name == "test_admin_stats_capacity"]
    modes = [
        call.args[0].value
        for call in ast.walk(func)
        if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
        and call.func.attr == "chmod" and call.args and isinstance(call.args[0], ast.Constant)
    ]
    assert 0o755 in modes, "capacity docroot must be traversable by dropped-privilege workers"
