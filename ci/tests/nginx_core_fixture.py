"""Load only verified skeleton helpers, without writing to the shared tree."""

import atexit
import importlib.util
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ci/tools"))

from nginx_core import verified_tools

_snapshot = TemporaryDirectory()
atexit.register(_snapshot.cleanup)
TOOLS = verified_tools(Path(_snapshot.name))


def load_helper(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with patch.object(sys, "dont_write_bytecode", True):
        spec.loader.exec_module(module)
    return module
