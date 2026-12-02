#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Exercise benchmark listener selection without running the benchmark workload."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class ZipfbenchPorts(unittest.TestCase):
    def run_fixture(self, value):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            record = root / "conf"
            (root / "nginx").write_text(
                '#!/bin/sh\ncp "$4" "$RECORD"\n', encoding="utf-8"
            )
            (root / "curl").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            (root / "sleep").write_text(
                "#!/bin/sh\n/bin/sleep 0.001\n", encoding="utf-8"
            )
            for name in ("nginx", "curl", "sleep"):
                (root / name).chmod(0o755)
            env = {
                **os.environ,
                "PATH": tmp + os.pathsep + os.environ["PATH"],
                "RECORD": str(record),
            }
            env.pop("ZIPFBENCH_PORT", None)
            if value is not None:
                env["ZIPFBENCH_PORT"] = value
            result = subprocess.run(
                [
                    "bash",
                    str(ROOT / "ci/tools/zipfbench.sh"),
                    str(root / "nginx"),
                    str(root / "module"),
                ],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            return result, record.read_text() if record.exists() else None

    def test_defaults_override_and_boundaries(self):
        for value, port in (
            (None, 19320),
            ("19328", 19328),
            ("1", 1),
            ("65534", 65534),
            ("00042", 42),
        ):
            with self.subTest(value=value):
                result, conf = self.run_fixture(value)
                self.assertNotEqual(result.returncode, 0)  # fake server never starts
                self.assertIsNotNone(conf, result.stderr)
                self.assertIn(f"listen 127.0.0.1:{port};", conf)
                self.assertIn(f"listen 127.0.0.1:{port + 1};", conf)

    def test_bad_values_fail_before_server(self):
        for value in ("", "x", "1+2", "-1", "0", "65535", "999999999999999999999"):
            with self.subTest(value=value):
                result, conf = self.run_fixture(value)
                self.assertNotEqual(result.returncode, 0)
                self.assertIsNone(conf)
                self.assertIn("ZIPFBENCH_PORT", result.stderr)


if __name__ == "__main__":
    unittest.main()
