#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Exercise the actual abort-soak workflow commands with a failing stub."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


class AbortWorkflow(unittest.TestCase):
    def test_abort_step_and_failure_propagation(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/asan.yml").read_text())
        job = workflow["jobs"]["asan"]
        job["env"] = {k: str(v) for k, v in job["env"].items()}
        step = next(s for s in job["steps"] if "ABORT=1" in s.get("run", ""))
        self.assertEqual(
            job["env"]["ASAN_OPTIONS"], "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        )
        self.assertNotIn("continue-on-error", step)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            stub = tmp / "bash"
            stub.write_text(
                "#!/usr/bin/python3\nimport json, os, sys\n"
                'data = [os.environ.get("ABORT"), '
                'os.environ.get("ABORT_PORT_BASE"), sys.argv[1:]]\n'
                'open(os.environ["RECORD"], "w").write(json.dumps(data))\n'
                'sys.exit(int(os.environ["STUB_STATUS"]))\n'
            )
            stub.chmod(0o755)
            env = {
                **os.environ,
                **job["env"],
                "SERVER_BINARY": "/build/nginx",
                "PATH": str(tmp),
                "RECORD": str(tmp / "record"),
            }
            for status in (0, 1, 17):
                env["STUB_STATUS"] = str(status)
                proc = subprocess.run(
                    ["/bin/bash", "-e", "-o", "pipefail", "-c", step["run"]],
                    cwd=ROOT,
                    env=env,
                    check=False,
                )
                self.assertEqual(proc.returncode, status)
                abort, port, args = json.loads((tmp / "record").read_text())
                self.assertEqual((abort, port), ("1", str(job["env"]["TEST_BASE_PORT"])))
                self.assertEqual(args[0], "ci/tools/soak.sh")
                self.assertEqual(args[-1], "90")
                self.assertEqual(args[1], "/build/nginx")


if __name__ == "__main__":
    unittest.main()
