"""Exercise the log pipelines of the suite wrappers with inert output producers."""

import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PRODUCER = r'printf "OUT\0\n"; printf "ERR\0\n" >&2; exit "$0"'


def pipelines():
    found = {}
    for name in ("observed-suite.sh", "asan-soak.sh"):
        text = (ROOT / "ci/tools" / name).read_text()
        found[name], = re.findall(r"bash -c '([^']*\btee\b[^']*)' suite ", text)
    return found


class RuntimeLogCaptureTest(unittest.TestCase):
    def test_capture_and_failure_propagation(self):
        for name, body in pipelines().items():
            for status in (0, 23):
                with self.subTest(script=name, status=status), \
                        tempfile.TemporaryDirectory() as directory:
                    log = Path(directory, "runtime suite.log")
                    result = subprocess.run(
                        ["bash", "-c", body, "suite", log, "bash", "-c", PRODUCER, str(status)],
                        capture_output=True, check=False)
                    self.assertEqual(result.returncode, status)
                    self.assertEqual(log.read_bytes(), b"OUT\0\nERR\0\n")
                    # Eight groups would mix their lines in the job log.
                    self.assertEqual(result.stdout,
                                     b"" if name == "observed-suite.sh" else log.read_bytes())
                    self.assertEqual(result.stderr, b"")

    def test_tee_failure_is_blocking(self):
        for name, body in pipelines().items():
            with self.subTest(script=name):
                result = subprocess.run(["bash", "-c", body, "suite", "/dev/full", "echo", "x"],
                                        capture_output=True, check=False)
                self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
