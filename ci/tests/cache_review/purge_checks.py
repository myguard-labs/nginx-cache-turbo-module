"""Compile existing unit doubles against the production PURGE implementation."""

import pathlib
import shutil
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def build(directory):
    unit = ROOT / "ci/tests/unit"
    local = directory / "ci/tests/unit"
    local.mkdir(parents=True)
    (directory / "src").symlink_to(ROOT / "src", target_is_directory=True)
    shutil.copyfile(
        unit / "test_purge_digest_order.c", local / "test_purge_digest_order.c"
    )
    script = local / "extract_purge_digest_order.sh"
    shutil.copyfile(unit / script.name, script)
    subprocess.run(["bash", str(script)], check=True)
    binary = directory / "purge"
    subprocess.run(
        [
            "cc",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I",
            str(local),
            "-I",
            str(unit),
            str(HERE / "purge_cases.c"),
            "-o",
            str(binary),
        ],
        check=True,
    )
    return binary


class Purge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = cls.enterClassContext(tempfile.TemporaryDirectory())
        cls.binary = build(pathlib.Path(temp))

    def check_case(self, name):
        proc = subprocess.run(
            [str(self.binary), name], text=True, capture_output=True, check=False
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_L1_cold_peer(self):
        self.check_case("L1")

    def test_L2_walk_launch(self):
        self.check_case("L2-launch")

    def test_L2_walk_allocation(self):
        self.check_case("L2-allocation")
