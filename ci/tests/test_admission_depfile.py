# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Decode compiler depfiles for the admission fixture's dependency manifest."""
import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parent / "unit/check_admission_empty_fixture.py"
SPEC = importlib.util.spec_from_file_location("admission_fixture", SOURCE)
assert SPEC is not None and SPEC.loader is not None
fixture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixture)


def test_decodes_make_quoting():
    text = "out.o: /a$$b/x.c /c\\ d/y.h \\\n /e\\#f/z.h\n"
    assert fixture.depfile_prerequisites(text) == ["/a$b/x.c", "/c d/y.h", "/e#f/z.h"]
    assert fixture.depfile_prerequisites("o.o: /g\\\th/x.c y.h\n") == ["/g\th/x.c", "y.h"]


@pytest.mark.parametrize(
    ("encoded", "decoded"),
    [
        (r"/a\\\ b/x.c", [r"/a\ b/x.c"]),
        (r"/a\\\\\ b/x.c", [r"/a\\ b/x.c"]),
        (r"/a\\ b/x.c", ["/a\\", "b/x.c"]),
        (r"/a\\#b/x.c", [r"/a\#b/x.c"]),
        (r"/a\b/x.c", [r"/a\b/x.c"]),
        (r"/a\\b/x.c", [r"/a\\b/x.c"]),
        ("/a\\\\\\\tb/x.c", ["/a\\\tb/x.c"]),
        ("/a\u3000b/x.c /c\x0bd.h", ["/a\u3000b/x.c", "/c\x0bd.h"]),
    ],
)
def test_decodes_backslash_runs(encoded, decoded):
    assert fixture.depfile_prerequisites("o.o: " + encoded + "\n") == decoded


def test_plain_paths_and_empty_rule():
    assert fixture.depfile_prerequisites("o.o: a.c b.h\n") == ["a.c", "b.h"]
    assert fixture.depfile_prerequisites("o.o:\n") == []


@pytest.mark.parametrize(
    "name",
    [
        "admission$run",
        "admission run",
        "admission\trun",
        "plain",
        r"back\ slash",
        r"back\\ slash",
        r"back\#hash",
        r"back\slash",
        "wide\u3000space",
    ],
)
def test_compiler_depfile_round_trip(tmp_path, name):
    compiler = shutil.which("cc") or shutil.which("gcc")
    if compiler is None:
        pytest.skip("no C compiler for a real depfile")
    directory = tmp_path / name
    directory.mkdir()
    (directory / "fixture.h").write_text("#define FIXTURE 1\n")
    (directory / "fixture.c").write_text('#include "fixture.h"\nint value = FIXTURE;\n')
    depfile = directory / "fixture.d"
    subprocess.run([compiler, "-MD", "-MF", str(depfile), "-I" + str(directory), "-c",
                    str(directory / "fixture.c"), "-o", str(directory / "fixture.o")],
                   check=True)
    text = depfile.read_text()
    escaped_source = str(directory / "fixture.c").replace("\t", "\\\t")
    if "\t" in name and escaped_source not in text:
        pytest.skip("compiler writes prerequisite tabs unescaped; GCC escapes them")
    words = fixture.depfile_prerequisites(text)
    assert str(directory / "fixture.c") in words
    assert str(directory / "fixture.h") in words
    assert all(Path(word).exists() for word in words)
