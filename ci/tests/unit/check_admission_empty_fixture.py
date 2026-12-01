#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Mutate the complete SHM test TU; run only its fail-open fixture.

Run extract_shm.sh first. Use a disposable container for these native controls.
The output directory retains compiler commands, full logs, dependency hashes,
binary identities and results. No shared source or build output is modified.
"""

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path


def identity(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return {"path": str(path), "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data), "mtime_ns": path.stat().st_mtime_ns}


def depfile_prerequisites(text):
    """Decode the prerequisites of a compiler-written one-rule Make depfile.

    GCC (libcpp mkdeps.cc) writes N backslashes followed by a space or tab
    as 2N+1 backslashes and that blank, "#" as "\\#" and "$" as "$$";
    other backslashes stay literal. Shell word splitting keeps "$$", so
    decode Make quoting instead.
    """
    text = text.replace("\\\n", " ")
    separator = text.find(": ")
    if separator < 0:
        separator = text.rindex(":")
    body, words, word, index = text[separator + 1:], [], [], 0
    while index < len(body):
        char = body[index]
        pair = body[index:index + 2]
        if char == "\\":
            end = index
            while end < len(body) and body[end] == "\\":
                end += 1
            run = end - index
            if end < len(body) and body[end] in " \t":
                word.append("\\" * (run // 2))
                if run % 2:
                    word.append(body[end])
                    end += 1
                index = end
                continue
            # Keep all but the last backslash; it may still quote a "#".
            word.append("\\" * (run - 1))
            index = end - 1
            pair = body[index:index + 2]
        if pair == "\\#":
            word.append("#")
            index += 2
            continue
        if pair == "$$":
            word.append("$")
            index += 2
            continue
        if char in " \t\r\n":
            if word:
                words.append("".join(word))
                word = []
        else:
            word.append(char)
        index += 1
    if word:
        words.append("".join(word))
    return words


def json_sha256(value):
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx-src", type=Path, required=True)
    parser.add_argument("--nginx-objs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    unit = Path(__file__).resolve().parent
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    cc = shlex.split(os.environ.get("CC", "cc"))
    common = ["-g", "-std=c99", "-Wall", "-Wextra", "-Werror",
              "-Wno-unused-parameter", "-pthread"]
    san = ["-O1", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
           "-fno-sanitize-recover=all"]
    strict = ["-O3", "-fstrict-aliasing", "-Wstrict-aliasing=2"]
    include_nginx = ["-I" + str(args.nginx_src / part)
                     for part in ("core", "event", "os/unix")]
    include_nginx += ["-I" + str(args.nginx_objs)]
    source = (unit / "test_shm_state.c").read_text()
    operation = "test_sketch_bump((uint32_t) phantom->node.key);"
    pointer = "*phantom = &priming_node;"
    assert source.count(operation) == source.count(pointer) == 1
    records = []

    def write_records():
        (output / "commands.json").write_text(json.dumps(records, indent=2) + "\n")

    def command(name, argv, expected=0, marker=None, env=None):
        result = subprocess.run(argv, capture_output=True, env=env, check=False)
        stdout = output / (name + ".stdout")
        stderr = output / (name + ".stderr")
        stdout.write_bytes(result.stdout)
        stderr.write_bytes(result.stderr)
        scoped_env = ({key: env[key] for key in (
            "CT_ADMISSION_FAIL_OPEN_ONLY", "ASAN_OPTIONS", "UBSAN_OPTIONS")
            if key in env} if env is not None else {})
        command_contract = {"argv": argv, "cwd": os.getcwd(),
                            "environment": scoped_env, "expected": expected,
                            "marker": marker.decode() if marker is not None else None}
        executable = (Path(argv[0]) if Path(argv[0]).is_absolute()
                      else Path(shutil.which(argv[0]) or argv[0]))
        records.append({"name": name, **command_contract,
                        "command_sha256": json_sha256(command_contract),
                        "tool": identity(executable),
                        "returncode": result.returncode,
                        "stdout": identity(stdout), "stderr": identity(stderr)})
        write_records()
        if expected == 0:
            assert result.returncode == 0, name + ": command failed"
        else:
            assert result.returncode != 0, name + ": mutant survived"
        if marker is not None:
            assert marker in result.stdout + result.stderr, name + ": wrong failure"
        return result

    def require_object_bounds_failure(name, result, test, line):
        """Accept either sanitizer's exact diagnosis of the mutated load."""
        stderr = result.stderr
        locus = f"{test}:{line}:".encode()
        function = b"test_p4_1b_fails_open_three_ways"
        asan_classes = (
            b"stack-buffer-overflow",
            b"heap-buffer-overflow",
            b"global-buffer-overflow",
            b"stack-buffer-underflow",
        )
        asan = (b"ERROR: AddressSanitizer:" in stderr
                and any(kind in stderr for kind in asan_classes))
        ubsan = (b"runtime error: load of address" in stderr
                 and b"with insufficient space for an object of type "
                     b"'ngx_rbtree_key_t'" in stderr)
        assert locus in stderr, name + ": sanitizer missed the mutated load line"
        assert function in stderr, name + ": sanitizer missed the fixture function"
        assert asan or ubsan, name + ": wrong sanitizer failure"
        records[-1]["sanitizer_oracle"] = {
            "source_locus": locus.decode(),
            "function": function.decode(),
            "accepted": "ASan bounds class or UBSan ngx_rbtree_key_t object-space load",
            "observed": "asan" if asan else "ubsan",
        }
        write_records()

    env = os.environ.copy()
    env["CT_ADMISSION_FAIL_OPEN_ONLY"] = "1"
    env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
    command("compiler", cc + ["--version"])
    # This is the compiler's actual target, not an overridden NGX_PTR_SIZE.
    width = command("ilp32-target", cc + ["-m32", "-dM", "-E", "-x", "c", "/dev/null"])
    assert b"#define __SIZEOF_POINTER__ 4\n" in width.stdout

    variants = [("san-original", source, san, None),
                ("strict-original", source, strict, None),
                ("strict-zero", source.replace(operation,
                 "test_sketch_bump((uint32_t) (phantom->node.key & 0));"),
                 strict, b"P4-1b: low-word priming must reach the literal expected hash"),
                ("strict-upper", source.replace(operation,
                 "test_sketch_bump((uint32_t) (phantom->node.key >> 32));"),
                 strict, b"P4-1b: low-word priming must reach the literal expected hash"),
                ("san-past-object", source.replace(pointer,
                 "*phantom = &priming_node + 1;"), san, b"object-bounds"),
                ("san-restored", source, san, None),
                ("strict-restored", source, strict, None)]
    for profile, flags in (("san", san), ("strict", strict)):
        command(profile + "-rbtree", cc + common + flags + include_nginx + [
            "-MD", "-MF", str(output / (profile + "-rbtree.d")), "-c",
            str(args.nginx_src / "core/ngx_rbtree.c"), "-o",
            str(output / (profile + "-rbtree.o"))])
        command(profile + "-layout", cc + common + flags + include_nginx + [
            "-I" + str(unit), "-MD", "-MF", str(output / (profile + "-layout.d")),
            "-c", str(unit / "layout_check.c"), "-o",
            str(output / (profile + "-layout.o"))])

    binaries = []
    for name, content, flags, marker in variants:
        work = output / name
        work.mkdir()
        for leaf in ("ngx_shim_shm.h", "layout_expect.h", "generated_shm.inc"):
            shutil.copy2(unit / leaf, work / leaf)
        test = work / "test_shm_state.c"
        test.write_text(content)
        binary = work / "fixture"
        profile = name.split("-", 1)[0]
        command(name + "-compile", cc + common + flags + [
            "-MD", "-MF", str(work / "fixture.d"), "-I" + str(work), str(test),
            str(output / (profile + "-rbtree.o")), "-o", str(binary)])
        binaries.append({"name": name, "source": identity(test),
                         "binary": identity(binary)})
        if name == "san-past-object":
            result = command(name + "-run", [str(binary)], 1, env=env)
            operation_line = content[:content.index(operation)].count("\n") + 1
            require_object_bounds_failure(name + "-run", result, test,
                                          operation_line)
        else:
            command(name + "-run", [str(binary)], int(marker is not None), marker,
                    env)
        if marker is None:
            assert b"0 failed" in (output / (name + "-run.stdout")).read_bytes()
        if name == "san-original":
            command("ilp32-rejection", cc + common + ["-m32", "-fsyntax-only",
                    "-I" + str(work), str(test)], 1,
                    b"this module ships 64-bit builds only")
            command("lp64-target", cc + ["-dM", "-E", "-x", "c", "/dev/null"],
                    marker=b"#define __SIZEOF_POINTER__ 8\n")
            command("dynamic-libraries", ["ldd", str(binary)])

    dependencies = set()
    for dep in output.rglob("*.d"):
        words = depfile_prerequisites(dep.read_text())
        dependencies.update(str(Path(word).resolve()) for word in words)
    manifest = {"inputs": [identity(unit / name) for name in (
        "test_shm_state.c", "check_admission_empty_fixture.py",
        "ngx_shim_shm.h", "layout_expect.h", "generated_shm.inc",
        "layout_check.c")],
        "dependencies": [identity(path) for path in sorted(dependencies)],
        "binaries": binaries, "commands": records,
        "acceptance": "LP64 fixture only; intentional ILP32 rejection retained; "
                      "no change to public runtime support; no historical sentinel safety claim"}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("admission fixture: original/mutants/restored, sanitizers and width checks passed")


if __name__ == "__main__":
    main()
