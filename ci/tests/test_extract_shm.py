"""Inert fixtures for the maintained SHM extractor's runtime object binding."""

import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "extract_shm_capture", ROOT / "ci/coverage/gate/capture.py"
)
if SPEC is None or SPEC.loader is None:
    raise ImportError("cannot load extract_shm_capture")
capture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(capture)


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True) + "\n")


def same_mtime_write(path, data):
    times = path.stat()
    path.write_bytes(data)
    os.utime(path, ns=(times.st_atime_ns, times.st_mtime_ns))


@pytest.fixture(name="extractor")
def _extractor_fixture(tmp_path):
    root = tmp_path / "module with spaces"
    unit = root / "ci/tests/unit"
    unit.mkdir(parents=True)
    shutil.copytree(ROOT / "src", root / "src")
    for name in ("extract_shm.sh", "test_shm_state.c"):
        shutil.copy2(ROOT / "ci/tests/unit" / name, unit / name)
    gate = root / "ci/coverage/gate"
    gate.mkdir(parents=True)
    for name in ("capture.py", "seal.py"):
        shutil.copy2(ROOT / "ci/coverage/gate" / name, gate / name)
    tree = tmp_path / "fresh runtime with spaces"
    src = tree / "src"
    src.mkdir(parents=True)
    objs = tree / "objs"
    obj = objs / "addon/src/ngx_http_cache_turbo_module.o"
    obj.parent.mkdir(parents=True)
    # These are deliberately inert bytes, never a host-built/executed object.
    obj.write_bytes(b"fresh runtime object witness\n")
    notes = obj.with_suffix(".gcno")
    notes.write_bytes(b"fresh notes witness\n")
    header = objs / "ngx_auto_config.h"
    header.write_text("#define NGX_TEST_CONFIG 1\n")
    bindir = tmp_path / "tools with spaces"
    bindir.mkdir()
    compiler = bindir / "cc"
    compiler.write_text("#!/bin/sh\necho 'inert compiler must not run' >&2\nexit 91\n")
    compiler.chmod(0o755)
    pahole = bindir / "pahole"
    pahole.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "if sys.argv[1:] == ['--version']:\n"
        "    print(os.environ.get('SHM_PAHOLE_VERSION', 'v1.31'))\n"
        "    raise SystemExit(0)\n"
        "with Path(os.environ['SHM_CALLS']).open('a') as stream:\n"
        "    stream.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "if sys.argv[1:5] != ['-F', 'dwarf', '-C', 'ngx_http_cache_turbo_node_t']:\n"
        "    raise SystemExit(92)\n"
        "obj = Path(sys.argv[5])\n"
        "if not obj.is_file():\n"
        "    raise SystemExit(93)\n"
        "if os.environ.get('SHM_REPLACE'):\n"
        "    target = Path(os.environ['SHM_REPLACE'])\n"
        "    target.write_bytes(b'replaced during pahole\\n')\n"
        "if (os.environ.get('SHM_SIZE', '200') != 'empty'\n"
        "        and not obj.read_bytes().startswith(b'no size')):\n"
        "    print('struct { /* size: ' + os.environ.get('SHM_SIZE', '200') + ', cachelines: 4 */ };')\n"
        "if os.environ.get('SHM_REJECT_BAD_DWARF') and obj.read_bytes().startswith(b'bad dwarf'):\n"
        "    text = os.environ.get('SHM_PAHOLE_ERROR_TEXT', 'unreadable dwarf witness')\n"
        "    if obj.read_bytes().startswith(b'bad dwarf alt'):\n"
        "        text = os.environ.get('SHM_PAHOLE_ERROR_TEXT_ALT', text)\n"
        "    print(text,\n"
        "          file=sys.stderr)\n"
        "    raise SystemExit(37)\n"
        "if os.environ.get('SHM_PAHOLE_ERROR'):\n"
        "    print(os.environ.get('SHM_PAHOLE_ERROR_TEXT', 'pahole witness error'),\n"
        "          file=sys.stderr)\n"
        "    raise SystemExit(37)\n"
    )
    pahole.chmod(0o755)
    run = tmp_path / "capture with spaces"
    (run / "records").mkdir(parents=True)
    (run / "logs").mkdir()
    source = root / "src/ngx_http_cache_turbo_module.c"
    module_header = root / "src/ngx_http_cache_turbo_module.h"
    entry = {
        "source": str(source),
        "directory": str(tree),
        "arguments": [
            str(compiler),
            "--coverage",
            "-g",
            "-c",
            str(source),
            "-o",
            str(obj),
        ],
        "output": str(obj),
        "notes": str(notes),
        "counters": str(obj.with_suffix(".gcda")),
        "kind": "object",
        "report_sources": [str(source)],
        "zero_branch_allowed": False,
        "link_only": [],
    }
    configure_source = tree / "configure"
    configure_source.write_text("inert configure input\n")
    configure = {
        "directory": str(tree),
        "arguments": ["./configure", "--with-debug"],
        "inputs": {str(configure_source): capture._hash(configure_source)},
        "generated": [str(header)],
    }
    plan = {
        "source_root": str(root),
        "profiles": [
            {
                "id": "runtime",
                "configure": configure,
                "compiles": [entry],
            }
        ],
        "tools": {
            "compiler": {"path": str(compiler), "sha256": capture._hash(compiler)}
        },
    }
    result = {"argv": entry["arguments"], "directory": str(tree), "returncode": 0}
    for stream in ("stdout", "stderr"):
        log = run / "logs" / stream
        log.write_bytes(b"")
        result[stream] = str(log)
        result[stream + "_sha256"] = capture._hash(log)
    record = {
        "entry": entry,
        "phase": "runtime",
        "result": result,
        "dependencies": [
            {str(p): capture._hash(p) for p in (source, module_header, header)},
            [],
            [],
        ],
        "output": capture._hash(obj),
        "notes": capture._hash(notes),
    }
    receipt = (
        run / "records" / ("compile-" + capture._key(["runtime", entry]) + ".json")
    )
    write_json(receipt, record)
    state = run / "state.json"
    write_json(state, {"plan": plan, "plan_hash": capture._key(plan)})
    config_result = dict(result, argv=configure["arguments"])
    for stream in ("stdout", "stderr"):
        log = run / "logs" / ("configure-" + stream)
        log.write_bytes(b"")
        config_result[stream] = str(log)
        config_result[stream + "_sha256"] = capture._hash(log)
    probe_result = dict(config_result, returncode=1)
    for stream in ("stdout", "stderr"):
        log = run / "logs" / ("probe-" + stream)
        log.write_bytes(b"")
        probe_result[stream] = str(log)
        probe_result[stream + "_sha256"] = capture._hash(log)
    probe_receipt = run / "records/configure-probe.json"
    write_json(probe_receipt, {"result": probe_result, "source": None, "outputs": []})
    config_record = {
        "entry": configure,
        "result": config_result,
        "generated": {str(header): capture._hash(header)},
        "probes": [str(probe_receipt)],
    }
    config_receipt = (
        run
        / "records"
        / ("configure-" + capture._key(["runtime", configure]) + ".json")
    )
    write_json(config_receipt, config_record)
    # A usable old-build object is always present, including rejection cases.
    decoy = root / ".build/nginx-old/objs/addon/src/ngx_http_cache_turbo_module.o"
    decoy.parent.mkdir(parents=True)
    decoy.write_bytes(b"old build decoy\n")
    call_log_path = tmp_path / "pahole-calls.jsonl"
    env = {
        "PATH": str(bindir) + os.pathsep + "/usr/bin:/bin",
        "LC_ALL": "C",
        "CT_COVERAGE_CAPTURE": str(run),
        "NGINX_SRC": str(src),
        "NGINX_OBJS": str(objs),
        "SHM_CALLS": str(call_log_path),
    }
    return {
        "root": root,
        "unit": unit,
        "obj": obj,
        "notes": notes,
        "header": header,
        "source": source,
        "module_header": module_header,
        "tree": tree,
        "compiler": compiler,
        "pahole": pahole,
        "decoy": decoy,
        "record": record,
        "receipt": receipt,
        "plan": plan,
        "state": state,
        "config_source": configure_source,
        "config_record": config_record,
        "config_receipt": config_receipt,
        "probe_receipt": probe_receipt,
        "env": env,
        "calls": call_log_path,
    }


def run_extractor(fixture):
    done = subprocess.run(
        ["/bin/bash", str(fixture["unit"] / "extract_shm.sh")],
        cwd=fixture["unit"],
        env=fixture["env"],
        capture_output=True,
        text=True,
        check=False,
    )
    fixture["done"] = done
    return done


def calls(fixture):
    if not fixture["calls"].exists():
        return []
    return [json.loads(line) for line in fixture["calls"].read_text().splitlines()]


def test_fixture_plan_has_producer_admission_shape(extractor):
    """The fixture tracks capture.py admission: exact compile keys, ./configure."""
    plan = extractor["plan"]
    (profile,) = plan["profiles"]
    (compile_entry,) = profile["compiles"]
    assert set(compile_entry) == {
        "source", "directory", "arguments", "output", "kind", "notes", "counters",
        "report_sources", "zero_branch_allowed", "link_only",
    }
    assert profile["configure"]["arguments"][0] == "./configure"


def test_configure_and_compile_receipts_use_distinct_logs(extractor):
    for stream in ("stdout", "stderr"):
        assert (
            extractor["record"]["result"][stream]
            != extractor["config_record"]["result"][stream]
        )


@pytest.mark.parametrize("size", [129, 200, 256])
def test_fresh_runtime_object_with_spaces(extractor, size):
    extractor["env"]["SHM_SIZE"] = str(size)
    done = run_extractor(extractor)
    assert done.returncode == 0, done.stderr
    assert calls(extractor) == [
        ["-F", "dwarf", "-C", "ngx_http_cache_turbo_node_t", str(extractor["obj"])]
    ]
    generated = (extractor["unit"] / "generated_shm.inc").read_text()
    assert "ngx_http_cache_turbo_shm_lookup(" in generated
    assert str(extractor["source"].parent / "ngx_http_cache_turbo_shm.c") in generated


@pytest.mark.parametrize("size", [0, 128, 257, "empty"])
def test_size_bounds_and_missing_measurement(extractor, size):
    extractor["env"]["SHM_SIZE"] = str(size)
    done = run_extractor(extractor)
    assert done.returncode == 1
    expected = "could not measure" if size == "empty" else "256B slab class"
    assert expected in done.stderr
    assert len(calls(extractor)) == 1
    assert not (extractor["unit"] / "generated_shm.inc").exists()


@pytest.mark.parametrize(
    "change",
    [
        "missing-object",
        "empty-object",
        "unreadable-object",
        "directory-object",
        "symlink-object",
        "stale-object",
        "stale-notes",
        "stale-source",
        "stale-header",
        "stale-module-header",
        "missing-receipt",
        "missing-state",
        "bad-plan-hash",
        "wrong-phase",
        "wrong-entry",
        "wrong-output-hash",
        "wrong-notes-hash",
        "wrong-argv",
        "wrong-cwd",
        "compiler-error",
        "compiler-changed",
        "log-changed",
        "source-omitted",
        "header-omitted",
        "module-header-omitted",
        "malformed-dependency-shape",
        "missing-nginx-src",
        "missing-nginx-objs",
        "old-nginx-src",
        "old-nginx-objs",
        "alias-nginx-objs",
        "symlink-nginx-objs",
        "undeclared-object",
        "duplicate-object",
        "wrong-source",
        "wrong-kind",
        "wrong-directory",
        "wrong-compiler",
        "wrong-source-root",
        "unlisted-config",
        "malformed-receipt",
        "duplicate-json-key",
        "missing-config-receipt",
        "wrong-config-entry",
        "config-result-error",
        "config-argv",
        "config-cwd",
        "stale-config-input",
        "stale-config-header-receipt",
        "empty-config-probes",
        "missing-config-probe",
        "stale-config-probe-log",
        "configure-active",
        "configure-invalid",
    ],
)
def test_fresh_object_rejections_cannot_use_old_build(extractor, change):
    f = extractor
    record, plan = f["record"], f["plan"]
    runtime = plan["profiles"][0]
    entry = runtime["compiles"][0]
    if change == "missing-object":
        f["obj"].unlink()
    elif change == "empty-object":
        f["obj"].write_bytes(b"")
    elif change == "unreadable-object":
        if os.geteuid() == 0:
            pytest.skip("root can read objects without permission bits")
        f["obj"].chmod(0)
    elif change == "directory-object":
        f["obj"].unlink()
        f["obj"].mkdir()
    elif change == "symlink-object":
        f["obj"].unlink()
        f["obj"].symlink_to(f["decoy"])
    elif change in (
        "stale-object",
        "stale-notes",
        "stale-source",
        "stale-header",
        "stale-module-header",
    ):
        name = change.removeprefix("stale-").replace("-", "_")
        path = f["obj" if name == "object" else name]
        same_mtime_write(path, path.read_bytes() + b"\n/* stale */\n")
    elif change == "missing-receipt":
        f["receipt"].unlink()
    elif change == "missing-state":
        f["state"].unlink()
    elif change == "bad-plan-hash":
        write_json(f["state"], {"plan": plan, "plan_hash": "0" * 64})
    elif change == "wrong-phase":
        record["phase"] = "unit"
    elif change == "wrong-entry":
        record["entry"] = dict(entry, id="forged")
    elif change in ("wrong-output-hash", "wrong-notes-hash"):
        record["output" if change == "wrong-output-hash" else "notes"] = "0" * 64
    elif change == "wrong-argv":
        record["result"]["argv"] = [str(f["compiler"]), "--version"]
    elif change == "wrong-cwd":
        record["result"]["directory"] = str(f["root"])
    elif change == "compiler-error":
        record["result"]["returncode"] = 37
    elif change == "compiler-changed":
        same_mtime_write(f["compiler"], b"changed compiler\n")
    elif change == "log-changed":
        Path(record["result"]["stderr"]).write_bytes(b"compiler error\n")
    elif change in ("source-omitted", "header-omitted", "module-header-omitted"):
        del record["dependencies"][0][
            str(f[change.removesuffix("-omitted").replace("-", "_")])
        ]
    elif change == "malformed-dependency-shape":
        record["dependencies"] = record["dependencies"][:2]
    elif change.startswith("missing-nginx-"):
        del f["env"][change.removeprefix("missing-").upper().replace("-", "_")]
    elif change in ("old-nginx-src", "old-nginx-objs"):
        f["env"][change.removeprefix("old-").upper().replace("-", "_")] = str(
            f["root"] / ".build/nginx-old" / change.rsplit("-", 1)[1]
        )
    elif change == "alias-nginx-objs":
        f["env"]["NGINX_OBJS"] += "/../objs"
    elif change == "symlink-nginx-objs":
        alias = f["tree"] / "alias"
        alias.symlink_to(f["tree"] / "objs", target_is_directory=True)
        f["env"]["NGINX_OBJS"] = str(alias)
    elif change == "undeclared-object":
        runtime["compiles"] = []
    elif change == "duplicate-object":
        runtime["compiles"].append(dict(entry))
    elif change in ("wrong-source", "wrong-kind", "wrong-directory", "wrong-compiler"):
        if change == "wrong-compiler":
            entry["arguments"][0] = "/bin/false"
        else:
            field = change.removeprefix("wrong-")
            entry[field] = {
                "source": str(f["module_header"]),
                "kind": "binary",
                "directory": str(f["root"]),
            }[field]
    elif change == "wrong-source-root":
        plan["source_root"] = str(f["tree"])
    elif change == "unlisted-config":
        runtime["configure"]["generated"] = []
    elif change == "malformed-receipt":
        f["receipt"].write_text('{"entry":')
    elif change == "duplicate-json-key":
        f["receipt"].write_text('{"phase":"runtime",' + json.dumps(record)[1:])
    elif change == "missing-config-receipt":
        f["config_receipt"].unlink()
    elif change == "wrong-config-entry":
        f["config_record"]["entry"] = dict(
            runtime["configure"], directory=str(f["root"])
        )
    elif change == "config-result-error":
        f["config_record"]["result"]["returncode"] = 37
    elif change == "config-argv":
        f["config_record"]["result"]["argv"] = ["wrong"]
    elif change == "config-cwd":
        f["config_record"]["result"]["directory"] = str(f["root"])
    elif change == "stale-config-input":
        same_mtime_write(f["config_source"], b"stale configure input\n")
    elif change == "stale-config-header-receipt":
        f["config_record"]["generated"][str(f["header"])] = "0" * 64
    elif change == "empty-config-probes":
        f["config_record"]["probes"] = []
    elif change == "missing-config-probe":
        f["probe_receipt"].unlink()
    elif change == "stale-config-probe-log":
        Path(json.loads(f["probe_receipt"].read_text())["result"]["stderr"]).write_text(
            "stale probe log"
        )
    elif change in ("configure-active", "configure-invalid"):
        write_json(f["state"].parent / (change + ".json"), {"phase": "runtime"})
    else:
        raise AssertionError(change)
    if change == "unlisted-config":
        f["config_receipt"] = f["config_receipt"].with_name(
            "configure-" + capture._key(["runtime", runtime["configure"]]) + ".json"
        )
        f["config_record"]["generated"] = {}
    if change != "missing-config-receipt":
        write_json(f["config_receipt"], f["config_record"])
    if change not in ("missing-receipt", "malformed-receipt", "duplicate-json-key"):
        # Plan changes move the authoritative receipt pathname. Leave the
        # original receipt as a decoy to prove it cannot satisfy the new key.
        if change in (
            "wrong-source",
            "wrong-kind",
            "wrong-directory",
            "wrong-compiler",
        ):
            f["receipt"] = f["receipt"].with_name(
                "compile-" + capture._key(["runtime", entry]) + ".json"
            )
        write_json(f["receipt"], record)
    if change not in ("missing-state", "bad-plan-hash"):
        write_json(f["state"], {"plan": plan, "plan_hash": capture._key(plan)})
    run = f["state"].parent
    before = {str(p): p.read_bytes() for p in run.rglob("*") if p.is_file()}
    done = run_extractor(f)
    assert {str(p): p.read_bytes() for p in run.rglob("*") if p.is_file()} == before
    assert done.returncode == 1, f"fresh object rejection {change}: {done.stderr}"
    assert "fresh SHM object unavailable:" in done.stderr
    if change == "unlisted-config":
        assert "selected SHM object differs from fresh runtime inventory" in done.stderr
    assert calls(f) == [], f"invalid fresh object reached pahole: {change}"
    assert not (f["unit"] / "generated_shm.inc").exists()


@pytest.mark.parametrize("target", ["obj", "notes", "header", "source"])
def test_replaced_during_pahole_rejected(extractor, target):
    extractor["env"]["SHM_REPLACE"] = str(extractor[target])
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "fresh SHM object unavailable:" in done.stderr
    assert len(calls(extractor)) == 1
    assert not (extractor["unit"] / "generated_shm.inc").exists()


def test_pahole_error_with_valid_size_still_fails(extractor):
    extractor["env"]["SHM_PAHOLE_ERROR"] = "1"
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "pahole witness error" in done.stderr
    assert "pahole failed to measure" in done.stderr
    assert len(calls(extractor)) == 1


def test_missing_pahole_fails(extractor):
    extractor["pahole"].unlink()
    tool_dir = extractor["compiler"].parent
    for name in ("dirname", "realpath", "grep", "head", "sed", "tr", "awk"):
        (tool_dir / name).symlink_to(shutil.which(name))
    extractor["env"]["PATH"] = str(tool_dir)
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "pahole not found" in done.stderr
    assert calls(extractor) == []


@pytest.mark.parametrize("explicit", [False, True])
def test_ordinary_extractor_compatibility(extractor, explicit):
    del extractor["env"]["CT_COVERAGE_CAPTURE"]
    if not explicit:
        del extractor["env"]["NGINX_SRC"]
        del extractor["env"]["NGINX_OBJS"]
    done = run_extractor(extractor)
    assert done.returncode == 0, done.stderr
    obj = extractor["obj"] if explicit else extractor["decoy"]
    assert Path(calls(extractor)[0][-1]).resolve() == obj


def test_explicit_ordinary_missing_object_cannot_use_decoy(extractor):
    del extractor["env"]["CT_COVERAGE_CAPTURE"]
    extractor["obj"].unlink()
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "could not measure" in done.stderr
    assert calls(extractor) == []


def test_auxiliary_step_reads_receipt_without_mutating_markers(extractor):
    run = extractor["state"].parent
    active = run / "step-active.json"
    write_json(active, {"id": "snapshot-controls"})
    before = active.read_bytes()
    done = run_extractor(extractor)
    assert done.returncode == 0, done.stderr
    assert active.read_bytes() == before
    assert not list(run.glob("*-invalid.json"))


def test_ordinary_bad_dwarf_falls_back(extractor):
    del extractor["env"]["CT_COVERAGE_CAPTURE"]
    del extractor["env"]["NGINX_OBJS"]
    del extractor["env"]["NGINX_SRC"]
    first = extractor["root"] / ".build/nginx-first/objs/addon/src/ngx_http_cache_turbo_module.o"
    first.parent.mkdir(parents=True)
    first.write_bytes(b"bad dwarf witness")
    extractor["env"]["SHM_REJECT_BAD_DWARF"] = "1"
    done = run_extractor(extractor)
    assert done.returncode == 0, done.stderr
    assert [Path(call[-1]).resolve() for call in calls(extractor)] == [first, extractor["decoy"]]


def test_explicit_bad_dwarf_cannot_fall_back(extractor):
    del extractor["env"]["CT_COVERAGE_CAPTURE"]
    extractor["obj"].write_bytes(b"bad dwarf witness")
    extractor["env"]["SHM_REJECT_BAD_DWARF"] = "1"
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "pahole failed to measure" in done.stderr
    assert [Path(call[-1]).resolve() for call in calls(extractor)] == [extractor["obj"]]


def test_ordinary_exhausted_bad_dwarf_fails(extractor):
    del extractor["env"]["CT_COVERAGE_CAPTURE"]
    del extractor["env"]["NGINX_OBJS"]
    del extractor["env"]["NGINX_SRC"]
    extractor["decoy"].write_bytes(b"bad dwarf witness")
    extractor["env"]["SHM_REJECT_BAD_DWARF"] = "1"
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "could not measure" in done.stderr
    assert [Path(call[-1]).resolve() for call in calls(extractor)] == [extractor["decoy"]]


SKIP_LINE = "SKIP (tool-version): host pahole {} < v1.31 cannot read"


INVALID_ARG = "pahole: x.o: Invalid argument"


def old_tool_env(fixture, version, *, error=True, opt_in=True, coverage=False,
                 error_text=INVALID_ARG):
    env = fixture["env"]
    if not coverage:
        del env["CT_COVERAGE_CAPTURE"]
    if error:
        env["SHM_PAHOLE_ERROR"] = "1"
    if opt_in:
        env["SHM_PAHOLE_OLD_TOOL_SKIP"] = "1"
    env["SHM_PAHOLE_VERSION"] = version
    env["SHM_PAHOLE_ERROR_TEXT"] = error_text


def test_old_pahole_opt_in_error_is_typed_skip(extractor):
    old_tool_env(extractor, "v1.30")
    done = run_extractor(extractor)
    assert done.returncode == 0, done.stderr
    assert SKIP_LINE.format("v1.30") in done.stderr
    assert "node-size layout check NOT RUN" in done.stderr
    assert str(extractor["obj"]) in done.stderr
    assert "pahole failed to measure" not in done.stderr
    assert done.stderr.count("SKIP (tool-version)") == 1


@pytest.mark.parametrize("version", ["v1.31", "v1.32", "v2.0"])
def test_new_pahole_error_still_fails_with_opt_in(extractor, version):
    old_tool_env(extractor, version)
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "SKIP (tool-version)" not in done.stderr
    assert "pahole failed to measure" in done.stderr


def test_old_pahole_error_fails_in_coverage_capture(extractor):
    old_tool_env(extractor, "v1.30", coverage=True)
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "SKIP (tool-version)" not in done.stderr
    assert "pahole failed to measure" in done.stderr


def test_old_pahole_error_without_opt_in_fails(extractor):
    old_tool_env(extractor, "v1.30", opt_in=False)
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "SKIP (tool-version)" not in done.stderr
    assert "pahole failed to measure" in done.stderr


def test_old_pahole_success_is_measured_not_skipped(extractor):
    old_tool_env(extractor, "v1.30", error=False)
    done = run_extractor(extractor)
    assert done.returncode == 0, done.stderr
    assert "SKIP (tool-version)" not in done.stderr
    assert len(calls(extractor)) == 1


@pytest.mark.parametrize("version", ["garbage", "", "v1.x", "1.30"])
def test_unparsable_pahole_version_fails_with_opt_in(extractor, version):
    old_tool_env(extractor, version)
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "SKIP (tool-version)" not in done.stderr
    assert "pahole failed to measure" in done.stderr


def ordinary_old_tool_env(fixture):
    old_tool_env(fixture, "v1.30", error=False)
    del fixture["env"]["NGINX_OBJS"]
    del fixture["env"]["NGINX_SRC"]
    first = fixture["root"] / ".build/nginx-first/objs/addon/src/ngx_http_cache_turbo_module.o"
    first.parent.mkdir(parents=True)
    first.write_bytes(b"bad dwarf witness")
    fixture["env"]["SHM_REJECT_BAD_DWARF"] = "1"
    return first


def test_old_pahole_ordinary_later_object_wins_over_skip(extractor):
    first = ordinary_old_tool_env(extractor)
    extractor["env"]["SHM_SIZE"] = "300"
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "must be in the 256B slab class" in done.stderr
    assert "SKIP (tool-version)" not in done.stderr
    assert "pahole failed to measure" not in done.stderr
    assert [Path(call[-1]).resolve() for call in calls(extractor)] == [first, extractor["decoy"]]


def test_old_pahole_ordinary_fallback_measures_without_skip(extractor):
    first = ordinary_old_tool_env(extractor)
    done = run_extractor(extractor)
    assert done.returncode == 0, done.stderr
    assert "SKIP (tool-version)" not in done.stderr
    assert "pahole failed to measure" not in done.stderr
    assert [Path(call[-1]).resolve() for call in calls(extractor)] == [first, extractor["decoy"]]


def test_old_pahole_ordinary_all_fail_is_single_skip(extractor):
    ordinary_old_tool_env(extractor)
    extractor["decoy"].write_bytes(b"bad dwarf witness")
    done = run_extractor(extractor)
    assert done.returncode == 0, done.stderr
    assert done.stderr.count("SKIP (tool-version)") == 1
    assert SKIP_LINE.format("v1.30") in done.stderr
    assert "nginx-first/objs/addon/src/ngx_http_cache_turbo_module.o;" in done.stderr
    assert "pahole failed to measure" not in done.stderr
    assert "could not measure" not in done.stderr
    assert len(calls(extractor)) == 2


def test_old_pahole_skip_reemits_pahole_stderr(extractor):
    old_tool_env(extractor, "v1.30", error_text="pahole: x.o: Invalid argument")
    done = run_extractor(extractor)
    assert done.returncode == 0, done.stderr
    assert "pahole: x.o: Invalid argument" in done.stderr
    assert done.stderr.count("SKIP (tool-version)") == 1


@pytest.mark.parametrize("coverage", [False, True])
def test_old_pahole_other_failure_is_not_skipped_strict(extractor, coverage):
    old_tool_env(extractor, "v1.30", coverage=coverage,
                 error_text="pahole: segfault witness")
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "SKIP (tool-version)" not in done.stderr
    assert "✗ pahole failed to measure" in done.stderr
    assert "pahole: segfault witness" in done.stderr


def test_old_pahole_other_failure_is_not_skipped_ordinary(extractor):
    ordinary_old_tool_env(extractor)
    extractor["env"]["SHM_PAHOLE_ERROR_TEXT"] = "pahole: segfault witness"
    extractor["decoy"].write_bytes(b"bad dwarf witness")
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "SKIP (tool-version)" not in done.stderr
    assert done.stderr.count("✗ pahole failed to measure") == 2
    assert "pahole: segfault witness" in done.stderr
    assert "could not measure" in done.stderr


def test_old_pahole_ordinary_readable_candidate_without_size_fails(extractor):
    first = ordinary_old_tool_env(extractor)
    extractor["env"]["SHM_PAHOLE_ERROR_TEXT"] = INVALID_ARG
    extractor["decoy"].write_bytes(b"no size witness")
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "SKIP (tool-version)" not in done.stderr
    assert "could not measure" in done.stderr
    assert [Path(call[-1]).resolve() for call in calls(extractor)] == [first, extractor["decoy"]]


def tmpdir_env(fixture):
    tmpdir = fixture["root"].parent / "scratch-tmpdir"
    tmpdir.mkdir()
    fixture["env"]["TMPDIR"] = str(tmpdir)
    return tmpdir


@pytest.mark.parametrize("skip_first", [True, False])
def test_old_pahole_ordinary_mixed_failures_are_not_skipped(extractor, skip_first):
    first = ordinary_old_tool_env(extractor)
    tmpdir = tmpdir_env(extractor)
    eligible, other = INVALID_ARG, "pahole: segfault witness"
    first_text, second_text = (eligible, other) if skip_first else (other, eligible)
    extractor["env"]["SHM_PAHOLE_ERROR_TEXT"] = first_text
    extractor["env"]["SHM_PAHOLE_ERROR_TEXT_ALT"] = second_text
    first.write_bytes(b"bad dwarf witness")
    extractor["decoy"].write_bytes(b"bad dwarf alt witness")
    done = run_extractor(extractor)
    assert done.returncode == 1
    assert "SKIP (tool-version)" not in done.stderr
    assert done.stderr.count("✗ pahole failed to measure") == 1
    assert "could not measure" in done.stderr
    assert eligible in done.stderr and other in done.stderr
    assert len(calls(extractor)) == 2
    assert list(tmpdir.iterdir()) == []


@pytest.mark.parametrize("fail", [False, True])
def test_ordinary_node_size_leaves_no_temp_file(extractor, fail):
    ordinary_old_tool_env(extractor)
    tmpdir = tmpdir_env(extractor)
    if fail:
        extractor["env"]["SHM_PAHOLE_ERROR_TEXT"] = "pahole: segfault witness"
        extractor["decoy"].write_bytes(b"bad dwarf witness")
    else:
        extractor["env"]["SHM_PAHOLE_ERROR_TEXT"] = INVALID_ARG
        extractor["decoy"].write_bytes(b"bad dwarf witness")
    done = run_extractor(extractor)
    assert done.returncode == (1 if fail else 0), done.stderr
    assert ("SKIP (tool-version)" in done.stderr) != fail
    assert list(tmpdir.iterdir()) == []


def make_unit(fixture):
    """A space-free copy of the unit dir: the Makefile cannot handle spaces."""
    root = fixture["root"].parent / "make-tree"
    unit = root / "ci/tests/unit"
    if not unit.exists():
        unit.mkdir(parents=True)
        shutil.copytree(ROOT / "src", root / "src")
        for name in ("extract_shm.sh", "test_shm_state.c", "Makefile"):
            shutil.copy2(ROOT / "ci/tests/unit" / name, unit / name)
    return unit


def make_gen(fixture, *, opt_in):
    """Drive the real Makefile rule for generated_shm.inc against the fixture."""
    unit = make_unit(fixture)
    env = dict(fixture["env"])
    # The Makefile exports NGINX_OBJS after abspath, which mangles spaces.
    objs = unit.parents[2] / "objs"
    if not objs.exists():
        shutil.copytree(fixture["obj"].parents[2], objs)
    env["NGINX_OBJS"] = str(objs)
    env.pop("SHM_PAHOLE_OLD_TOOL_SKIP", None)
    if opt_in:
        env["SHM_PAHOLE_OLD_TOOL_SKIP"] = "1"
    done = subprocess.run(
        ["make", "-C", str(unit), "-f", "Makefile", "extract"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    fixture["done"] = done
    return done


@pytest.mark.parametrize("target", ["check-shm-obj", "run-shm-obj", "tsan-obj"])
def test_skipped_include_requires_compiler_opt_in(extractor, target):
    """Publish an unchecked include after strict Make has read the marker."""
    compiler = shutil.which("cc")
    assert compiler, "this control requires a C preprocessor"
    unit = make_unit(extractor)
    for name in ("ngx_shim_shm.h", "layout_expect.h"):
        shutil.copy2(ROOT / "ci/tests/unit" / name, unit / name)
    stamp = unit / "generated_shm.skip"
    old_tool_env(extractor, "v1.30", error=False, opt_in=False)
    done = make_gen(extractor, opt_in=False)
    assert done.returncode == 0, done.stderr
    assert not stamp.exists()
    env = dict(extractor["env"], NGINX_OBJS=str(unit.parents[2] / "objs"))
    source = str(unit / "test_shm_state.c")

    def preprocess_recipe(value):
        done = subprocess.run(
            ["make", "-s", "-n", "-C", str(unit), target, f"CC={compiler}",
             f"SHM_PAHOLE_OLD_TOOL_SKIP={value}"],
            env=env, capture_output=True, text=True, check=True,
        )
        (recipe,) = [shlex.split(line) for line in
                     done.stdout.replace("\\\n", " ").splitlines()
                     if source in line and " -c " in line]
        return [*recipe[:recipe.index("-c")], "-E", source, "-o", os.devnull]

    strict = preprocess_recipe("")
    opted_in = preprocess_recipe("1")
    subprocess.run(strict, env=env, capture_output=True, text=True, check=True)

    # The skipped writer starts after both Make recipes were selected.
    skip_env = dict(env, SHM_PAHOLE_ERROR="1", SHM_PAHOLE_OLD_TOOL_SKIP="1")
    done = subprocess.run(
        ["bash", str(unit / "extract_shm.sh")], env=skip_env,
        capture_output=True, text=True, check=True,
    )
    assert SKIP_LINE.format("v1.30") in done.stderr and stamp.is_file()
    done = subprocess.run(strict, env=skip_env, capture_output=True, text=True,
                          check=False)
    assert done.returncode != 0, "strict recipe accepted a late skipped include"
    assert "SHM layout check was skipped" in done.stderr
    assert "-DSHM_PAHOLE_OLD_TOOL_SKIP=1" not in strict
    assert "-DSHM_PAHOLE_OLD_TOOL_SKIP=1" in opted_in
    subprocess.run(opted_in, env=skip_env, capture_output=True, text=True,
                   check=True)


def test_old_pahole_skip_stamp_forces_strict_make_to_remeasure(extractor):
    """A skipped layout check must not satisfy a later non-opt-in make."""
    unit = make_unit(extractor)
    stamp = unit / "generated_shm.skip"
    gen = unit / "generated_shm.inc"
    old_tool_env(extractor, "v1.30")
    extractor["env"].pop("SHM_PAHOLE_OLD_TOOL_SKIP")

    # (a) opt-in run: typed SKIP, exit 0, stamp written, generated file present.
    done = make_gen(extractor, opt_in=True)
    assert done.returncode == 0, done.stderr
    assert SKIP_LINE.format("v1.30") in done.stderr
    assert stamp.is_file() and gen.is_file()

    # (c) opt-in rerun with the stamp present stays up to date.
    done = make_gen(extractor, opt_in=True)
    assert done.returncode == 0, done.stderr
    assert "SKIP (tool-version)" not in done.stderr
    assert "extracted" not in done.stdout

    # (b) a strict make reruns the extractor and now fails: no silent pass.
    done = make_gen(extractor, opt_in=False)
    assert done.returncode != 0
    assert "pahole failed to measure" in done.stderr
    assert stamp.is_file()
    # The failed strict run keeps the stamp, so the next strict run fails too.
    done = make_gen(extractor, opt_in=False)
    assert done.returncode != 0

    # (d) a measured layout clears the stamp; strict make is then up to date.
    del extractor["env"]["SHM_PAHOLE_ERROR"]
    extractor["env"]["SHM_PAHOLE_VERSION"] = "v1.31"
    done = make_gen(extractor, opt_in=False)
    assert done.returncode == 0, done.stderr
    assert "extracted" in done.stdout
    assert not stamp.exists()
    done = make_gen(extractor, opt_in=False)
    assert done.returncode == 0, done.stderr
    assert "extracted" not in done.stdout


def test_old_pahole_unwritable_skip_stamp_fails_closed(extractor):
    """An unrecordable skip must fail, not report SKIP and pass the build."""
    old_tool_env(extractor, "v1.30")
    stamp = extractor["unit"] / "generated_shm.skip"
    stamp.mkdir()  # a directory at the stamp path makes the redirect fail
    done = run_extractor(extractor)
    assert done.returncode != 0
    assert "cannot write skip stamp" in done.stderr
    assert "SKIP (tool-version)" not in done.stderr
    assert stamp.is_dir()


# Under pipefail a reader that leaves early (grep -q, head) can kill its writer
# with SIGPIPE, and the pipeline then reports the wrong answer now and then.
EARLY_READER = re.compile(r"(?<!\|)\|\s*(?:grep\s+-[a-zA-Z]*q|head\b)")


@pytest.mark.parametrize("name", [
    "tests/unit/extract_shm.sh", "tests/unit/extract_variant_hash.sh",
    "tests/unit/check_digest_result_contract.sh", "tests/unit/check_constants.sh",
    "fuzz/extract_parser.sh", "fuzz/extract_mc_parser.sh", "tools/sync-stamp.sh",
])
def test_no_pipeline_ends_in_a_reader_that_leaves_early(name):
    text = (ROOT / "ci" / name).read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines()
                     if not line.lstrip().startswith("#"))
    assert EARLY_READER.findall(code.replace("\\\n", " ")) == []
