import contextlib
import copy
import hashlib
import importlib.util
import json
import os
import re
import runpy
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
from test_coverage_seal import encode, seal

pytest_plugins = ["test_coverage_seal"]

def _load_capture(spec_factory=importlib.util.spec_from_file_location):
    spec = spec_factory("capture", Path(__file__).parents[1] / "coverage/gate/capture.py")
    if spec is None:
        raise ImportError("unable to create capture module spec")
    loader = spec.loader
    if loader is None:
        raise ImportError("capture module spec has no loader")
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


capture = _load_capture()


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        (None, "unable to create capture module spec"),
        (importlib.machinery.ModuleSpec("capture", None), "capture module spec has no loader"),
    ],
    ids=["missing-spec", "missing-loader"],
)
def test_capture_loader_rejects_incomplete_spec_before_module_creation(
    spec, message, monkeypatch
):
    created = []
    monkeypatch.setattr(importlib.util, "module_from_spec", lambda value: created.append(value))

    with pytest.raises(ImportError, match=message):
        _load_capture(lambda *_args: spec)
    assert created == []


def inventory(bundle):
    identity = copy.deepcopy(bundle[2]["identity"])
    for item in identity["files"]:
        del item["sha256"]
    return {"schema_version": 1, "identity": identity}


def assemble(bundle, doc=None):
    return capture.assemble_fixture_seal(
        bundle[0], encode(doc if doc is not None else inventory(bundle))
    )


def test_fixture_completeness(bundle):
    doc = inventory(bundle)
    if os.environ.get("C327_MODULE_CONTROL") == "1":
        doc["identity"]["files"] = [
            item for item in doc["identity"]["files"] if item["path"] != "module"
        ]
    error = None
    try:
        result = assemble(bundle, doc)
        seal.verify_seal(bundle[0], result, encode(bundle[2]))
    except ValueError as exc:
        error = str(exc)
    assert error is None, f"module profile input completeness: {error}"
    assert result == assemble(bundle, doc)


@pytest.mark.parametrize(
    "role",
    [
        "gcno",
        "gcda",
        "module",
        "tracked",
        "candidate_report",
        "base_report",
        "test_results",
    ],
)
@pytest.mark.parametrize("mode", ["missing", "omitted"])
def test_required_inputs(bundle, role, mode):
    doc = inventory(bundle)
    if mode == "missing":
        (bundle[0] / role).unlink()
    else:
        doc["identity"]["files"] = [
            item for item in doc["identity"]["files"] if item["path"] != role
        ]
    with pytest.raises(ValueError):
        result = assemble(bundle, doc)
        seal.verify_seal(bundle[0], result, encode(bundle[2]))


def test_optional_and_multiple_roles(bundle):
    doc = inventory(bundle)
    for item in doc["identity"]["files"]:
        if item["path"] == "tracked":
            item["roles"] = ["generated", "tracked"]
    doc["identity"]["files"] = [
        x
        for x in doc["identity"]["files"]
        if x["path"] not in ("generated", "untracked")
    ]
    expected = copy.deepcopy(bundle[2])
    for item in expected["identity"]["files"]:
        if item["path"] == "tracked":
            item["roles"] = ["generated", "tracked"]
    expected["identity"]["files"] = [
        x
        for x in expected["identity"]["files"]
        if x["path"] not in ("generated", "untracked")
    ]
    seal.verify_seal(bundle[0], assemble(bundle, doc), encode(expected))


@pytest.mark.parametrize(
    "data",
    [b"{", b"\xff", b"NaN", b'{"schema_version":1,"schema_version":1}', b"[]", b"{}"],
)
def test_bad_json(bundle, data):
    with pytest.raises(ValueError):
        capture.assemble_fixture_seal(bundle[0], data)


@pytest.mark.parametrize(
    "change",
    [
        "version",
        "extra",
        "entry_extra",
        "role",
        "path",
        "duplicate",
        "type",
        "identity",
    ],
)
def test_bad_inventory(bundle, change):
    doc = inventory(bundle)
    files = doc["identity"]["files"]
    if change == "version":
        doc["schema_version"] = True
    elif change == "extra":
        doc["extra"] = 1
    elif change == "entry_extra":
        files[0]["sha256"] = "0" * 64
    elif change == "role":
        files[0]["roles"] = ["invalid"]
    elif change == "path":
        files[0]["path"] = "../escape"
    elif change == "duplicate":
        files.insert(0, copy.deepcopy(files[0]))
    elif change == "type":
        doc["identity"]["files"] = None
    else:
        doc["identity"]["candidate"]["head"] = "bad"
    with pytest.raises(ValueError):
        assemble(bundle, doc)


@pytest.mark.parametrize(
    "kind", ["symlink", "alias", "directory", "unreadable", "unequal"]
)
def test_filesystem_failures(bundle, monkeypatch, kind):
    path = bundle[0] / "dependency"
    if kind in ("symlink", "alias", "directory"):
        path.unlink()
        if kind == "symlink":
            path.symlink_to(bundle[0] / "tracked")
        elif kind == "alias":
            os.link(bundle[0] / "tracked", path)
        else:
            path.mkdir()
    else:
        original = Path.read_bytes
        calls = 0

        def read(item):
            nonlocal calls
            if item == path:
                calls += 1
                if kind == "unreadable":
                    raise PermissionError("denied")
                if calls == 2:
                    return b"different"
            return original(item)

        monkeypatch.setattr(Path, "read_bytes", read)
    with pytest.raises(ValueError):
        assemble(bundle)


def test_modified_report_with_same_mtime(bundle):
    path = bundle[0] / "candidate_report"
    info = path.stat()
    path.write_bytes(b"changed")
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
    assert path.stat().st_mtime_ns == info.st_mtime_ns
    with pytest.raises(ValueError, match="trusted expected identity mismatch"):
        seal.verify_seal(bundle[0], assemble(bundle), encode(bundle[2]))


GCOVR_PROGRESS = "(INFO) Reading coverage data...\n(INFO) Writing coverage report...\n"
GCOVR_BRANCHES_WARNING = (
    "(WARNING) Deprecated option --branches used, "
    "please use '--txt-metric branch' instead.\n"
)


@pytest.fixture
def campaign(tmp_path, monkeypatch):
    """Source-only simulator; it deliberately establishes no native provenance."""
    root = tmp_path / "source"
    root.mkdir()
    (root / "src").mkdir()
    source = root / "src" / "module.c"
    source.write_text("int f(int a) { return a ? 1 : 2; }\n")
    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    tools = {}
    for name in ("compiler", "linker", "gcov", "gcovr", "dependency_extractor"):
        path = tool_dir / name
        path.write_text(name)
        path.chmod(0o700)
        tools[name] = {"path": str(path), "sha256": capture._hash(path)}
    inputs = []
    for role in ("binary_diff", "raw_index", "exclusions", "base_report"):
        path = tmp_path / role
        path.write_text(role)
        inputs.append(
            {"path": str(path), "sha256": capture._hash(path), "roles": [role]}
        )
    inputs.append(
        {"path": str(source), "sha256": capture._hash(source), "roles": ["tracked"]}
    )
    build = tmp_path / "build"
    build.mkdir()
    profiles = []
    for phase in capture.PROFILES:
        output = str(build / phase)
        entry = {
            "source": str(source),
            "directory": str(root),
            "arguments": [
                tools["compiler"]["path"],
                "--coverage",
                "-c",
                str(source),
                "-o",
                output,
            ],
            "output": output,
            "kind": "object",
            "notes": output + ".gcno",
            "counters": output + ".gcda",
            "report_sources": [str(source)],
            "zero_branch_allowed": False,
            "link_only": [],
        }
        links = []
        if phase == "unit":
            entry["kind"] = "linked"
            entry["arguments"].remove("-c")
        else:
            links = [
                {
                    "directory": str(root),
                    "inputs": [output],
                    "output": output + ".so",
                    "arguments": [
                        tools["compiler"]["path"],
                        "--coverage",
                        output,
                        "-o",
                        output + ".so",
                    ],
                }
            ]
        report = str(build / (phase + ".json"))
        profiles.append(
            {
                "id": phase,
                "compiles": [entry],
                "links": links,
                "steps": [{"id": phase + "-tests", "argv": ["fixture-test", phase]}],
                "report": {"path": report, "arguments": ["--json", report]},
            }
        )
    steps = [step for p in profiles for step in p["steps"]]
    plan = {
        "schema_version": 1,
        "source_root": str(root),
        "identity": {
            "candidate": {"head": "a" * 40, "merge_base": "b" * 40},
            "base": {"head": "b" * 40},
            "config": {
                "compiler_version": "fixture",
                "gcovr_version": "7.2",
                "flags": ["--coverage"],
                "testkit_commit": "c" * 40,
                "test_commands": [s["argv"] for s in steps],
                "selected_tests": [s["id"] for s in steps],
                "merge_recipe": "runtime,testkit,unit",
            },
        },
        "inputs": inputs,
        "profiles": profiles,
        "merge": {
            "path": str(build / "merged.json"),
            "arguments": [
                arg
                for p in profiles
                for arg in ("--add-tracefile", p["report"]["path"])
            ]
            + ["--json", str(build / "merged.json")],
        },
        "tools": tools,
        "platform": "unix64",
    }
    plan_path = tmp_path / "plan.json"
    run = tmp_path / "capture"
    candidate = {
        "head": "a" * 40,
        "merge_base": None,
        "files": {str(source): capture._hash(source)},
        "index": next(i["sha256"] for i in inputs if i["roles"] == ["raw_index"]),
        "diff": next(i["sha256"] for i in inputs if i["roles"] == ["binary_diff"]),
    }
    monkeypatch.setattr(capture, "_candidate", lambda _root: copy.deepcopy(candidate))
    monkeypatch.setattr(capture, "_git", lambda *_args: ("b" * 40 + "\n").encode())
    monkeypatch.setattr(
        capture,
        "_dependencies",
        lambda _plan, entry: (
            {entry["source"]: capture._hash(entry["source"])},
            [],
            [],
        ),
    )
    monkeypatch.chdir(root)
    calls = []
    settings = {
        "branches": [1, 1],
        "count": 2,
        "gcov_error": False,
        "report_error": False,
        "report_progress": False,
        "drop_report": False,
        "returncode": 0,
    }

    def document(multiplier=1):
        return {
            "gcovr/format_version": "0.6",
            "files": [
                {
                    "file": str(source),
                    "functions": [{"name": "f", "execution_count": 2 * multiplier}],
                    "lines": [
                        {
                            "line_number": 1,
                            "count": settings["count"] * multiplier,
                            "branches": [
                                {"count": count * multiplier}
                                for count in settings["branches"]
                            ],
                        }
                    ],
                }
            ],
        }

    def fake_run(directory, key, argv, cwd, overrides=None):
        calls.append((key, argv, str(cwd), overrides))
        out, err = (
            directory / "logs" / (key + ".out"),
            directory / "logs" / (key + ".err"),
        )
        out.write_bytes(b"")
        err.write_bytes(b"")
        if argv[-1] == "--version":
            out.write_text(
                "gcovr 7.2\n" if argv[0] == tools["gcovr"]["path"] else "fixture\n"
            )
        elif argv[-1] == "-print-prog-name=ld":
            out.write_text(tools["linker"]["path"] + "\n")
        elif argv[0] == tools["compiler"]["path"]:
            output = Path(argv[argv.index("-o") + 1])
            output.write_text("object:" + output.name)
            if any(arg.endswith(".c") for arg in argv):
                Path(str(output) + ".gcno").write_text("notes:" + output.name)
        elif argv[0] == "fixture-test":
            phase = argv[1]
            for entry in next(p for p in profiles if p["id"] == phase)["compiles"]:
                Path(entry["counters"]).write_text("fresh:" + phase)
        elif argv[0] == tools["gcov"]["path"]:
            out.write_text(json.dumps(document()))
            if settings["gcov_error"]:
                err.write_text("gcov: missing source\n")
        elif argv[0] == tools["gcovr"]["path"]:
            report_path = Path(argv[argv.index("--json") + 1])
            multiplier = (
                sum(len(p["compiles"]) for p in profiles)
                if "--add-tracefile" in argv
                else len(
                    next(
                        p for p in profiles if p["report"]["path"] == str(report_path)
                    )["compiles"]
                )
            )
            doc = document(multiplier)
            if settings["drop_report"]:
                doc["files"] = []
            report_path.write_text(json.dumps(doc))
            stderr = ""
            if settings["report_progress"]:
                # gcovr 7.2 on rc 0: the --branches deprecation (argparse
                # time) precedes its two INFO progress lines.
                if "--branches" in argv:
                    stderr += GCOVR_BRANCHES_WARNING
                stderr += GCOVR_PROGRESS
            if settings["report_error"]:
                stderr += "WARNING: ignored gcov error\n"
            err.write_text(stderr)
        return {
            "argv": argv,
            "directory": str(cwd),
            "returncode": settings["returncode"],
            "stdout": str(out),
            "stderr": str(err),
            "stdout_sha256": capture._hash(out),
            "stderr_sha256": capture._hash(err),
        }

    monkeypatch.setattr(capture, "_run", fake_run)

    def begin():
        plan_path.write_text(json.dumps(plan))
        capture.start(plan_path, run)

    def produce(phase, checkpoint=True):
        profile = next(p for p in plan["profiles"] if p["id"] == phase)
        monkeypatch.setenv("CT_COVERAGE_PHASE", phase)
        for entry in profile["compiles"]:
            assert capture.compiler(run, entry["arguments"][1:]) == 0
        for link in profile["links"]:
            assert capture.compiler(run, link["arguments"][1:]) == 0
        for step in profile["steps"]:
            capture.execute(run, step["id"], step["argv"])
        capture.report(run, profile["report"]["arguments"])
        if checkpoint:
            capture.checkpoint(run, phase)

    def complete(directory=None):
        nonlocal run
        if directory is not None:
            run = directory
        for phase in capture.PROFILES:
            produce(phase)
        monkeypatch.setenv("CT_COVERAGE_PHASE", "merge")
        capture.report(run, plan["merge"]["arguments"])

    return {
        "plan": plan,
        "path": plan_path,
        "run": run,
        "root": root,
        "begin": begin,
        "produce": produce,
        "complete": complete,
        "settings": settings,
        "document": document,
        "calls": calls,
        "candidate": candidate,
    }


def trusted_materialized_identity(campaign):
    """Independent test oracle: map predeclared paths and known simulator bytes.

    This intentionally does not read or copy the emitted seal. Native consumers
    still require their own independently trusted final expected identity.
    """
    run, plan = campaign["run"], campaign["plan"]
    root = run / "bundle"
    roles = {}
    for item in plan["inputs"]:
        roles[item["path"]] = set(item["roles"])
    source = plan["profiles"][0]["compiles"][0]["source"]
    roles[source].add("dependency")
    for profile in plan["profiles"]:
        for entry in profile["compiles"]:
            roles[entry["source"]].add("dependency")
            for field, role in (
                ("output", "module"),
                ("notes", "gcno"),
                ("counters", "gcda"),
            ):
                roles[entry[field]] = {role}
        roles[profile["report"]["path"]] = {"combined_input"}
        for link in profile["links"]:
            roles[link["output"]] = {"module"}
    for name in campaign.get("slices", []):
        roles[name] = {"dependency"}
    roles[plan["merge"]["path"]] = {"candidate_report"}
    for tool in plan["tools"].values():
        roles[tool["path"]] = {"dependency"}
    log_keys = ["version-" + name for name in ("compiler", "linker", "gcov", "gcovr")]
    record_names = {"versions.json", "report-merge.json"}
    for profile in plan["profiles"]:
        phase = profile["id"]
        log_keys.append("report-" + phase)
        record_names.update({phase + ".json", "report-" + phase + ".json"})
        for entry in profile["compiles"]:
            key = capture._key([phase, entry])
            log_keys.extend(["compile-" + key, "gcov-" + key])
            record_names.add("compile-" + key + ".json")
            roles[
                str(
                    run
                    / "records"
                    / ("compile-" + capture._key([phase, entry]) + ".json")
                )
            ] = {"generated"}
        for link in profile["links"]:
            key = capture._key([phase, link])
            log_keys.extend(["link-" + key, "linker-" + key])
            record_names.add("link-" + key + ".json")
            roles[
                str(run / "records" / ("link-" + capture._key([phase, link]) + ".json"))
            ] = {"generated"}
        for step in profile["steps"]:
            log_keys.append(capture._key(["step", step["id"]]))
            record_names.add("step-" + capture._key(step["id"]) + ".json")
            roles[
                str(run / "records" / ("step-" + capture._key(step["id"]) + ".json"))
            ] = {"generated"}
        roles[str(run / "records" / ("report-" + phase + ".json"))] = {"generated"}
    roles[str(run / "records" / "report-merge.json")] = {"generated"}
    roles[str(run / "records" / "versions.json")] = {"generated"}
    log_keys.append("report-merge")
    for key in log_keys:
        for stream in ("out", "err"):
            roles[str(run / "logs" / (key + "." + stream))] = {"generated"}
    receipt = json.loads((root / "producer-results.json").read_text())
    assert set(receipt) == {
        "schema_version",
        "plan",
        "before",
        "records",
        "acceptance",
        "seal_status",
        "baseline_comparability",
        "baseline_obligation",
    }
    assert receipt["seal_status"] == "sealed-unqualified-base-report"
    assert receipt["baseline_comparability"] == "unqualified"
    assert receipt["baseline_obligation"] == (
        "Comparable baseline and final coverage qualification remain separate and OPEN."
    )
    assert receipt["schema_version"] == 1
    assert receipt["plan"] == plan
    assert receipt["before"] == campaign["candidate"]
    assert set(receipt["records"]) == record_names
    assert (
        receipt["acceptance"]
        == "independent expected identity and native admission required"
    )
    for profile in plan["profiles"]:
        for step in profile["steps"]:
            result = receipt["records"]["step-" + capture._key(step["id"]) + ".json"]
            assert result["argv"] == step["argv"]
            assert result["returncode"] == 0
    assert json.loads((root / "paths.json").read_text()) == {
        path: "inputs/" + capture._key(path) for path in roles
    }
    files = []
    for path, path_roles in roles.items():
        target = "inputs/" + capture._key(path)
        # The trusted simulation independently knows every expected source path
        # and its bytes; it does not infer expected inventory from bundle files.
        files.append(
            {
                "path": target,
                "roles": sorted(path_roles),
                "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(),
            }
        )
    for path, path_roles in (
        ("producer-results.json", ["generated", "test_results"]),
        ("paths.json", ["generated"]),
    ):
        files.append(
            {"path": path, "roles": path_roles, "sha256": capture._hash(root / path)}
        )
    identity = copy.deepcopy(plan["identity"])
    identity.update(source_root=str(root), files=sorted(files, key=lambda i: i["path"]))
    return {"schema_version": 1, "identity": identity}


def test_producer_complete_capture(campaign):
    campaign["begin"]()
    campaign["complete"]()
    result = capture.finish(campaign["run"])
    expected = trusted_materialized_identity(campaign)
    seal.verify_seal(campaign["run"] / "bundle", result, encode(expected))
    inventory = json.loads((campaign["run"] / "producer-inventory.json").read_text())
    assert inventory == {**expected, "seal_status": "sealed-unqualified-base-report"}
    assert not (campaign["run"] / "expected.json").exists()
    assert len([c for c in campaign["calls"] if c[0].startswith("gcov-")]) == 3
    assert (
        "independent expected identity"
        in (campaign["run"] / "bundle/producer-results.json").read_text()
    )


def test_producer_without_baseline_finishes_pending(campaign):
    plan = campaign["plan"]
    base_input = next(i for i in plan["inputs"] if "base_report" in i["roles"])
    plan["inputs"].remove(base_input)
    Path(base_input["path"]).unlink()
    campaign["begin"]()
    campaign["complete"]()
    assert capture.finish(campaign["run"]) is None
    assert not (campaign["run"] / "seal.json").exists()
    bundle = campaign["run"] / "bundle"
    receipt = json.loads((bundle / "producer-results.json").read_text())
    assert receipt["seal_status"] == "pending-required-base-report"
    assert receipt["baseline_comparability"] == "unqualified"
    assert "separate and OPEN" in receipt["baseline_obligation"]
    inventory = json.loads((campaign["run"] / "producer-inventory.json").read_text())
    assert inventory["seal_status"] == "pending-required-base-report"
    assert all("base_report" not in i["roles"] for i in inventory["identity"]["files"])
    assert base_input["path"] not in json.loads((bundle / "paths.json").read_text())
    for item in inventory["identity"]["files"]:
        assert capture._hash(bundle / item["path"]) == item["sha256"]
    # The producer receipt cannot substitute for the unchanged seal contract.
    expected = {"schema_version": 1, "identity": inventory["identity"]}
    manifest = {
        "schema_version": 1,
        "before": inventory["identity"],
        "after": inventory["identity"],
    }
    with pytest.raises(ValueError, match="base_report"):
        seal.verify_seal(bundle, encode(manifest), encode(expected))


@pytest.mark.parametrize("stage", ["start", "finish"])
@pytest.mark.parametrize("change", ["missing", "changed"])
def test_declared_baseline_cannot_silently_become_pending(campaign, stage, change):
    base_input = next(
        i for i in campaign["plan"]["inputs"] if "base_report" in i["roles"]
    )
    if stage == "finish":
        campaign["begin"]()
        campaign["complete"]()
    path = Path(base_input["path"])
    if change == "missing":
        path.unlink()
    else:
        path.write_bytes(b"changed declared baseline")
    with pytest.raises((ValueError, OSError)):
        if stage == "start":
            campaign["begin"]()
        else:
            capture.finish(campaign["run"])
    assert not (campaign["run"] / "seal.json").exists()


@pytest.mark.parametrize(
    "role", ["base_report", "exclusions", "binary_diff", "raw_index"], ids=str
)
def test_singleton_input_role_declared_twice_rejected_at_start(campaign, role):
    # Two distinct, correctly hashed inputs with a singleton seal role must
    # fail before any profile runs, not when finish() seals the bundle.
    second = campaign["root"].parent / ("second-" + role)
    second.write_text("second " + role)
    campaign["plan"]["inputs"].append(
        {"path": str(second), "sha256": capture._hash(second), "roles": [role]}
    )
    with pytest.raises(ValueError, match=role):
        campaign["begin"]()
    assert not campaign["run"].exists()
    assert not any(c[0].startswith("gcov-") for c in campaign["calls"])


@pytest.mark.parametrize(
    "added,accepted",
    [("untracked", False), ("dependency", True)],
    ids=["tracked-untracked", "dependency-tracked"],
)
def test_conflicting_source_roles_rejected_at_start(campaign, added, accepted):
    # The census compares the union of tracked+untracked, so it passes, but
    # the seal rejects the pair; start() must refuse it before any profile
    # runs, while compatible pairs stay valid.
    item = next(i for i in campaign["plan"]["inputs"] if "tracked" in i["roles"])
    item["roles"] = sorted({*item["roles"], added})
    if accepted:
        campaign["begin"]()
        return
    with pytest.raises(ValueError, match="conflicting tracked and untracked"):
        campaign["begin"]()
    assert not campaign["run"].exists()
    assert not any(c[0].startswith("gcov-") for c in campaign["calls"])


@pytest.mark.parametrize("failed", [False, True], ids=["summary", "threshold"])
def test_report_replays_gcovr_streams(campaign, monkeypatch, capsys, failed):
    inner = capture._run

    def noisy(directory, key, argv, cwd, overrides=None):
        result = inner(directory, key, argv, cwd, overrides)
        if key.startswith("report-"):
            Path(result["stdout"]).write_text("lines: 91.0% summary\n")
            result["stdout_sha256"] = capture._hash(result["stdout"])
            if failed:
                Path(result["stderr"]).write_text(
                    "(ERROR) failed minimum line coverage (80.0% < 90.0%)\n"
                )
                result["stderr_sha256"] = capture._hash(result["stderr"])
                result["returncode"] = 2
        return result

    campaign["begin"]()
    monkeypatch.setattr(capture, "_run", noisy)
    phase = capture.PROFILES[0]
    profile = next(p for p in campaign["plan"]["profiles"] if p["id"] == phase)
    monkeypatch.setenv("CT_COVERAGE_PHASE", phase)
    for entry in profile["compiles"]:
        capture.compiler(campaign["run"], entry["arguments"][1:])
    for link in profile["links"]:
        capture.compiler(campaign["run"], link["arguments"][1:])
    for step in profile["steps"]:
        capture.execute(campaign["run"], step["id"], step["argv"])
    capsys.readouterr()
    if failed:
        with pytest.raises(ValueError, match="diagnostics lost"):
            capture.report(campaign["run"], profile["report"]["arguments"])
        assert not (campaign["run"] / "records" / ("report-" + phase + ".json")).exists()
    else:
        capture.report(campaign["run"], profile["report"]["arguments"])
    shown = capsys.readouterr()
    assert "lines: 91.0% summary" in shown.out
    assert ("failed minimum line coverage" in shown.err) is failed


@pytest.mark.parametrize(
    "files,rejected",
    [
        ({}, False),
        ({"pyproject.toml": "[tool.ruff]\nline-length = 100\n"}, False),
        ({"gcovr.cfg": "exclude = src/.*\n"}, True),
        ({"gcovr.toml": "[gcovr]\nfilter = 'nothing'\n"}, True),
        ({"pyproject.toml": "[tool.gcovr]\nfilter = ['nothing']\n"}, True),
        ({"pyproject.toml": '[tool."gco\\u0076r"]\nfilter = ["nothing"]\n'}, True),
        ({"pyproject.toml": "# gcovr is not configured here\n[tool.x]\nnote = 'gcovr'\n"}, False),
        ({"pyproject.toml": "[tool.gcovr\n"}, True),
    ],
    ids=[
        "absent",
        "unrelated-pyproject",
        "cfg",
        "toml",
        "pyproject-gcovr",
        "pyproject-escaped-key",
        "pyproject-mention-only",
        "pyproject-malformed",
    ],
)
def test_report_rejects_source_root_gcovr_config(campaign, monkeypatch, files, rejected):
    campaign["begin"]()
    phase = capture.PROFILES[0]
    profile = next(p for p in campaign["plan"]["profiles"] if p["id"] == phase)
    monkeypatch.setenv("CT_COVERAGE_PHASE", phase)
    for entry in profile["compiles"]:
        capture.compiler(campaign["run"], entry["arguments"][1:])
    for link in profile["links"]:
        capture.compiler(campaign["run"], link["arguments"][1:])
    for step in profile["steps"]:
        capture.execute(campaign["run"], step["id"], step["argv"])
    root = Path(campaign["plan"]["source_root"])
    for name, text in files.items():
        (root / name).write_text(text)
    gcovr_calls = [c for c in campaign["calls"] if c[0].startswith("report-")]
    before = len(gcovr_calls)
    marker = campaign["run"] / "records" / ("report-" + phase + ".json")
    if rejected:
        with pytest.raises(ValueError, match="gcovr configuration is not allowed"):
            capture.report(campaign["run"], profile["report"]["arguments"])
        assert not marker.exists()
        assert len([c for c in campaign["calls"] if c[0].startswith("report-")]) == before
    else:
        capture.report(campaign["run"], profile["report"]["arguments"])
        assert marker.exists()
        assert len([c for c in campaign["calls"] if c[0].startswith("report-")]) == before + 1


def test_checkpoint_gcov_runs_in_c_locale(campaign):
    campaign["begin"]()
    campaign["produce"](capture.PROFILES[0])
    gcov_calls = [c for c in campaign["calls"] if c[0].startswith("gcov-")]
    assert gcov_calls
    assert all((c[3] or {}).get("LC_ALL") == "C" for c in gcov_calls)


@pytest.mark.parametrize(
    "change,expected",
    [("two-functions", (5, [1, 1, 2, 2])), ("same-function", None), ("nameless", None)],
    ids=str,
)
def test_gcc_per_function_records_on_shared_line(campaign, change, expected):
    doc = campaign["document"]()
    source = doc["files"][0]
    path = str(Path(source["file"]).resolve())

    def line(name, count, branches):
        entry = {
            "line_number": 7,
            "count": count,
            "branches": [{"count": b} for b in branches],
        }
        if name:
            entry["function_name"] = name
        return entry

    records = {
        "two-functions": [line("f", 2, [1, 1]), line("g", 3, [2, 2])],
        "same-function": [line("f", 2, [1, 1]), line("f", 3, [2, 2])],
        "nameless": [line(None, 2, [1, 1]), line(None, 3, [2, 2])],
    }[change]
    source["lines"] = records
    wanted = {path: {}}
    if expected is None:
        with pytest.raises(ValueError, match="duplicate executable line"):
            capture._records(doc, campaign["root"], wanted)
        return
    got = capture._records(doc, campaign["root"], wanted)
    assert got == {path: {7: expected}}


def test_same_line_functions_with_different_branch_counts(campaign):
    """Two functions on one line carry their own topologies; every list is
    kept per function and concatenated by name (no branch is masked, even for
    equal lengths)."""
    doc = campaign["document"]()
    source = doc["files"][0]
    path = str(Path(source["file"]).resolve())

    def line(name, count, branches):
        return {
            "line_number": 7,
            "count": count,
            "function_name": name,
            "branches": [{"count": b} for b in branches],
        }

    for first, second, merged in (
        ([1, 1], [2, 2, 2], [1, 1, 2, 2, 2]),
        ([2, 2, 2], [1, 1], [2, 2, 2, 1, 1]),
        # uncovered branches of f must stay visible next to covered g
        ([0, 0], [1, 1, 1], [0, 0, 1, 1, 1]),
        # equal length is not equal topology: stay per function, by name
        ([1, 0], [0, 2], [1, 0, 0, 2]),
        ([0, 0], [1, 1], [0, 0, 1, 1]),
    ):
        source["lines"] = [line("f", 2, first), line("g", 3, second)]
        got = capture._records(doc, campaign["root"], {path: {}})
        assert got == {path: {7: (5, merged)}}
    # Three functions: the result must not depend on emit order.
    results = set()
    for order in ((0, 1, 2), (1, 2, 0), (2, 0, 1)):
        trio = [("f", [1, 1]), ("g", [2, 2]), ("h", [5, 0, 0])]
        source["lines"] = [line(trio[i][0], 1, trio[i][1]) for i in order]
        got = capture._records(doc, campaign["root"], {path: {}})
        assert got[path][7][0] == 3
        results.add((len(got[path][7][1]), sum(got[path][7][1])))
    assert results == {(7, 11)}
    # Emit order must not change the merged list (sorted by function name).
    merged_orders = set()
    for order in ((0, 1), (1, 0)):
        pair = [("f", [1, 0]), ("g", [0, 2])]
        source["lines"] = [line(pair[i][0], 1, pair[i][1]) for i in order]
        got = capture._records(doc, campaign["root"], {path: {}})
        merged_orders.add(tuple(got[path][7][1]))
    assert merged_orders == {(1, 0, 0, 2)}
    # Genuine mismatch: one function repeated on the line is still a duplicate.
    source["lines"] = [line("f", 2, [1, 1]), line("f", 3, [2, 2, 2])]
    with pytest.raises(ValueError, match="duplicate executable line"):
        capture._records(doc, campaign["root"], {path: {}})


@pytest.mark.parametrize(
    "role", ["output", "notes", "counters", "source", "result"], ids=str
)
@pytest.mark.parametrize("mode", ["missing", "omitted"], ids=str)
def test_producer_required_input_rejection(campaign, role, mode):
    campaign["begin"]()
    campaign["produce"]("runtime", checkpoint=False)
    entry = campaign["plan"]["profiles"][0]["compiles"][0]
    run = campaign["run"]
    if role == "result":
        target = run / "records" / ("step-" + capture._key("runtime-tests") + ".json")
    elif role == "source":
        target = Path(entry[role])
    else:
        target = Path(entry[role])
    if mode == "missing":
        target.unlink()
    elif role == "result":
        doc = json.loads(target.read_text())
        doc["argv"] = ["omitted-test"]
        target.write_text(json.dumps(doc))
    elif role == "source":
        record = (
            run / "records" / ("compile-" + capture._key(["runtime", entry]) + ".json")
        )
        doc = json.loads(record.read_text())
        doc["dependencies"][0] = {}
        record.write_text(json.dumps(doc))
    else:
        capture.checkpoint(run, "runtime")
        artifacts = capture._json(run / "records/runtime.json")["artifacts"]
        expected_role = {"output": "module", "notes": "gcno", "counters": "gcda"}[role]
        assert any(
            artifact["path"] == entry[role] and expected_role in artifact["roles"]
            for artifact in artifacts
        )
        return
    with pytest.raises((ValueError, OSError), match="."):
        capture.checkpoint(run, "runtime")


def test_producer_missing_compile_receipt(campaign):
    campaign["begin"]()
    campaign["produce"]("runtime", checkpoint=False)
    entry = campaign["plan"]["profiles"][0]["compiles"][0]
    record = campaign["run"] / "records" / (
        "compile-" + capture._key(["runtime", entry]) + ".json"
    )
    record.unlink()
    with pytest.raises(OSError):
        capture.checkpoint(campaign["run"], "runtime")


def test_producer_module_completeness_control(campaign):
    campaign["begin"]()
    campaign["produce"]("runtime", checkpoint=False)
    if os.environ.get("C390_MODULE_CONTROL") == "1":
        Path(campaign["plan"]["profiles"][0]["compiles"][0]["counters"]).unlink()
    error = None
    try:
        capture.checkpoint(campaign["run"], "runtime")
    except (ValueError, OSError) as exc:
        error = str(exc)
    assert error is None, f"producer module profile completeness: {error}"


def test_producer_same_mtime_report_control(campaign):
    campaign["begin"]()
    campaign["produce"]("runtime", checkpoint=False)
    if os.environ.get("C390_REPORT_CONTROL") == "1":
        path = Path(campaign["plan"]["profiles"][0]["report"]["path"])
        info = path.stat()
        path.write_bytes(path.read_bytes().replace(b'"count": 2', b'"count": 0'))
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        assert path.stat().st_mtime_ns == info.st_mtime_ns
    error = None
    try:
        capture.checkpoint(campaign["run"], "runtime")
    except (ValueError, OSError) as exc:
        error = str(exc)
    assert error is None, f"producer report byte freshness: {error}"


@pytest.mark.parametrize(
    "setting", ["gcov_error", "report_error", "drop_report"], ids=str
)
def test_producer_diagnostic_and_report_loss(campaign, setting):
    campaign["begin"]()
    campaign["settings"][setting] = True
    with pytest.raises(ValueError, match="diagnostics|completeness"):
        campaign["produce"]("runtime")


@pytest.mark.parametrize("when", ["start", "compile", "after-compile"], ids=str)
def test_producer_reused_counters(campaign, when, monkeypatch):
    entry = campaign["plan"]["profiles"][0]["compiles"][0]
    path = Path(entry["counters"])
    if when == "start":
        path.write_text("reused")
        with pytest.raises(ValueError, match="fresh and absent"):
            campaign["begin"]()
        return
    campaign["begin"]()
    monkeypatch.setenv("CT_COVERAGE_PHASE", "runtime")
    if when == "compile":
        path.write_text("reused")
    else:
        original = capture._run

        def run(*args):
            result = original(*args)
            path.write_text("reused")
            return result

        monkeypatch.setattr(capture, "_run", run)
    with pytest.raises(ValueError, match="reused|before selected tests"):
        capture.compiler(campaign["run"], entry["arguments"][1:])


@pytest.mark.parametrize(
    "allowed,executed,accepted",
    [(True, True, True), (False, True, False), (True, False, False)],
    ids=["justified", "undeclared", "unexecuted"],
)
def test_producer_positive_zero_branch_evidence(campaign, allowed, executed, accepted):
    for profile in campaign["plan"]["profiles"]:
        profile["compiles"][0]["zero_branch_allowed"] = allowed
    campaign["settings"].update(branches=[], count=1 if executed else 0)
    campaign["begin"]()
    if accepted:
        campaign["complete"]()
        result = capture.finish(campaign["run"])
        seal.verify_seal(
            campaign["run"] / "bundle",
            result,
            encode(trusted_materialized_identity(campaign)),
        )
    else:
        with pytest.raises(ValueError, match="zero branches"):
            campaign["produce"]("runtime")


@pytest.mark.parametrize(
    "change",
    [
        "profiles",
        "compiles",
        "source",
        "output",
        "instrumentation",
        "step",
        "tool",
        "plan",
        "config",
    ],
    ids=str,
)
def test_producer_plan_and_compilation_rejections(campaign, change, monkeypatch):
    plan = campaign["plan"]
    entry = plan["profiles"][0]["compiles"][0]
    if change == "profiles":
        plan["profiles"].pop()
    elif change == "compiles":
        plan["profiles"][0]["compiles"] = []
    elif change == "source":
        plan["inputs"].pop()
    elif change == "output":
        entry["notes"] = entry["output"]
    elif change == "tool":
        Path(plan["tools"]["gcov"]["path"]).write_text("changed")
    elif change == "config":
        plan["identity"]["config"]["selected_tests"] = ["wrong"]
    elif change == "instrumentation":
        entry["arguments"].remove("--coverage")
    if change not in ("step", "plan", "instrumentation"):
        with pytest.raises(ValueError, match="."):
            campaign["begin"]()
        return
    campaign["begin"]()
    monkeypatch.setenv("CT_COVERAGE_PHASE", "runtime")
    if change == "step":
        with pytest.raises(ValueError, match="unplanned execution"):
            capture.execute(campaign["run"], "runtime-tests", ["wrong"])
    elif change == "plan":
        path = campaign["run"] / "state.json"
        state = json.loads(path.read_text())
        state["plan"]["platform"] = "unix32"
        path.write_text(json.dumps(state))
        with pytest.raises(ValueError, match="plan identity"):
            capture.compiler(campaign["run"], entry["arguments"][1:])
    else:
        with pytest.raises(ValueError, match="missing instrumentation"):
            capture.compiler(campaign["run"], entry["arguments"][1:])


def test_producer_combined_compile_link(campaign):
    entry = campaign["plan"]["profiles"][1]["compiles"][0]
    entry["arguments"].append("-lcrypto")
    entry["link_only"] = ["-lcrypto"]
    campaign["begin"]()
    campaign["complete"]()
    result = capture.finish(campaign["run"])
    seal.verify_seal(
        campaign["run"] / "bundle",
        result,
        encode(trusted_materialized_identity(campaign)),
    )


@pytest.mark.parametrize(
    "change",
    ["source", "object", "notes", "counters", "report", "result", "merged"],
    ids=str,
)
def test_producer_finish_identity_changes(campaign, change):
    campaign["begin"]()
    campaign["complete"]()
    plan = campaign["plan"]
    entry = plan["profiles"][0]["compiles"][0]
    if change == "source":
        target = Path(entry["source"])
    elif change == "object":
        target = Path(entry["output"])
    elif change in ("notes", "counters"):
        target = Path(entry[change])
    elif change == "report":
        target = Path(plan["profiles"][0]["report"]["path"])
    elif change == "merged":
        target = Path(plan["merge"]["path"])
    else:
        target = campaign["run"] / "records/runtime.json"
    info = target.stat()
    target.write_text("changed")
    os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
    with pytest.raises(ValueError, match="changed|stale|Expecting"):
        capture.finish(campaign["run"])


@pytest.fixture
def wrapper_fixture(tmp_path):
    root = tmp_path / "wrapper with spaces"
    tools, units = root / "ci/tools", root / "ci/tests/unit"
    tools.mkdir(parents=True)
    units.mkdir(parents=True)
    (root / "ci/coverage/gate").mkdir(parents=True)
    (root / ".github").mkdir()
    (root / ".github/versions.env").write_text("")
    script = Path(__file__).parents[1] / "tools/coverage.sh"
    (tools / "coverage.sh").write_bytes(script.read_bytes())
    (tools / "versions-env.sh").write_text("load_versions_env() { :; }\n")
    (tools / "ci-build.sh").write_text(
        'set -eu\nprintf "build:%s\\n" "${CC:-default}" >> "$WRAPPER_EVENTS"\n'
        'mkdir -p "$BUILD_ROOT/nginx-1.31.3/objs/addon/src"\n'
        'mkdir -p "$BUILD_ROOT/nginx-1.31.3/src"\n'
        'printf "configured\\n" > "$BUILD_ROOT/nginx-1.31.3/objs/ngx_auto_config.h"\n'
    )
    (tools / "test_runtime.py").write_text(
        'import os\nopen(os.environ["WRAPPER_EVENTS"], "a").write("runtime\\n")\n'
    )
    (units / "run.sh").write_text(
        'printf "unit\\n" >> "$WRAPPER_EVENTS"\n'
        "python3 -c 'import json, os; "
        'keys = ("STATS_NEGOTIATE_TEST_OUT", "STATS_ADAPTER_TEST_OUT", "CAPACITY_TEST_OUT", '
        '"STATS_TEST_OUT", "REGISTRY_TEST_OUT", "VHOST_CACHE_TEST_OUT", "NGINX_SRC", "NGINX_OBJS", "COVERAGE", "UNIT_CFLAGS"); '
        'open(os.environ["WRAPPER_UNIT_ENV"], "w").write(json.dumps({k: os.environ.get(k) for k in keys}))\'\n'
        'exit "${STUB_UNIT_EXIT:-0}"\n'
    )
    for name in ("test_stats_coverage.py", "test_capacity_coverage.py"):
        (units / name).write_text(
            'import subprocess\nsubprocess.run(["gcovr", "--version"], check=True)\n'
        )
    (tools / "testkit-stage.sh").write_text(
        'printf "stage\\n" >> "$WRAPPER_EVENTS"\n'
        'mkdir -p "$BUILD_ROOT/nginx-1.31.3-testkit-coverage/objs/addon/src"\n'
    )
    (tools / "testkit-scenarios.sh").write_text(
        "TESTKIT_SCENARIOS_ALL=(fixture-a fixture-b)\n"
    )
    (tools / "testkit-run.sh").write_text('printf "testkit\\n" >> "$WRAPPER_EVENTS"\n')
    binaries = tmp_path / "bin"
    binaries.mkdir()
    gcovr = binaries / "gcovr"
    gcovr.write_text(
        "#!"
        + sys.executable
        + "\n"
        + """import json, os, sys
if '--version' in sys.argv:
    print('gcovr 7.2')
else:
    with open(os.environ['WRAPPER_REPORTS'], 'a') as out:
        out.write(json.dumps(sys.argv[1:]) + '\\n')
    if os.environ.get('STUB_GCOVR_EXIT'):
        sys.exit(int(os.environ['STUB_GCOVR_EXIT']))
    target = sys.argv[sys.argv.index('--json') + 1]
    with open(target, 'w') as out:
        json.dump({'files': [{'functions': [
            {'name': 'ngx_http_cache_turbo_warm_file_prereq_error', 'execution_count': 1},
            {'name': 'ngx_http_cache_turbo_mc_op_fail', 'execution_count': 1}]}]}, out)
"""
    )
    gcovr.chmod(0o700)
    capture_stub = root / "ci/coverage/gate/capture.py"
    capture_stub.write_text("""import importlib.util, json, os, pathlib, shlex, subprocess, sys
spec = importlib.util.spec_from_file_location('real_capture', os.environ['WRAPPER_CAPTURE_LIBRARY'])
real = importlib.util.module_from_spec(spec)
spec.loader.exec_module(real)
_state, _path, _configured = real._state, real._path, real._configured

def main():
action, args = sys.argv[1], sys.argv[2:]
with open(os.environ['WRAPPER_EVENTS'], 'a') as stream:
    stream.write('capture:' + action + ':' + json.dumps(args) + '\\n')
if action == 'start':
    run = pathlib.Path(args[1])
    (run / 'bin').mkdir(parents=True)
    (run / 'records').mkdir()
    (run / 'logs').mkdir()
    plan = real._json(args[0])
    real._write(run / 'state.json', {'plan': plan, 'plan_hash': real._key(plan)})
    for name, target in [('compiler', '/usr/bin/false'), ('gcovr', os.environ['STUB_GCOVR'])]:
        path = run / 'bin' / name
        command = [target] if name == 'compiler' else [sys.executable, __file__, 'report', str(run)]
        path.write_text('#!/bin/sh\\nexec env -u OPENROUTER_API_KEY ' + shlex.join(command) + ' "$@"\\n')
        path.chmod(0o700)
elif action == 'execute':
    if args[1] == 'unit-tests' and os.environ.get('STUB_REAL_UNIT_EXECUTE'):
        sys.exit(real.main(['execute', *args]))
    status = subprocess.run(['env', '-u', 'OPENROUTER_API_KEY', *args[3:]], check=False).returncode
    if args[1] == 'runtime-build' and status == 0:
        run, state = real._state(args[0])
        entry = state['plan']['profiles'][0]['configure']
        result = {'argv': entry['arguments'], 'directory': entry['directory'], 'returncode': 0}
        for stream in ('stdout', 'stderr'):
            path = run / stream
            path.write_text('')
            result[stream] = str(path)
            result[stream + '_sha256'] = real._hash(path)
        probe = run / 'records/probe.json'
        real._write(probe, {'result': result, 'source': None, 'outputs': []})
        real._write(run / 'records' / ('configure-' + real._key(['runtime', entry]) + '.json'),
            {'entry': entry, 'result': result, 'generated': {p: real._hash(p) for p in entry['generated']},
             'probes': [] if os.environ.get('STUB_NO_PROBES') else [str(probe)]})
    sys.exit(0 if status == 0 else 2)
elif action == 'report':
    sys.exit(0 if subprocess.run(['env', '-u', 'OPENROUTER_API_KEY', os.environ['STUB_GCOVR'], *args[1:]], check=False).returncode == 0 else 2)

if __name__ == '__main__':
    main()
""")
    stub_text = capture_stub.read_text()
    start = stub_text.index("action, args =")
    end = stub_text.index("\nif __name__")
    capture_stub.write_text(
        stub_text[:start]
        + "\n".join("    " + line for line in stub_text[start:end].splitlines())
        + stub_text[end:]
    )
    testkit = tmp_path / "testkit"
    testkit.mkdir()
    events, reports = tmp_path / "events", tmp_path / "reports"
    env = {
        key: value
        for key, value in os.environ.items()
        if key in ("PATH", "LANG", "LC_ALL", "PYTHONPATH", "C448_TRACE_DIR")
    }
    env.update(
        PATH=str(binaries) + ":" + env["PATH"],
        BUILD_ROOT=str(tmp_path / "build"),
        COVERAGE_OUT=str(tmp_path / "report"),
        TESTKIT_ROOT=str(testkit),
        WRAPPER_EVENTS=str(events),
        WRAPPER_REPORTS=str(reports),
        WRAPPER_UNIT_ENV=str(tmp_path / "unit-env.json"),
        WRAPPER_CAPTURE_LIBRARY=str(Path(capture.__file__)),
        BLOB_CC=str(gcovr),
        STUB_GCOVR=str(gcovr),
        PYTHONDONTWRITEBYTECODE="1",
        PS4="+ ${BASH_SOURCE}:${LINENO}: ",
    )
    plan = wrapper_plan(root, env)
    (tmp_path / "plan.json").write_text(json.dumps(plan))
    return root, env, events, reports


def wrapper_plan(root, env):
    """Independent finite C393 wrapper contract; no native admission claim."""
    unit = root / "ci/tests/unit"
    tree = Path(env["BUILD_ROOT"]) / "nginx-1.31.3"
    out = Path(env["COVERAGE_OUT"]) / "unit"
    configure_input = root / "fixture-configure-input"
    configure_input.write_text("inert configured input\n")
    drivers = [
        ("test_stats_negotiate", "capture-negotiate"),
        ("test_stats_adapter", "capture-adapter"),
        ("test_stats_capacity", "stats-capacity-coverage"),
        ("test_stats_schema", "stats-schema-coverage"),
        ("test_stats_vhost_registry", "capture-registry"),
        ("test_stats_vhost_cache", "capture-cache"),
    ]
    return {
        "source_root": str(root),
        "platform": "unix64",
        "inputs": [
            {"path": str(unit / (driver + suffix))}
            for driver, _destination in drivers
            for suffix in (".py", ".c")
        ],
        "profiles": [
            {
                "id": "runtime",
                "configure": {
                    "directory": str(tree),
                    "arguments": ["./configure", "--with-cc-opt=--coverage"],
                    "inputs": {str(configure_input): capture._hash(configure_input)},
                    "generated": [str(tree / "objs/ngx_auto_config.h")],
                },
            },
            {
                "id": "unit",
                "build_inputs": [
                    {
                        "output": str(unit / output),
                        "arguments": [
                            "fixture-compiler",
                            *[
                                "-I" + str(tree / include)
                                for include in (
                                    "src/core",
                                    "src/event",
                                    "src/os/unix",
                                    "objs",
                                )
                            ],
                        ],
                    }
                    for output in ("layout_check.o", "ngx_rbtree.san.o")
                ],
                "compiles": [
                    {
                        "source": str(unit / (driver + ".c")),
                        "output": str(unit / destination / driver),
                        "arguments": [
                            "fixture-compiler",
                            str(unit / (driver + ".c")),
                            "-o",
                            str(unit / destination / driver),
                        ],
                        "notes": str(unit / destination / (driver + ".gcno")),
                        "counters": str(unit / destination / (driver + ".gcda")),
                    }
                    for driver, destination in drivers[:4]
                ],
                "steps": [
                    {"id": "unit-tests", "argv": ["bash", str(unit / "run.sh")]},
                    {
                        "id": "unit-stats-control",
                        "argv": ["python3", str(unit / "test_stats_coverage.py")],
                    },
                    {
                        "id": "unit-capacity-control",
                        "argv": ["python3", str(unit / "test_capacity_coverage.py")],
                    },
                ],
                "report": {
                    "path": str(out / "coverage.json"),
                    "arguments": [
                        str(unit),
                        "--root",
                        str(root),
                        "--filter",
                        str(root / "src") + "/",
                        "--object-directory",
                        str(unit),
                        "--gcov-ignore-errors=all",
                        "--merge-mode-functions=merge-use-line-min",
                        "--branches",
                        "--decisions",
                        "--print-summary",
                        "--html-details",
                        str(out / "index.html"),
                        "--xml",
                        str(out / "coverage.xml"),
                        "--txt",
                        str(out / "coverage.txt"),
                        "--json-pretty",
                        "--json",
                        str(out / "coverage.json"),
                    ],
                },
            },
            {"id": "testkit"},
        ],
    }


@pytest.mark.parametrize("enabled", [False, True], ids=["default", "capture"])
@pytest.mark.parametrize(
    "failure", ["", "unit", "report"], ids=["success", "unit-failure", "report-failure"]
)
def test_coverage_wrapper_execution_regression(
    wrapper_fixture, tmp_path, enabled, failure
):
    root, env, events, reports = wrapper_fixture
    if enabled:
        env.update(
            CT_COVERAGE_PLAN=str(tmp_path / "plan.json"),
            CT_COVERAGE_CAPTURE=str(tmp_path / "captured"),
        )
    env["COVERAGE_FAIL_UNDER"] = "87.5"
    if failure == "unit":
        env["STUB_UNIT_EXIT"] = "7"
    elif failure == "report":
        env["STUB_GCOVR_EXIT"] = "8"
    done = subprocess.run(
        [
            "env",
            "-u",
            "OPENROUTER_API_KEY",
            "bash",
            "-x",
            "ci/tools/coverage.sh",
            "nginx",
            "1.31.3",
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    (tmp_path / "wrapper.trace").write_text(done.stderr)
    assert done.returncode == (
        2
        if failure and enabled
        else 7
        if failure == "unit"
        else 8
        if failure == "report"
        else 0
    )
    text = events.read_text()
    if failure:
        assert "capture:finish" not in text
        assert "stage" not in text
        return
    invocations = [json.loads(line) for line in reports.read_text().splitlines()]
    assert len(invocations) == 4
    assert all("--gcov-ignore-errors=all" in args for args in invocations[:3])
    assert "--gcov-ignore-errors=all" not in invocations[3]
    assert invocations[0][invocations[0].index("--fail-under-line") + 1] == "87.5"
    assert all("--fail-under-line" not in args for args in invocations[1:])
    unit = root / "ci/tests/unit"
    assert (
        invocations[1] == wrapper_plan(root, env)["profiles"][1]["report"]["arguments"]
    )
    assert [args[0] for args in invocations[:3]] == [
        str(Path(env["BUILD_ROOT"]) / "nginx-1.31.3/objs/addon/src"),
        str(unit),
        str(Path(env["BUILD_ROOT"]) / "nginx-1.31.3-testkit-coverage/objs/addon/src"),
    ]
    assert [
        invocations[3][i + 1]
        for i, arg in enumerate(invocations[3][:-1])
        if arg == "--add-tracefile"
    ] == [
        str(tmp_path / "report/coverage.json"),
        str(tmp_path / "report/testkit/coverage.json"),
        str(tmp_path / "report/unit/coverage.json"),
    ]
    if enabled:
        assert text.count("capture:execute:") == 7
        assert text.count("capture:checkpoint:") == 3
        assert text.count("capture:report:") == 4
        assert text.count("capture:finish:") == 1
        assert "build:" + str(tmp_path / "captured/bin/compiler") in text
        commands = [
            json.loads(line.removeprefix("capture:execute:"))
            for line in text.splitlines()
            if line.startswith("capture:execute:")
        ]
        assert [args[1] for args in commands] == [
            "runtime-build",
            "runtime-tests",
            "unit-tests",
            "unit-stats-control",
            "unit-capacity-control",
            "testkit-build",
            "testkit-tests",
        ]
        assert [args[3:] for args in commands[2:5]] == [
            step["argv"] for step in wrapper_plan(root, env)["profiles"][1]["steps"]
        ]
    else:
        assert "capture:" not in text


@pytest.mark.parametrize("abi", ["unix64", "unix32"], ids=str)
def test_coverage_wrapper_retained_outputs(wrapper_fixture, tmp_path, abi, capture_parent):
    root, env, events, _reports = wrapper_fixture
    plan = wrapper_plan(root, env)
    plan["platform"] = abi
    env["UNIT_CFLAGS"] = "-m32" if abi == "unix32" else ""
    done = run_retained_wrapper(
        wrapper_fixture, tmp_path, plan, capture_parent=capture_parent
    )
    assert done.returncode == 0, done.stderr
    observed = json.loads(Path(env["WRAPPER_UNIT_ENV"]).read_text())
    unit = root / "ci/tests/unit"
    assert observed == {
        "STATS_NEGOTIATE_TEST_OUT": str(unit / "capture-negotiate"),
        "STATS_ADAPTER_TEST_OUT": str(unit / "capture-adapter"),
        "CAPACITY_TEST_OUT": str(unit / "stats-capacity-coverage"),
        "STATS_TEST_OUT": str(unit / "stats-schema-coverage"),
        "REGISTRY_TEST_OUT": str(unit / "capture-registry"),
        "VHOST_CACHE_TEST_OUT": str(unit / "capture-cache"),
        "NGINX_SRC": str(Path(env["BUILD_ROOT"]) / "nginx-1.31.3/src"),
        "NGINX_OBJS": str(Path(env["BUILD_ROOT"]) / "nginx-1.31.3/objs"),
        "COVERAGE": "1",
        "UNIT_CFLAGS": env["UNIT_CFLAGS"],
    }
    assert " " in str(unit)
    assert "capture:finish:" in events.read_text()


# The character class ci/tools/coverage.sh accepts for the capture directory.
SHELL_SAFE_PATH = re.compile(r"[A-Za-z0-9_@%+=:,./-]+")


def shell_safe_tmp_root(candidates=None):
    """First existing candidate temp root that needs no shell quoting, so a
    TMPDIR with spaces or metacharacters cannot reach the capture directory."""
    for root in candidates or (tempfile.gettempdir(), "/tmp", "/var/tmp"):
        if SHELL_SAFE_PATH.fullmatch(root) and os.path.isdir(root) and os.access(root, os.W_OK):
            return root
    raise RuntimeError("no shell-safe temp root available")


@pytest.fixture(name="capture_parent")
def shell_safe_capture_parent():
    """A shell-safe capture parent: pytest's basetemp or TMPDIR may contain
    spaces, which coverage.sh rejects for the capture directory (nginx
    configure re-parses CC)."""
    parent = Path(tempfile.mkdtemp(prefix="ct-capture-", dir=shell_safe_tmp_root()))
    yield parent
    shutil.rmtree(parent, ignore_errors=True)


def test_shell_safe_tmp_root_skips_unsafe_candidates(tmp_path):
    spaced = tmp_path / "with space"
    spaced.mkdir()
    # Not under tmp_path: a spaced --basetemp would make it unsafe too.
    safe = Path(tempfile.mkdtemp(prefix="ct-safe-", dir=shell_safe_tmp_root()))
    try:
        assert shell_safe_tmp_root([str(spaced), str(safe)]) == str(safe)
        assert shell_safe_tmp_root([str(safe)]) == str(safe)
    finally:
        shutil.rmtree(safe, ignore_errors=True)
    with pytest.raises(RuntimeError):
        shell_safe_tmp_root([str(spaced), str(tmp_path / "missing")])


def test_capture_parent_is_shell_safe_with_spaced_tmpdir(tmp_path, monkeypatch):
    spaced = tmp_path / "tmp dir"
    spaced.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(spaced))
    parent = Path(tempfile.mkdtemp(prefix="ct-capture-", dir=shell_safe_tmp_root()))
    try:
        assert SHELL_SAFE_PATH.fullmatch(str(parent))
        assert str(spaced) not in str(parent)
    finally:
        shutil.rmtree(parent, ignore_errors=True)


def run_retained_wrapper(fixture, tmp_path, plan, capture_parent=None):
    root, env, _events, _reports = fixture
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    env.update(
        CT_COVERAGE_PLAN=str(path),
        CT_COVERAGE_CAPTURE=str((capture_parent or tmp_path) / "captured"),
    )
    done = subprocess.run(
        ["bash", "-x", "ci/tools/coverage.sh", "nginx", "1.31.3"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    (tmp_path / "wrapper.trace").write_text(done.stderr)
    return done


@pytest.mark.parametrize(
    "change",
    [
        "outside-negotiate",
        "outside-adapter",
        "outside-capacity",
        "outside-schema",
        "outside-registry",
        "outside-cache",
        "omitted-negotiate",
        "omitted-adapter",
        "omitted-capacity",
        "omitted-schema",
        "omitted-registry",
        "omitted-cache",
        "omitted-shm-src",
        "omitted-shm-objs",
        "symlink",
        "alias",
        "preexisting-directory",
        "preexisting-file",
        "relative",
        "old-shm-src",
        "old-shm-objs",
        "width-subset",
        "blob-unavailable",
        "cflags",
        "ldflags",
        "abi",
        "missing-abi",
        "control",
        "case",
        "mutation",
        "source",
        "extractor",
        "gcov-prefix",
        "source-root",
        "no-configure",
        "old-configure",
        "no-build-input",
        "old-build-include",
        "no-negotiate",
        "no-adapter",
        "no-capacity",
        "no-schema",
        "duplicate-compile",
        "wrong-output",
        "wrong-o",
        "missing-o",
        "trailing-o",
        "notes",
        "counters",
        "missing-driver",
        "missing-witness",
        "steps",
        "control-command",
        "report-scan",
        "report-object",
        "report-flags",
        "report-extra-scan",
        "report-path",
        "missing-auto-config",
        "missing-src",
        "stale-auto-config",
        "missing-configure-probe",
    ],
    ids=str,
)
def test_coverage_wrapper_retained_rejections(wrapper_fixture, tmp_path, change, capture_parent):
    root, env, events, reports = wrapper_fixture
    plan = wrapper_plan(root, env)
    unit = root / "ci/tests/unit"
    profile = plan["profiles"][1]
    expected = "coverage:"
    names = {
        "negotiate": "STATS_NEGOTIATE_TEST_OUT",
        "adapter": "STATS_ADAPTER_TEST_OUT",
        "capacity": "CAPACITY_TEST_OUT",
        "schema": "STATS_TEST_OUT",
        "registry": "REGISTRY_TEST_OUT",
        "cache": "VHOST_CACHE_TEST_OUT",
    }
    if change.startswith("outside-"):
        env[names[change.removeprefix("outside-")]] = str(tmp_path / "outside scan")
        expected = "retained unit output must be exact"
    elif change.startswith("omitted-"):
        name = change.removeprefix("omitted-")
        variable = {"shm-src": "NGINX_SRC", "shm-objs": "NGINX_OBJS"}.get(
            name, names.get(name)
        )
        script = root / "ci/tools/coverage.sh"
        lines = script.read_text().splitlines(keepends=True)
        matching = [
            line for line in lines if line.startswith("    export " + variable + "=")
        ]
        assert len(matching) == 1
        script.write_text("".join(line for line in lines if line not in matching))
        expected = (
            "fresh SHM source and auto-config"
            if name.startswith("shm-")
            else "canonical absolute capture path"
        )
    elif change in (
        "symlink",
        "alias",
        "preexisting-directory",
        "preexisting-file",
        "relative",
    ):
        path = unit / "capture-negotiate"
        if change == "symlink":
            target = tmp_path / "outside"
            target.mkdir()
            path.symlink_to(target, target_is_directory=True)
            expected = "canonical absolute capture path"
        elif change == "alias":
            env["STATS_NEGOTIATE_TEST_OUT"] = str(unit) + "/unused/../capture-negotiate"
            expected = "canonical absolute capture path"
        elif change == "relative":
            env["STATS_NEGOTIATE_TEST_OUT"] = "capture-negotiate"
            expected = "canonical absolute capture path"
        elif change == "preexisting-directory":
            path.mkdir()
            (path / "shadow-schema.h").write_text("decoy")
            expected = "retained unit output must be exact"
        else:
            path.write_text("decoy")
            expected = "retained unit output must be exact"
    elif change in ("old-shm-src", "old-shm-objs"):
        key = "NGINX_SRC" if change.endswith("src") else "NGINX_OBJS"
        env[key] = str(
            root / ".build/nginx-1.31.3" / ("src" if key == "NGINX_SRC" else "objs")
        )
        expected = "fresh SHM source and auto-config"
    elif change == "width-subset":
        env["UNIT_WIDTH_ONLY"] = "1"
        expected = "UNIT_WIDTH_ONLY cannot capture complete units"
    elif change == "blob-unavailable":
        env["BLOB_CC"] = str(tmp_path / "unavailable-compiler")
        expected = "available BLOB compiler"
    elif change in (
        "cflags",
        "ldflags",
        "abi",
        "control",
        "case",
        "mutation",
        "source",
        "extractor",
        "gcov-prefix",
    ):
        key = {
            "cflags": "CFLAGS",
            "ldflags": "LDFLAGS",
            "abi": "UNIT_CFLAGS",
            "control": "CTRL_VARIANT_NO_GEN_NORMALIZE",
            "case": "STATS_NEGOTIATE_CASE",
            "mutation": "VHOST_CACHE_MUTATION",
            "source": "STATS_ADAPTER_MODULE_SOURCE",
            "extractor": "EXTRACTOR",
            "gcov-prefix": "GCOV_PREFIX",
        }[change]
        env[key] = "unadmitted"
        expected = "unsupported unit capture environment: " + key
    elif change == "missing-abi":
        plan["platform"] = "unix32"
        env.pop("UNIT_CFLAGS", None)
        expected = "unit ABI flags differ from plan"
    elif change == "source-root":
        plan["source_root"] = str(tmp_path)
        expected = "unit source root differs from plan"
    elif change == "no-configure":
        # Stub receipt publication requires a configure; omit only after build.
        (root / "ci/tools/test_runtime.py").write_text(
            'import json, os, pathlib\np = pathlib.Path(os.environ["CT_COVERAGE_CAPTURE"]) / "state.json"\n'
            's = json.loads(p.read_text())\ns["plan"]["profiles"][0].pop("configure")\n'
            'import importlib.util\nspec = importlib.util.spec_from_file_location("c", os.environ["WRAPPER_CAPTURE_LIBRARY"])\n'
            "c = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(c)\n"
            's["plan_hash"] = c._key(s["plan"])\np.write_text(json.dumps(s))\n'
        )
        expected = "fresh runtime configure tree"
    elif change == "old-configure":
        plan["profiles"][0]["configure"]["directory"] = str(
            root / ".build/nginx-1.31.3"
        )
        expected = "fresh runtime configure tree"
    elif change == "no-build-input":
        profile["build_inputs"].pop()
        expected = "both fresh SHM build inputs"
    elif change == "old-build-include":
        profile["build_inputs"][0]["arguments"][-1] = "-I" + str(
            root / ".build/nginx-1.31.3/objs"
        )
        expected = "SHM include roots differ"
    elif change.startswith("no-"):
        index = ["no-negotiate", "no-adapter", "no-capacity", "no-schema"].index(change)
        profile["compiles"].pop(index)
        expected = "retained unit output differs from plan"
    elif change == "duplicate-compile":
        profile["compiles"].append(copy.deepcopy(profile["compiles"][0]))
        expected = "retained unit output differs from plan"
    elif change == "wrong-output":
        profile["compiles"][0]["output"] = str(unit / "other/test_stats_negotiate")
        profile["compiles"][0]["arguments"][-1] = profile["compiles"][0]["output"]
        expected = "retained unit output differs from plan"
    elif change in ("wrong-o", "missing-o", "trailing-o"):
        args = profile["compiles"][0]["arguments"]
        if change == "wrong-o":
            args[-1] = str(tmp_path / "outside-binary")
        elif change == "missing-o":
            args.remove("-o")
        else:
            args.pop()
        expected = "retained unit output differs from plan"
    elif change in ("notes", "counters"):
        profile["compiles"][0][change] = str(tmp_path / "outside.gcno")
        expected = "notes/counters outside output directory"
    elif change in ("missing-driver", "missing-witness"):
        index = 0 if change == "missing-driver" else -1
        plan["inputs"].pop(index)
        expected = "unit driver omitted from static inputs"
    elif change in ("steps", "control-command"):
        if change == "steps":
            profile["steps"].pop()
        else:
            profile["steps"][1]["argv"][0] = "unapproved-python"
        expected = "unit selected commands differ"
    elif change.startswith("report-"):
        args = profile["report"]["arguments"]
        if change == "report-path":
            profile["report"]["path"] = str(tmp_path / "other.json")
        elif change == "report-scan":
            args[0] = str(tmp_path)
        elif change == "report-object":
            args[args.index("--object-directory") + 1] = str(tmp_path)
        elif change == "report-flags":
            args.remove("--branches")
        else:
            args.append(str(tmp_path / "extra-scan"))
        expected = "unit report scan/flags differ"
    elif change in ("missing-auto-config", "missing-src", "stale-auto-config"):
        target = (
            Path(env["BUILD_ROOT"])
            / "nginx-1.31.3"
            / ("src" if change == "missing-src" else "objs/ngx_auto_config.h")
        )
        command = (
            "p.rmdir()"
            if change == "missing-src"
            else "p.unlink()"
            if change == "missing-auto-config"
            else "p.write_text('changed')"
        )
        (root / "ci/tools/test_runtime.py").write_text(
            "from pathlib import Path\np = Path("
            + repr(str(target))
            + ")\n"
            + command
            + "\n"
        )
        if change == "missing-auto-config":
            plan["profiles"][0]["configure"]["generated"] = []
        expected = (
            "generated configure identity changed"
            if change == "stale-auto-config"
            else "fresh SHM source and auto-config"
        )
        # A usable old .build header cannot rescue the fresh-tree omission.
        decoy = root / ".build/nginx-1.31.3/objs/ngx_auto_config.h"
        decoy.parent.mkdir(parents=True)
        decoy.write_text("old configured header")
    else:
        assert change == "missing-configure-probe"
        env["STUB_NO_PROBES"] = "1"
        expected = "configure lacks recorded compiler probes"
    done = run_retained_wrapper(
        wrapper_fixture, tmp_path, plan, capture_parent=capture_parent
    )
    assert done.returncode != 0, "incomplete unit capture accepted: " + change
    assert expected in done.stderr
    text = events.read_text()
    assert '"unit-tests"' not in text
    assert "capture:finish:" not in text
    assert not reports.exists()
    assert not Path(env["WRAPPER_UNIT_ENV"]).exists()


@pytest.mark.parametrize("enabled", [False, True], ids=["default", "capture"])
def test_coverage_wrapper_compiler_failure_status(wrapper_fixture, tmp_path, enabled, capture_parent):
    root, env, events, reports = wrapper_fixture
    compiler = tmp_path / "failing compiler"
    compiler.write_text("#!/bin/sh\nexit 37\n")
    compiler.chmod(0o700)
    env.update(BLOB_CC=str(compiler), STUB_REAL_UNIT_EXECUTE="1")
    (root / "ci/tests/unit/run.sh").write_text(
        'set -eu\n"$BLOB_CC" fixture.c -o fixture\n'
    )
    if enabled:
        done = run_retained_wrapper(
            wrapper_fixture, tmp_path, wrapper_plan(root, env), capture_parent=capture_parent
        )
        assert done.returncode == 2
        receipt = (
            capture_parent
            / "captured/records"
            / ("step-" + capture._key("unit-tests") + ".json")
        )
        result = json.loads(receipt.read_text())
        assert result["returncode"] == 37
        assert result["argv"] == ["bash", str(root / "ci/tests/unit/run.sh")]
    else:
        done = subprocess.run(
            ["bash", "ci/tools/coverage.sh", "nginx", "1.31.3"],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert done.returncode == 37
    assert "capture:finish:" not in events.read_text()
    assert not reports.exists()


@pytest.mark.parametrize("missing", ["plan", "directory", "testkit"], ids=str)
def test_coverage_wrapper_partial_capture_rejected(wrapper_fixture, tmp_path, missing):
    root, env, events, _ = wrapper_fixture
    env.update(
        CT_COVERAGE_PLAN=str(tmp_path / "plan.json"),
        CT_COVERAGE_CAPTURE=str(tmp_path / "capture"),
    )
    env.pop(
        {
            "plan": "CT_COVERAGE_PLAN",
            "directory": "CT_COVERAGE_CAPTURE",
            "testkit": "TESTKIT_ROOT",
        }[missing]
    )
    done = subprocess.run(
        ["env", "-u", "OPENROUTER_API_KEY", "bash", "-x", "ci/tools/coverage.sh"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    (tmp_path / "wrapper.trace").write_text(done.stderr)
    assert done.returncode == 2
    assert "capture requires" in done.stderr
    assert not events.exists()


def test_command_evidence_and_secret_environment(tmp_path, monkeypatch):
    (tmp_path / "logs").mkdir()
    monkeypatch.setenv("OPENROUTER_API_KEY", "fixture-sentinel")
    command = [
        sys.executable,
        "-c",
        'import os; assert "OPENROUTER_API_KEY" not in os.environ; print("receipt")',
    ]
    result = capture._run(tmp_path, "python-only", command, tmp_path)
    capture._successful(result)
    assert Path(result["stdout"]).read_text() == "receipt\n"
    Path(result["stderr"]).write_text("lost error")
    with pytest.raises(ValueError, match="evidence bytes changed"):
        capture._successful(result)
    monkeypatch.setenv("CC", "/fixture/original")
    command = [
        sys.executable,
        "-c",
        'import os; assert os.environ["CC"] == "/fixture/control"',
    ]
    controlled = capture._run(
        tmp_path, "python-control", command, tmp_path, {"CC": "/fixture/control"}
    )
    capture._successful(controlled)
    assert controlled["environment"]["CC"] == "/fixture/control"
    assert os.environ["CC"] == "/fixture/original"


@pytest.fixture
def actual_dependency_extractor():
    path = Path(os.environ.get("CT_TEST_DEPENDENCY_EXTRACTOR",
                               "/opt/myguard/tools/review_lint_native.py")).resolve()
    if not path.is_file():
        pytest.skip(f"actual dependency extractor unavailable: {path}; "
                    "set CT_TEST_DEPENDENCY_EXTRACTOR to the maintained extractor")
    return path


def test_actual_dependency_predicate_rejects_unsupported_driver(
    campaign, actual_dependency_extractor
):
    path = actual_dependency_extractor
    plan = campaign["plan"]
    plan["tools"]["dependency_extractor"] = {
        "path": str(path),
        "sha256": capture._hash(path),
    }
    entry = copy.deepcopy(plan["profiles"][0]["compiles"][0])
    entry["arguments"][0] = "/usr/bin/false"
    # Call the unmocked bridge against the real cited predicate. The unsupported
    # driver rejects before any compiler command or native build is invoked.
    original_spec = importlib.util.spec_from_file_location(
        "actual_capture", Path(capture.__file__)
    )
    original = importlib.util.module_from_spec(original_spec)
    original_spec.loader.exec_module(original)
    with pytest.raises(ValueError, match="supported direct compiler"):
        original._dependencies(plan, entry)


@pytest.mark.parametrize(
    "change",
    [
        "version",
        "abi",
        "tool-fields",
        "inputs-empty",
        "input-duplicate",
        "input-hash",
        "input-roles",
        "input-unknown-role",
        "required-role",
        "profiles-type",
        "profile-type",
        "kind",
        "link-only",
        "source-suffix",
        "sources-empty",
        "sources-duplicate",
        "sources-outside",
        "overlap",
        "driver",
        "links-empty",
        "link-inputs-empty",
        "link-input-duplicate",
        "link-input-unknown",
        "link-output",
        "steps-empty",
        "step-duplicate",
        "report-argv",
        "report-path",
        "merge-argv",
        "merge-path",
        "config-flags",
    ],
    ids=str,
)
def test_strict_predeclared_plan_boundary(campaign, change):
    plan = campaign["plan"]
    p = plan["profiles"][0]
    entry, link = p["compiles"][0], p["links"][0]
    if change == "version":
        plan["schema_version"] = True
    elif change == "abi":
        plan["platform"] = "unsupported"
    elif change == "tool-fields":
        plan["tools"]["compiler"]["extra"] = 1
    elif change == "inputs-empty":
        plan["inputs"] = []
    elif change == "input-duplicate":
        plan["inputs"].append(copy.deepcopy(plan["inputs"][0]))
    elif change == "input-hash":
        plan["inputs"][0]["sha256"] = "0" * 64
    elif change == "input-roles":
        plan["inputs"][0]["roles"] = []
    elif change == "input-unknown-role":
        plan["inputs"][0]["roles"] = ["test_results"]
    elif change == "required-role":
        plan["inputs"].pop(0)
    elif change == "profiles-type":
        plan["profiles"] = None
    elif change == "profile-type":
        plan["profiles"] = [1]
    elif change == "kind":
        entry["kind"] = "guess"
    elif change == "link-only":
        entry["link_only"] = ["--coverage"]
    elif change == "source-suffix":
        entry["source"] += ".cpp"
    elif change == "sources-empty":
        entry["report_sources"] = []
    elif change == "sources-duplicate":
        entry["report_sources"] *= 2
    elif change == "sources-outside":
        entry["report_sources"] = [str(campaign["root"] / "outside.c")]
    elif change == "overlap":
        entry["output"] = entry["source"]
    elif change == "driver":
        entry["arguments"][0] = "/unplanned/compiler"
    elif change == "links-empty":
        p["links"] = []
    elif change == "link-inputs-empty":
        link["inputs"] = []
    elif change == "link-input-duplicate":
        link["inputs"] *= 2
    elif change == "link-input-unknown":
        link["inputs"] = [str(campaign["root"] / "unknown.o")]
    elif change == "link-output":
        link["output"] = entry["output"]
    elif change == "steps-empty":
        p["steps"] = []
    elif change == "step-duplicate":
        p["steps"] *= 2
    elif change == "report-argv":
        p["report"]["arguments"] = []
    elif change == "report-path":
        p["report"]["path"] = entry["output"]
    elif change == "merge-argv":
        plan["merge"]["arguments"] = []
    elif change == "merge-path":
        plan["merge"]["path"] = p["report"]["path"]
    else:
        plan["identity"]["config"]["flags"] = False
    with pytest.raises(ValueError, match="."):
        campaign["begin"]()
    assert not (campaign["run"] / "seal.json").exists()


@pytest.mark.parametrize(
    "field", ["head", "files", "index", "diff", "merge-base", "version"], ids=str
)
def test_capture_start_independent_identity(campaign, monkeypatch, field):
    if field == "files":
        campaign["candidate"]["files"] = {}
    elif field == "merge-base":
        monkeypatch.setattr(capture, "_git", lambda *_args: b"c" * 40)
    elif field == "version":
        campaign["plan"]["identity"]["config"]["compiler_version"] = "unmatched"
    else:
        campaign["candidate"][field] = "0" * (40 if field == "head" else 64)
    with pytest.raises(ValueError, match="mismatch"):
        campaign["begin"]()


@pytest.mark.parametrize(
    "change",
    ["unplanned", "association", "tool", "dependency", "source-omitted", "failure"],
    ids=str,
)
def test_compiler_execution_boundaries(campaign, monkeypatch, change):
    entry = campaign["plan"]["profiles"][0]["compiles"][0]
    if change == "association":
        entry["arguments"][entry["arguments"].index("-o") + 1] = str(
            campaign["root"] / "different.o"
        )
    campaign["begin"]()
    monkeypatch.setenv("CT_COVERAGE_PHASE", "runtime")
    arguments = entry["arguments"][1:]
    if change == "unplanned":
        arguments = ["--coverage", "unplanned.c"]
    elif change == "tool":
        Path(campaign["plan"]["tools"]["compiler"]["path"]).write_text("changed")
    elif change == "dependency":
        original_run = capture._run

        def run_with_drift(*args, **kwargs):
            result = original_run(*args, **kwargs)
            Path(entry["source"]).write_text("changed during compile")
            return result

        monkeypatch.setattr(capture, "_run", run_with_drift)
    elif change == "source-omitted":
        monkeypatch.setattr(capture, "_dependencies", lambda *_args: ({}, [], []))
    elif change == "failure":
        campaign["settings"]["returncode"] = 1
    diagnostic = (
        "compiler dependency identity mismatch|dependency bytes changed during compilation"
        if change == "dependency"
        else "unplanned|association|identity|command failed"
    )
    with pytest.raises(ValueError, match=diagnostic):
        capture.compiler(campaign["run"], arguments)


def test_report_binds_pinned_gcov(campaign, monkeypatch):
    campaign["begin"]()
    monkeypatch.setenv("GCOV", "/foreign/gcov")
    campaign["produce"](capture.PROFILES[0], checkpoint=False)
    gcov = campaign["plan"]["tools"]["gcov"]["path"]
    reports = [call for call in campaign["calls"] if call[0].startswith("report-")]
    assert reports and all(call[3] == capture._gcov_environment(gcov) for call in reports)
    assert all(shlex.split(call[3]["GCOV"]) == [gcov] for call in reports)
    # A gcovr.cfg under --root outranks $GCOV; only the command line beats it,
    # so the pinned gcov is also the last --gcov-executable argument.
    profile = campaign["plan"]["profiles"][0]
    for call in reports:
        assert call[1][:-2] == [
            campaign["plan"]["tools"]["gcovr"]["path"], *profile["report"]["arguments"]
        ]
        assert call[1][-2] == "--gcov-executable"
        assert shlex.split(call[1][-1]) == [gcov]


@pytest.mark.parametrize("where", ["profile", "merge"], ids=str)
@pytest.mark.parametrize(
    "option", [["--gcov-executable", "/foreign/gcov"], ["--gcov-executable=/foreign/gcov"]],
    ids=["separate", "joined"],
)
def test_plan_report_cannot_choose_gcov(campaign, where, option):
    plan = campaign["plan"]
    spec = plan["merge"] if where == "merge" else plan["profiles"][0]["report"]
    spec["arguments"] = [*spec["arguments"], *option]
    with pytest.raises(ValueError, match="gcov-executable"):
        campaign["begin"]()
    assert not campaign["run"].exists()


@pytest.mark.parametrize("branches", [False, True], ids=["plain", "branches"])
def test_gcovr_progress_stderr_is_not_a_diagnostic(campaign, branches):
    # gcovr 7.2 always logs two INFO progress lines on success, plus a
    # deprecation warning for the --branches flag coverage.sh passes.
    plan = campaign["plan"]
    if branches:
        for spec in [p["report"] for p in plan["profiles"]] + [plan["merge"]]:
            spec["arguments"].append("--branches")
    campaign["settings"]["report_progress"] = True
    campaign["begin"]()
    campaign["complete"]()
    result = capture.finish(campaign["run"])
    seal.verify_seal(
        campaign["run"] / "bundle", result, encode(trusted_materialized_identity(campaign))
    )
    reports = list((campaign["run"] / "logs").glob("report-*.err"))
    assert len(reports) == len(capture.PROFILES) + 1
    assert all(
        r.read_text() == (GCOVR_BRANCHES_WARNING if branches else "") + GCOVR_PROGRESS
        for r in reports
    )


@pytest.mark.parametrize(
    "stderr",
    [
        GCOVR_BRANCHES_WARNING + GCOVR_PROGRESS,
        GCOVR_PROGRESS + "(WARNING) Ignored gcov error\n",
        GCOVR_PROGRESS + "(ERROR) Trouble processing gcov output\n",
        GCOVR_PROGRESS + GCOVR_PROGRESS,
        "(INFO) Reading coverage data... extra\n(INFO) Writing coverage report...\n",
        GCOVR_PROGRESS.rstrip("\n"),
        "(INFO) Writing coverage report...\n(INFO) Reading coverage data...\n",
    ],
    ids=[
        "branches-warning-without-flag",
        "warning",
        "error",
        "repeated",
        "lookalike",
        "truncated",
        "reordered",
    ],
)
def test_report_rejects_other_gcovr_stderr(tmp_path, stderr):
    err = tmp_path / "report.err"
    out = tmp_path / "report.out"
    err.write_text(stderr)
    out.write_text("")
    result = {
        "argv": ["/pinned/gcovr", "--json", "r.json"],
        "returncode": 0,
        "stdout": str(out),
        "stderr": str(err),
        "stdout_sha256": capture._hash(out),
        "stderr_sha256": capture._hash(err),
    }
    with pytest.raises(ValueError, match="diagnostics"):
        capture._report_successful(result)


@pytest.mark.parametrize("stage", ["report", "profile", "finish"], ids=str)
def test_report_diagnostic_rejected_at_every_recheck(campaign, monkeypatch, stage):
    # report() refuses a diagnostic run; the profile checkpoint and finish()
    # re-read the retained receipt and refuse one written after it.
    campaign["settings"]["report_progress"] = True
    campaign["begin"]()
    phase = capture.PROFILES[0]
    if stage == "report":
        campaign["settings"]["report_error"] = True
        with pytest.raises(ValueError, match="diagnostics"):
            campaign["produce"](phase)
        return
    if stage == "profile":
        campaign["produce"](phase, checkpoint=False)
        key = "report-" + phase
    else:
        campaign["complete"]()
        key = "report-merge"
    receipt = campaign["run"] / "records" / (key + ".json")
    record = json.loads(receipt.read_text())
    err = Path(record["result"]["stderr"])
    err.write_text(err.read_text() + "(WARNING) late gcov error\n")
    record["result"]["stderr_sha256"] = capture._hash(err)
    receipt.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="diagnostics"):
        if stage == "profile":
            capture.checkpoint(campaign["run"], phase)
        else:
            capture.finish(campaign["run"])


@pytest.mark.parametrize("path", ["/opt/gcc 14/bin/gcov", "/opt/it's/gcov", "/usr/bin/gcov"])
def test_gcov_environment_survives_gcovr_split(path):
    assert shlex.split(capture._gcov_environment(path)["GCOV"]) == [path]


def test_run_records_gcov_binding(tmp_path, monkeypatch):
    (tmp_path / "logs").mkdir()
    monkeypatch.setenv("GCOV", "/foreign/gcov")
    result = capture._run(tmp_path, "probe", ["true"], tmp_path, {"GCOV": "/pinned/gcov"})
    assert result["environment"]["GCOV"] == "/pinned/gcov"


# Mirrors colorlog under gcovr 7.2: a present FORCE_COLOR colours even a
# redirected stderr and outranks NO_COLOR.
COLORLOG_STAND_IN = (
    "import os, sys\n"
    "color = 'FORCE_COLOR' in os.environ\n"
    "for line in ('(INFO) Reading coverage data...', '(INFO) Writing coverage report...'):\n"
    "    sys.stderr.write(('\\033[34m' + line + '\\033[0m' if color else line) + '\\n')\n"
)


@pytest.mark.parametrize("tool", ["stand-in", "gcovr"], ids=str)
@pytest.mark.parametrize("force", ["1", ""], ids=["force-1", "force-empty"])
def test_report_disables_forced_colour(tmp_path, monkeypatch, tool, force):
    # An inherited FORCE_COLOR must not turn gcovr's progress into ANSI bytes
    # that _report_successful() then rejects as a lost diagnostic.
    (tmp_path / "logs").mkdir()
    if tool == "gcovr":
        gcovr = shutil.which("gcovr")
        if gcovr is None:
            pytest.skip("gcovr is not installed")
        argv = [gcovr, "--root", str(tmp_path), "--json", str(tmp_path / "r.json")]
    else:
        argv = [sys.executable, "-c", COLORLOG_STAND_IN]
    monkeypatch.setenv("FORCE_COLOR", force)
    monkeypatch.delenv("NO_COLOR", raising=False)
    result = capture._run(
        tmp_path, "report-colour", argv, tmp_path, capture._gcov_environment("/usr/bin/gcov")
    )
    stderr = Path(result["stderr"]).read_bytes()
    # The empty root makes every supported gcovr log something (7.2 its
    # progress, 8.8 a warning), so there are bytes that could be coloured.
    assert stderr
    assert b"\033" not in stderr
    # The report gate rightly rejects the empty-data warning of gcovr 8.8.
    if b"(WARNING) All coverage data is filtered out." not in stderr:
        capture._report_successful(result)
    assert result["environment"]["FORCE_COLOR"] is None
    assert result["environment"]["NO_COLOR"] == "1"
    assert os.environ["FORCE_COLOR"] == force


def test_run_override_none_removes_variable(tmp_path, monkeypatch):
    (tmp_path / "logs").mkdir()
    monkeypatch.setenv("FORCE_COLOR", "1")
    command = [sys.executable, "-c", 'import os; assert "FORCE_COLOR" not in os.environ']
    capture._successful(capture._run(tmp_path, "unset", command, tmp_path, {"FORCE_COLOR": None}))
    # Without the override the variable is inherited (control for the assertion).
    inherited = capture._run(tmp_path, "inherited", command, tmp_path)
    assert inherited["returncode"] != 0
    assert inherited["environment"]["FORCE_COLOR"] == "1"


def test_report_rejects_changed_gcov(campaign, monkeypatch):
    campaign["begin"]()
    profile = campaign["plan"]["profiles"][0]
    monkeypatch.setenv("CT_COVERAGE_PHASE", profile["id"])
    real = capture._tool_hash
    gcov = campaign["plan"]["tools"]["gcov"]["path"]
    monkeypatch.setattr(
        capture, "_tool_hash", lambda path: "0" * 64 if path == gcov else real(path)
    )
    with pytest.raises(ValueError, match="report tool changed"):
        capture.report(campaign["run"], profile["report"]["arguments"])


@pytest.mark.parametrize("change", ["missing", "argv", "stale", "diagnostic"], ids=str)
def test_report_execution_boundaries(campaign, monkeypatch, change):
    campaign["begin"]()
    profile = campaign["plan"]["profiles"][0]
    arguments = profile["report"]["arguments"]
    if change == "missing":
        monkeypatch.setenv("CT_COVERAGE_PHASE", "unplanned")
    else:
        monkeypatch.setenv("CT_COVERAGE_PHASE", "runtime")
    if change == "argv":
        arguments = ["--json", "/different/report"]
    elif change == "stale":
        Path(profile["report"]["path"]).write_text("stale")
    elif change == "diagnostic":
        campaign["settings"]["report_error"] = True
    with pytest.raises(ValueError, match="unplanned|stale|diagnostics"):
        capture.report(campaign["run"], arguments)


@pytest.mark.parametrize(
    "change",
    [
        "empty",
        "functions",
        "lines",
        "number",
        "count",
        "branch",
        "duplicate",
        "missing-source",
    ],
    ids=str,
)
def test_production_record_parser(campaign, change):
    doc = campaign["document"]()
    source = doc["files"][0]
    expected = campaign["plan"]["profiles"][0]["compiles"][0]["report_sources"]
    if change == "empty":
        doc = []
    elif change == "functions":
        source["functions"] = None
    elif change == "lines":
        source["lines"] = []
    elif change == "number":
        source["lines"][0]["line_number"] = True
    elif change == "count":
        source["lines"][0]["count"] = -1
    elif change == "branch":
        source["lines"][0]["branches"][0]["count"] = False
    elif change == "duplicate":
        source["lines"] *= 2
    else:
        doc["files"] = []
    with pytest.raises(
        ValueError, match="malformed|missing|invalid|duplicate|completeness"
    ):
        capture._records(doc, campaign["root"], expected)


@pytest.mark.parametrize(
    "action,arguments,target",
    [
        ("start", ["plan", "directory"], "start"),
        ("execute", ["directory", "id", "--", "argv"], "execute"),
        ("compiler", ["directory", "argv"], "compiler"),
        ("report", ["directory", "argv"], "report"),
        ("checkpoint", ["directory", "runtime"], "checkpoint"),
        ("finish", ["directory"], "finish"),
    ],
    ids=["start", "execute", "compiler", "report", "checkpoint", "finish"],
)
def test_capture_cli_routes(action, arguments, target, monkeypatch):
    calls = []

    def called(*args):
        calls.append(args)
        return 0

    monkeypatch.setattr(capture, target, called)
    assert capture.main([action, *arguments]) == 0
    expected = (
        ("directory", "id", ["argv"])
        if action == "execute"
        else (
            ("directory", ["argv"])
            if action in ("compiler", "report")
            else tuple(arguments)
        )
    )
    assert calls == [expected]


def test_capture_cli_errors(tmp_path, capsys):
    assert capture.main(["start"]) == 2
    assert "unavailable" in capsys.readouterr().err
    done = subprocess.run(
        [
            "env",
            "-u",
            "OPENROUTER_API_KEY",
            sys.executable,
            capture.__file__,
            "finish",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 2
    assert "coverage capture unavailable" in done.stderr


@pytest.mark.parametrize(
    "absolute_index", [False, True], ids=["relative-index", "absolute-index"]
)
def test_read_only_candidate_snapshot(tmp_path, monkeypatch, absolute_index):
    source, index = tmp_path / "source.c", tmp_path / "index"
    source.write_text("source")
    index.write_text("index")
    replies = {
        ("ls-files", "--cached", "--others", "--exclude-standard", "-z"): b"source.c\0",
        ("ls-files", "--deleted", "-z"): b"",
        ("rev-parse", "--git-path", "index"): str(index).encode()
        if absolute_index
        else b"index\n",
        ("rev-parse", "HEAD"): b"a" * 40,
        ("diff", "--binary", "HEAD"): b"diff",
    }
    monkeypatch.setattr(capture, "_git", lambda _root, *args: replies[args])
    identity = capture._candidate(tmp_path)
    assert identity["files"] == {str(source): capture._hash(source)}
    assert identity["index"] == capture._hash(index)
    assert identity["diff"] == hashlib.sha256(b"diff").hexdigest()


@pytest.mark.parametrize("value", ["", "relative", "/tmp/../escape", None], ids=str)
def test_capture_canonical_paths(value):
    with pytest.raises(ValueError, match="canonical absolute"):
        capture._path(value)


@pytest.mark.parametrize("change", ["selection", "operand"], ids=str)
def test_link_plan_is_not_an_observed_output_inventory(campaign, change):
    link = campaign["plan"]["profiles"][0]["links"][0]
    link["arguments"].insert(
        1, "-fuse-ld=unqualified" if change == "selection" else "/omitted/input.o"
    )
    with pytest.raises(ValueError, match="unsupported linker|omitted explicit"):
        campaign["begin"]()


@pytest.mark.parametrize(
    "change", ["association", "reuse", "environment", "linker", "input-change"], ids=str
)
def test_link_execution_boundaries(campaign, monkeypatch, change):
    p = campaign["plan"]["profiles"][0]
    link = p["links"][0]
    if change == "association":
        link["arguments"][-1] = str(campaign["root"] / "different.so")
    campaign["begin"]()
    monkeypatch.setenv("CT_COVERAGE_PHASE", "runtime")
    capture.compiler(campaign["run"], p["compiles"][0]["arguments"][1:])
    if change == "reuse":
        Path(link["output"]).write_text("reused")
    elif change == "environment":
        monkeypatch.setenv("COMPILER_PATH", "/unqualified/compiler")
    elif change in ("linker", "input-change"):
        original = capture._run

        def run(*args):
            result = original(*args)
            if change == "linker" and args[1].startswith("linker-"):
                Path(result["stdout"]).write_text("/usr/bin/false")
                result["stdout_sha256"] = capture._hash(result["stdout"])
            elif change == "input-change" and args[1].startswith("link-"):
                Path(link["inputs"][0]).write_text("changed")
            return result

        monkeypatch.setattr(capture, "_run", run)
    with pytest.raises(ValueError, match="link|reused"):
        capture.compiler(campaign["run"], link["arguments"][1:])


@pytest.mark.parametrize(
    "change",
    [
        "object",
        "source",
        "gcov",
        "link",
        "report-bytes",
        "report-format",
        "report-count",
    ],
    ids=str,
)
def test_profile_checkpoint_retains_every_identity(campaign, change):
    campaign["begin"]()
    campaign["produce"]("unit", checkpoint=False)
    profile = campaign["plan"]["profiles"][1]
    entry = profile["compiles"][0]
    if change == "object":
        Path(entry["output"]).write_text("changed")
    elif change == "source":
        Path(entry["source"]).write_text("changed")
    elif change == "gcov":
        Path(campaign["plan"]["tools"]["gcov"]["path"]).write_text("changed")
    elif change == "link":
        campaign["produce"]("runtime", checkpoint=False)
        profile = campaign["plan"]["profiles"][0]
        Path(profile["links"][0]["output"]).write_text("changed")
    else:
        target = Path(profile["report"]["path"])
        doc = json.loads(target.read_text())
        if change == "report-format":
            doc["gcovr/format_version"] = "unsupported"
        else:
            doc["files"][0]["lines"][0]["count"] = 0
        target.write_text(json.dumps(doc))
        if change != "report-bytes":
            receipt = campaign["run"] / "records/report-unit.json"
            record = json.loads(receipt.read_text())
            record["sha256"] = capture._hash(target)
            receipt.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="identity|changed|stale|version|loss"):
        capture.checkpoint(campaign["run"], profile["id"])


@pytest.mark.parametrize(
    "change",
    ["candidate", "merge-inputs", "merge-count", "merge-topology", "alias"],
    ids=str,
)
def test_finish_requires_complete_current_closure(
    campaign, change, tmp_path
):
    if change == "merge-inputs":
        campaign["plan"]["merge"]["arguments"] = campaign["plan"]["merge"]["arguments"][
            2:
        ]
    elif change == "alias":
        source = Path(campaign["plan"]["profiles"][0]["compiles"][0]["source"])
        alias = tmp_path / "alias"
        os.link(source, alias)
        campaign["plan"]["inputs"].append(
            {
                "path": str(alias),
                "sha256": capture._hash(alias),
                "roles": ["dependency"],
            }
        )
    campaign["begin"]()
    if change == "merge-inputs":
        with pytest.raises(ValueError, match="incomplete merge inputs"):
            campaign["complete"]()
        return
    campaign["complete"]()
    if change == "candidate":
        campaign["candidate"]["head"] = "b" * 40
    elif change == "merge-count":
        path = Path(campaign["plan"]["merge"]["path"])
        doc = json.loads(path.read_text())
        doc["files"][0]["lines"][0]["count"] = 0
        path.write_text(json.dumps(doc))
        receipt = campaign["run"] / "records/report-merge.json"
        record = json.loads(receipt.read_text())
        record["sha256"] = capture._hash(path)
        receipt.write_text(json.dumps(record))
    elif change == "merge-topology":
        path = campaign["run"] / "records/runtime.json"
        record = json.loads(path.read_text())
        source = campaign["plan"]["profiles"][0]["compiles"][0]["source"]
        record["records"][source]["1"][1].append(1)
        path.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="candidate|merged|filesystem identity"):
        capture.finish(campaign["run"])


def add_expected_object(campaign):
    p = campaign["plan"]["profiles"][0]
    entry = copy.deepcopy(p["compiles"][0])
    entry["output"] += "-extra"
    entry["notes"] = entry["output"] + ".gcno"
    entry["counters"] = entry["output"] + ".gcda"
    entry["arguments"][-1] = entry["output"]
    p["compiles"].append(entry)
    p["links"][0]["inputs"].append(entry["output"])
    p["links"][0]["arguments"].insert(-2, entry["output"])
    return entry


def test_multiple_expected_objects_are_merged_not_discovered(campaign):
    entry = add_expected_object(campaign)
    campaign["begin"]()
    campaign["complete"]()
    result = json.loads(capture.finish(campaign["run"]))
    assert len([f for f in result["before"]["files"] if "gcno" in f["roles"]]) == 4
    runtime = json.loads((campaign["run"] / "records/runtime.json").read_text())
    assert runtime["records"][entry["source"]]["1"] == [4, [2, 2]]


def test_noncoverage_probe_and_read_only_git(campaign, monkeypatch):
    campaign["begin"]()
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(subprocess, "run", run)
    assert capture.compiler(campaign["run"], ["--version"]) == 0
    assert calls[0][0][:3] == ["env", "-u", "OPENROUTER_API_KEY"]
    assert calls[0][0][3:] == [
        campaign["plan"]["tools"]["compiler"]["path"],
        "--version",
    ]


def test_direct_git_probe_is_read_only(tmp_path):
    assert capture._git(tmp_path, "--version").startswith(b"git version ")


@pytest.mark.parametrize(
    "data",
    [
        b'{"value":1}',
        b'{"value":1}' + b" " * 5,
        b'{"value":1}' + b" " * 6,
        b'{"value":1}' + b" " * 128,
    ],
    ids=["below-limit", "exact-limit", "one-over-limit", "far-over-limit"],
)
def test_json_read_is_bounded(tmp_path, monkeypatch, data):
    path = tmp_path / "bounded.json"
    path.write_bytes(data)
    monkeypatch.setattr(capture, "LIMIT", 16)
    original_open = Path.open
    reads = []
    streams = []

    class ReadSpy:
        def __init__(self, stream):
            self.stream = stream

        def read(self, size=-1):
            assert 0 <= size <= capture.LIMIT + 1, "capture JSON read must be bounded"
            result = self.stream.read(size)
            reads.append((size, len(result)))
            return result

    @contextlib.contextmanager
    def open_spy(item, mode="r", *args, **kwargs):
        assert item == path
        assert mode == "rb"
        with original_open(item, mode, *args, **kwargs) as stream:
            streams.append(stream)
            yield ReadSpy(stream)

    monkeypatch.setattr(Path, "open", open_spy)
    if len(data) > capture.LIMIT:
        with pytest.raises(ValueError, match="^capture JSON exceeds size limit$"):
            capture._json(path)
    else:
        assert capture._json(path) == {"value": 1}
    assert reads == [(17, min(len(data), 17))]
    assert len(streams) == 1
    assert streams[0].closed


@pytest.mark.parametrize(
    ("data", "error", "message"),
    [
        (b"", json.JSONDecodeError, "Expecting value"),
        (b"{", json.JSONDecodeError, "Expecting property name"),
        (b'{"x":1,"x":2}', ValueError, "duplicate JSON key: x"),
        (b"NaN", ValueError, "nonfinite JSON constant: NaN"),
        (b"Infinity", ValueError, "nonfinite JSON constant: Infinity"),
        (b"-Infinity", ValueError, "nonfinite JSON constant: -Infinity"),
        (b'"\xff"', UnicodeDecodeError, "utf-8"),
    ],
    ids=[
        "empty", "truncated", "duplicate-key", "nan", "infinity",
        "negative-infinity", "invalid-utf8",
    ],
)
def test_json_strict_errors(tmp_path, data, error, message):
    path = tmp_path / "invalid.json"
    path.write_bytes(data)
    with pytest.raises(error, match=message):
        capture._json(path)


def test_json_valid_utf8(tmp_path):
    path = tmp_path / "unicode.json"
    path.write_bytes(b'{"value":"\xc3\xa9"}')
    assert capture._json(path) == {"value": "\u00e9"}


@pytest.mark.parametrize("kind", ["missing", "directory"], ids=str)
def test_json_filesystem_errors(tmp_path, kind):
    path = tmp_path / "unreadable.json"
    error = FileNotFoundError
    if kind == "directory":
        path.mkdir()
        error = IsADirectoryError
    with pytest.raises(error, match="unreadable.json"):
        capture._json(path)


def test_input_size_regular_file_and_tool_bounds(tmp_path, monkeypatch):
    path = tmp_path / "large.json"
    path.write_bytes(b"{}")
    monkeypatch.setattr(capture, "LIMIT", 1)
    with pytest.raises(ValueError, match="size limit"):
        capture._json(path)
    with pytest.raises(ValueError, match="bounded regular"):
        capture._hash(path)
    with pytest.raises(ValueError, match="bounded regular"):
        capture._hash(tmp_path)
    with pytest.raises(ValueError, match="absolute tool"):
        capture._tool_hash("relative")


def test_fixture_api_invalid_root():
    with pytest.raises(ValueError, match="invalid path"):
        capture.assemble_fixture_seal(None, b"{}")
    with pytest.raises(ValueError, match="canonical directory"):
        capture.assemble_fixture_seal(Path("."), b"{}")


def test_missing_tool_version_is_unavailable(campaign, monkeypatch):
    original = capture._run

    def run(*args):
        result = original(*args)
        if args[1] == "version-gcov":
            Path(result["stdout"]).write_bytes(b"")
            result["stdout_sha256"] = capture._hash(result["stdout"])
        return result

    monkeypatch.setattr(capture, "_run", run)
    with pytest.raises(ValueError, match="missing tool version"):
        campaign["begin"]()


def test_declared_dependencies_must_match_actual_bytes(campaign, monkeypatch):
    campaign["begin"]()
    monkeypatch.setenv("CT_COVERAGE_PHASE", "runtime")
    monkeypatch.setattr(
        capture,
        "_dependencies",
        lambda _plan, entry: ({entry["source"]: "0" * 64}, [], []),
    )
    entry = campaign["plan"]["profiles"][0]["compiles"][0]
    with pytest.raises(ValueError, match="dependency bytes changed"):
        capture.compiler(campaign["run"], entry["arguments"][1:])


@pytest.mark.parametrize(
    "owned", [True, False], ids=["extra-production", "unowned-header"]
)
def test_unplanned_report_source_boundary(campaign, owned):
    doc = campaign["document"]()
    additional = copy.deepcopy(doc["files"][0])
    additional["file"] = str(
        campaign["root"] / ("src/extra.c" if owned else "external/header.h")
    )
    doc["files"].append(additional)
    expected = campaign["plan"]["profiles"][0]["compiles"][0]["report_sources"]
    if owned:
        with pytest.raises(ValueError, match="unplanned production"):
            capture._records(doc, campaign["root"], expected)
    else:
        assert set(capture._records(doc, campaign["root"], expected)) == set(expected)


def test_unknown_profile_is_unavailable(campaign):
    campaign["begin"]()
    with pytest.raises(ValueError, match="invalid capture phase"):
        capture.checkpoint(campaign["run"], "unknown")


def add_control_step(campaign, identifier="unit-capacity-control"):
    plan = campaign["plan"]
    command = [
        "python3",
        str(campaign["root"] / "ci/tests/unit" / capture.CONTROL_SCRIPTS[identifier]),
    ]
    plan["profiles"][1]["steps"].append({"id": identifier, "argv": command})
    steps = [step for p in plan["profiles"] for step in p["steps"]]
    plan["identity"]["config"].update(
        selected_tests=[s["id"] for s in steps],
        test_commands=[s["argv"] for s in steps],
    )
    return command


@pytest.mark.parametrize("identifier", capture.CONTROL_SCRIPTS)
def test_auxiliary_controls_keep_results_but_only_their_own_compiler(
    campaign, monkeypatch, identifier
):
    command = add_control_step(campaign, identifier)
    campaign["begin"]()
    monkeypatch.setenv("CT_COVERAGE_PHASE", "unit")
    capture.execute(campaign["run"], identifier, command)
    assert campaign["calls"][-1][3] == {
        "CC": campaign["plan"]["tools"]["compiler"]["path"]
    }
    receipt = (
        campaign["run"] / "records" / ("step-" + capture._key(identifier) + ".json")
    )
    assert json.loads(receipt.read_text())["argv"] == command
    monkeypatch.setenv("CT_COVERAGE_PHASE", "runtime")
    capture.execute(campaign["run"], "runtime-tests", ["fixture-test", "runtime"])
    assert campaign["calls"][-1][3] is None


@pytest.mark.parametrize("kind", ["compile", "report", "phase"], ids=str)
def test_predeclared_control_cannot_be_a_candidate_action(campaign, kind):
    command = add_control_step(campaign)
    unit = campaign["plan"]["profiles"][1]
    if kind == "compile":
        unit["steps"][-1]["argv"] = unit["compiles"][0]["arguments"]
    elif kind == "report":
        unit["steps"][-1]["argv"] = [
            campaign["plan"]["tools"]["gcovr"]["path"],
            *unit["report"]["arguments"],
        ]
    else:
        unit["steps"].pop()
        campaign["plan"]["profiles"][0]["steps"].append(
            {"id": "unit-capacity-control", "argv": command}
        )
    with pytest.raises(ValueError, match="reserved auxiliary control phase/command"):
        campaign["begin"]()


@pytest.mark.parametrize("kind", ["compile", "report", "phase"], ids=str)
def test_auxiliary_live_boundary_cannot_bypass_candidate_capture(
    campaign, monkeypatch, kind
):
    command = add_control_step(campaign)
    campaign["begin"]()
    state_path = campaign["run"] / "state.json"
    state = json.loads(state_path.read_text())
    unit = state["plan"]["profiles"][1]
    if kind == "compile":
        command = unit["compiles"][0]["arguments"]
    elif kind == "report":
        command = [
            state["plan"]["tools"]["gcovr"]["path"],
            *unit["report"]["arguments"],
        ]
    unit["steps"][-1]["argv"] = command
    phase = "unit"
    if kind == "phase":
        state["plan"]["profiles"][0]["steps"].append(unit["steps"].pop())
        phase = "runtime"
    state["plan_hash"] = capture._key(state["plan"])
    state_path.write_text(json.dumps(state))
    monkeypatch.setenv("CT_COVERAGE_PHASE", phase)
    before = len(campaign["calls"])
    with pytest.raises(ValueError, match="reserved auxiliary control phase/command"):
        capture.execute(campaign["run"], "unit-capacity-control", command)
    assert len(campaign["calls"]) == before


def test_auxiliary_control_tool_must_stay_pinned(campaign, monkeypatch):
    command = add_control_step(campaign)
    campaign["begin"]()
    monkeypatch.setenv("CT_COVERAGE_PHASE", "unit")
    Path(campaign["plan"]["tools"]["compiler"]["path"]).write_text("changed")
    with pytest.raises(ValueError, match="auxiliary control compiler identity"):
        capture.execute(campaign["run"], "unit-capacity-control", command)


@pytest.mark.parametrize("marker", ["kept", "removed", "receipt-edited"], ids=str)
def test_control_violation_receipt_is_never_accepted(campaign, monkeypatch, marker):
    command = add_control_step(campaign)
    inner = capture._run

    def invoke(directory, key, argv, cwd, overrides=None):
        result = inner(directory, key, argv, cwd, overrides)
        if argv == command:
            # The control ignored a rejected candidate action and exited 0.
            capture._write(
                Path(directory) / "control-invalid.json",
                {"phase": "unit", "action": "candidate"},
            )
        return result

    monkeypatch.setattr(capture, "_run", invoke)
    campaign["begin"]()
    run = campaign["run"]
    with pytest.raises(ValueError, match="violated auxiliary control boundary"):
        campaign["produce"]("unit", checkpoint=False)
    receipt_path = (
        run / "records" / ("step-" + capture._key("unit-capacity-control") + ".json")
    )
    receipt = capture._json(receipt_path)
    assert receipt["returncode"] == 0
    assert receipt["control_violation"] is True
    assert Path(receipt["stdout"]).is_file() and Path(receipt["stderr"]).is_file()
    capture.report(run, campaign["plan"]["profiles"][1]["report"]["arguments"])
    if marker == "removed":
        # The retained receipt alone still carries the violation.
        (run / "control-invalid.json").unlink()
    elif marker == "receipt-edited":
        # The run-level marker alone still carries the violation.
        del receipt["control_violation"]
        receipt_path.write_text(json.dumps(receipt))
    with pytest.raises(ValueError, match="violated auxiliary control boundary"):
        capture.checkpoint(run, "unit")
    assert not (run / "records/unit.json").exists()


def test_checkpoint_retry_uses_fresh_gcov_logs(campaign, monkeypatch):
    inner = capture._run

    def exclusive(directory, key, argv, cwd, overrides=None):
        # The real _run() opens its logs with mode "xb" and never overwrites.
        for suffix in (".out", ".err"):
            if (Path(directory) / "logs" / (key + suffix)).exists():
                raise FileExistsError(key + suffix)
        return inner(directory, key, argv, cwd, overrides)

    monkeypatch.setattr(capture, "_run", exclusive)
    campaign["begin"]()
    run, profile = campaign["run"], campaign["plan"]["profiles"][1]
    for phase in capture.PROFILES:
        if phase != "unit":
            campaign["produce"](phase)
            continue
        campaign["produce"](phase, checkpoint=False)
        report = Path(profile["report"]["path"])
        original = report.read_bytes()
        report.write_bytes(original + b" ")
        # gcov ran for the compile entry, then the checkpoint stopped.
        with pytest.raises(ValueError, match="stale or mismatched profile report"):
            capture.checkpoint(run, phase)
        assert not (run / "records/unit.json").exists()
        report.write_bytes(original)
        capture.checkpoint(run, phase)
    key = capture._key(["unit", profile["compiles"][0]])
    first, retry = (
        run / "logs" / ("gcov-" + key + suffix + ".out") for suffix in ("", "-retry1")
    )
    assert first.is_file() and retry.is_file()
    paths = {a["path"] for a in capture._json(run / "records/unit.json")["artifacts"]}
    assert str(retry) in paths and str(first) not in paths
    monkeypatch.setenv("CT_COVERAGE_PHASE", "merge")
    capture.report(run, campaign["plan"]["merge"]["arguments"])
    capture.finish(run)


def test_materialization_rechecks_copied_bytes(campaign, monkeypatch):
    campaign["begin"]()
    campaign["complete"]()
    original = capture._hash

    def digest(path):
        if Path(path).parent.name == "inputs" and Path(path).parent.parent.parent == campaign["run"]:
            return "0" * 64
        return original(path)

    monkeypatch.setattr(capture, "_hash", digest)
    with pytest.raises(ValueError, match="materialization identity mismatch"):
        capture.finish(campaign["run"])
    # Nothing is published from the failed attempt.
    assert not any((campaign["run"] / "bundle").iterdir())
    assert not (campaign["run"] / "producer-inventory.json").exists()


@pytest.mark.parametrize("failure", ["copy", "recheck"], ids=str)
def test_failed_materialization_does_not_block_retry(campaign, monkeypatch, failure):
    # A transient copy failure after producer-results.json is staged must not
    # leave a partial bundle that makes the operator's retry refuse to run.
    campaign["begin"]()
    campaign["complete"]()
    original_hash, original_read = capture._hash, Path.read_bytes
    broken = {"armed": True}

    def read_bytes(path):
        if (
            broken["armed"]
            and failure == "copy"
            and str(path).endswith("merged.json")
            and any(campaign["run"].glob("bundle*/producer-results.json"))
        ):
            broken["fired"] = True
            raise OSError("transient read failure")
        return original_read(path)

    def digest(path):
        if (
            broken["armed"]
            and failure == "recheck"
            and Path(path).parent.name == "inputs"
            and Path(path).parent.parent.parent == campaign["run"]
        ):
            return "0" * 64
        return original_hash(path)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    monkeypatch.setattr(capture, "_hash", digest)
    with pytest.raises((OSError, ValueError), match="transient|materialization"):
        capture.finish(campaign["run"])
    assert broken.get("fired") or failure == "recheck"
    broken["armed"] = False
    result = capture.finish(campaign["run"])
    seal.verify_seal(
        campaign["run"] / "bundle", result, encode(trusted_materialized_identity(campaign))
    )
    assert sorted(p.name for p in campaign["run"].iterdir() if p.name.startswith("bundle")) == [
        "bundle"
    ]
    # A finished bundle is published once; a further finish never replaces it.
    before = {p: p.read_bytes() for p in (campaign["run"] / "bundle").rglob("*") if p.is_file()}
    with pytest.raises((OSError, ValueError), match="already finished|exists"):
        capture.finish(campaign["run"])
    assert before == {
        p: p.read_bytes() for p in (campaign["run"] / "bundle").rglob("*") if p.is_file()
    }


def _bundle_bytes(run):
    bundle = run / "bundle"
    return {str(p.relative_to(bundle)): p.read_bytes() for p in bundle.rglob("*") if p.is_file()}


def _interrupt_finalization(campaign, monkeypatch, stage):
    """Fail finish() after it published the bundle, before inventory or seal."""
    target = "_snapshot" if stage == "inventory" else "assemble_fixture_seal"
    original = getattr(capture, target)
    armed = {"on": True}

    def interrupted(root, *args):
        if armed["on"] and Path(root) == campaign["run"] / "bundle":
            armed["on"] = False
            raise OSError(28, "No space left on device")
        return original(root, *args)

    monkeypatch.setattr(capture, target, interrupted)
    with pytest.raises(OSError, match="No space left"):
        capture.finish(campaign["run"])
    assert not armed["on"]
    # The interrupted attempt already published its bundle.
    assert any((campaign["run"] / "bundle").iterdir())
    assert not (campaign["run"] / "seal.json").exists()


@pytest.mark.parametrize("stage", ["inventory", "seal"], ids=str)
def test_finish_resumes_interrupted_finalization(campaign, monkeypatch, stage):
    # A failure after publication (ENOSPC, kill) must leave finish() retryable:
    # the retry adopts the byte-identical bundle and writes inventory and seal.
    campaign["begin"]()
    campaign["complete"]()
    _interrupt_finalization(campaign, monkeypatch, stage)
    assert (campaign["run"] / "producer-inventory.json").exists() == (stage == "seal")
    published = _bundle_bytes(campaign["run"])
    result = capture.finish(campaign["run"])
    seal.verify_seal(
        campaign["run"] / "bundle", result, encode(trusted_materialized_identity(campaign))
    )
    assert (campaign["run"] / "seal.json").read_bytes() == result
    assert _bundle_bytes(campaign["run"]) == published
    inventory = json.loads((campaign["run"] / "producer-inventory.json").read_text())
    assert inventory["identity"]["source_root"] == str(campaign["run"] / "bundle")
    assert sorted(p.name for p in campaign["run"].iterdir() if p.name.startswith(("bundle", "."))) == [
        "bundle"
    ]
    # Once complete, the capture is still never finished again.
    with pytest.raises(ValueError, match="already finished"):
        capture.finish(campaign["run"])
    assert _bundle_bytes(campaign["run"]) == published


def test_finish_resumes_pending_inventory(campaign, monkeypatch):
    plan = campaign["plan"]
    base_input = next(i for i in plan["inputs"] if "base_report" in i["roles"])
    plan["inputs"].remove(base_input)
    Path(base_input["path"]).unlink()
    campaign["begin"]()
    campaign["complete"]()
    _interrupt_finalization(campaign, monkeypatch, "inventory")
    assert capture.finish(campaign["run"]) is None
    inventory = json.loads((campaign["run"] / "producer-inventory.json").read_text())
    assert inventory["seal_status"] == "pending-required-base-report"
    # Bundle + inventory is the complete pending capture.
    with pytest.raises(ValueError, match="already finished"):
        capture.finish(campaign["run"])


@pytest.mark.parametrize("damage", ["changed", "extra", "inventory", "orphan-seal"], ids=str)
def test_finish_resume_refuses_foreign_state(campaign, monkeypatch, damage):
    # Resume adopts only the bundle this capture would publish, never another.
    campaign["begin"]()
    campaign["complete"]()
    run = campaign["run"]
    _interrupt_finalization(campaign, monkeypatch, "seal" if damage == "inventory" else "inventory")
    if damage == "changed":
        (run / "bundle" / "paths.json").write_text("{}\n")
    elif damage == "extra":
        (run / "bundle" / "inputs" / "foreign").write_text("x")
    elif damage == "inventory":
        (run / "producer-inventory.json").write_text("{}\n")
    else:
        (run / "seal.json").write_text("{}")
    before = _bundle_bytes(run)
    diagnostic = {
        "changed": "differs from this capture",
        "extra": "differs from this capture",
        "inventory": "does not describe the published bundle",
        "orphan-seal": "inconsistent capture finalization",
    }[damage]
    with pytest.raises(ValueError, match=diagnostic):
        capture.finish(run)
    assert _bundle_bytes(run) == before
    assert sorted(p.name for p in run.iterdir() if p.name.startswith("bundle.")) == []


def test_finish_resume_verifies_published_bundle_in_place(campaign, monkeypatch):
    # After ENOSPC past publication, freeing room for inventory and seal must
    # be enough: resume writes no second bundle and reads no file whole.
    campaign["begin"]()
    campaign["complete"]()
    run = campaign["run"]
    _interrupt_finalization(campaign, monkeypatch, "inventory")
    published = _bundle_bytes(run)
    original_open, original_read = Path.open, Path.read_bytes

    def full_disk(path, mode="r", *args, **kwargs):
        if "x" in mode and Path(path).parent.name.startswith(("bundle.", "inputs")):
            raise OSError(28, "No space left on device")
        return original_open(path, mode, *args, **kwargs)

    whole = []

    def whole_read(path):
        if path.is_relative_to(run / "bundle"):
            whole.append(path)
        return original_read(path)

    class Verified(Exception):
        pass

    def stop(root, *args):
        raise Verified

    # Stop right after the resume check, before inventory hashing.
    with monkeypatch.context() as context:
        context.setattr(Path, "open", full_disk)
        context.setattr(Path, "read_bytes", whole_read)
        context.setattr(capture, "_snapshot", stop)
        with pytest.raises(Verified):
            capture.finish(run)
    assert whole == []
    assert not [p for p in run.iterdir() if p.name.startswith("bundle.")]
    result = capture.finish(run)
    seal.verify_seal(run / "bundle", result, encode(trusted_materialized_identity(campaign)))
    assert _bundle_bytes(run) == published


@pytest.mark.parametrize("damage", ["removed", "directory"], ids=str)
def test_finish_resume_census_mismatch_rejected(campaign, monkeypatch, damage):
    campaign["begin"]()
    campaign["complete"]()
    run = campaign["run"]
    _interrupt_finalization(campaign, monkeypatch, "inventory")
    if damage == "removed":
        next((run / "bundle" / "inputs").iterdir()).unlink()
    else:
        (run / "bundle" / "inputs" / "extra").mkdir()
    with pytest.raises(ValueError, match="differs from this capture"):
        capture.finish(run)
    assert not (run / "producer-inventory.json").exists()


def test_finish_failed_publish_rename_leaves_no_attempt(campaign, monkeypatch):
    # A rename failure after a complete copy must not strand the private
    # attempt: the operator's retry then needs room for one copy only.
    campaign["begin"]()
    campaign["complete"]()
    run = campaign["run"]
    original = Path.replace
    failed = []

    def full_rename(self, target):
        if self.name.startswith("bundle.attempt-"):
            failed.append(self.name)
            raise OSError(28, "No space left on device")
        return original(self, target)

    with monkeypatch.context() as context:
        context.setattr(Path, "replace", full_rename)
        with pytest.raises(OSError, match="No space left"):
            capture.finish(run)
    assert failed == ["bundle.attempt-0"]
    assert not [p for p in run.iterdir() if p.name.startswith("bundle.")]
    assert not any((run / "bundle").iterdir())
    assert not (run / "producer-inventory.json").exists()
    result = capture.finish(run)
    seal.verify_seal(run / "bundle", result, encode(trusted_materialized_identity(campaign)))


@pytest.mark.parametrize(
    "where", ["bundle", "bundle-descendant", "records", "capture-itself", "ancestor"],
    ids=str,
)
def test_start_rejects_outputs_in_reserved_capture_paths(campaign, where):
    # Every plan path is absent at admission, so a report under the capture
    # directory would pass freshness and later poison finish().
    run = campaign["run"]
    target = {
        "bundle": run / "bundle",
        "bundle-descendant": run / "bundle" / "inputs" / "merged.json",
        "records": run / "records" / "merged.json",
        "capture-itself": run,
        "ancestor": None,
    }[where]
    directory = run
    if target is None:
        # A capture directory below a declared output file path.
        directory, target = run / "nested", run
    merge = campaign["plan"]["merge"]
    old = merge["path"]
    merge["path"] = str(target)
    merge["arguments"] = [str(target) if a == old else a for a in merge["arguments"]]
    plan_path = run.parent / "reserved-plan.json"
    plan_path.write_text(json.dumps(campaign["plan"]))
    with pytest.raises(ValueError, match="reserved directory"):
        capture.start(plan_path, directory)
    assert not run.exists()


def test_finish_refuses_inventory_without_bundle(campaign):
    campaign["begin"]()
    campaign["complete"]()
    (campaign["run"] / "producer-inventory.json").write_text("{}\n")
    with pytest.raises(ValueError, match="inconsistent capture finalization"):
        capture.finish(campaign["run"])
    assert not any((campaign["run"] / "bundle").iterdir())


def test_publish_exposes_only_complete_files(tmp_path, monkeypatch):
    target = tmp_path / "seal.json"

    def failing(descriptor):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(capture.os, "fsync", failing)
    with pytest.raises(OSError, match="No space left"):
        capture._publish(target, b"sealed")
    assert list(tmp_path.iterdir()) == []
    monkeypatch.undo()
    capture._publish(target, b"sealed")
    assert target.read_bytes() == b"sealed"
    with pytest.raises(FileExistsError):
        capture._publish(target, b"other")
    assert target.read_bytes() == b"sealed"
    assert list(tmp_path.iterdir()) == [target]


def test_capture_main_entry_reports_unavailable(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", [capture.__file__, "finish", str(tmp_path)])
    with pytest.raises(SystemExit) as error:
        runpy.run_path(capture.__file__, run_name="__main__")
    assert error.value.code == 2
    assert "coverage capture unavailable" in capsys.readouterr().err


def test_dependency_extractor_pin_is_checked_before_import(campaign):
    spec = importlib.util.spec_from_file_location(
        "capture_pin_control", capture.__file__
    )
    original = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(original)
    campaign["plan"]["tools"]["dependency_extractor"]["sha256"] = "0" * 64
    entry = campaign["plan"]["profiles"][0]["compiles"][0]
    with pytest.raises(ValueError, match="dependency extractor identity changed"):
        original._dependencies(campaign["plan"], entry)


def test_incompatible_direct_emitted_branch_topology_is_unavailable(
    campaign, monkeypatch
):
    entry = add_expected_object(campaign)
    campaign["begin"]()
    original = capture._run

    def run(*args):
        result = original(*args)
        if args[1].startswith("gcov-") and args[2][-1] == entry["counters"]:
            path = Path(result["stdout"])
            document = json.loads(path.read_text())
            document["files"][0]["lines"][0]["branches"].pop()
            path.write_text(json.dumps(document))
            result["stdout_sha256"] = capture._hash(path)
        return result

    monkeypatch.setattr(capture, "_run", run)
    with pytest.raises(ValueError, match="incompatible emitted branch topology"):
        campaign["produce"]("runtime")


@pytest.fixture
def configured_campaign(campaign, tmp_path, monkeypatch):
    """Real subprocesses with scripts only; no native configure/compiler/build."""
    plan, run = campaign["plan"], campaign["run"]
    build = tmp_path / "configure-tree"
    build.mkdir()
    script = build / "configure"
    script.write_text(
        "#!"
        + sys.executable
        + "\n"
        + r"""
import json, os, pathlib, subprocess, sys
cc = next(arg.split('=', 1)[1] for arg in sys.argv[1:] if arg.startswith('--with-cc='))
subprocess.run(['env', '-u', 'OPENROUTER_API_KEY', cc, '-v'], check=True)
source = pathlib.Path('objs/autotest.c')
source.parent.mkdir()
flags = ['-DNGX_HTTP_CACHE_TURBO_TEST_FAULTS=1', '--coverage', '-g', '-O0',
         '-fno-omit-frame-pointer', '-D_GNU_SOURCE', '-D_FILE_OFFSET_BITS=64',
         '-o', 'objs/autotest', 'objs/autotest.c', '--coverage']
for body, expected in [('int main(void) { return 0; }', 0), ('FAIL', 7)]:
    source.write_text(body + '\n')
    done = subprocess.run(['env', '-u', 'OPENROUTER_API_KEY', cc, *flags], check=False)
    assert done.returncode == expected, (done.returncode, expected)
    for path in source.parent.glob('autotest*'):
        if path != source:
            path.unlink()
mode = os.environ.get('FIXTURE_CONFIGURE_ACTION', '')
if mode:
    directory = pathlib.Path(cc).parents[1]
    plan = json.loads((directory / 'state.json').read_text())['plan']
    profile = plan['profiles'][0]
    command = ([cc, *profile['compiles'][0]['arguments'][1:]] if mode == 'compile'
               else [str(directory / 'bin/gcovr'), *profile['report']['arguments']])
    # Even if a configure recipe ignores this rejection, capture must fail.
    subprocess.run(['env', '-u', 'OPENROUTER_API_KEY', *command], check=False)
if os.environ.get('FIXTURE_CONFIGURE_FAIL'):
    print('fixture configure failed', file=sys.stderr)
    sys.exit(9)
for name in ('Makefile', 'objs/Makefile', 'objs/ngx_auto_config.h', 'objs/ngx_auto_headers.h', 'objs/autoconf.err'):
    pathlib.Path(name).write_text('configured:' + name + '\n')
print('fixture configured')
"""
    )
    script.chmod(0o700)
    compiler = Path(plan["tools"]["compiler"]["path"])
    compiler.write_text(
        "#!"
        + sys.executable
        + "\n"
        + r"""
import pathlib, sys
if sys.argv[1:] in (['--version'], ['-v'], ['-V']):
    print('fixture compiler')
    sys.exit(0)
source = pathlib.Path(next(arg for arg in sys.argv[1:] if arg.endswith('.c')))
if source.read_text().startswith('FAIL'):
    print('fixture feature absent', file=sys.stderr)
    sys.exit(7)
output = pathlib.Path(sys.argv[sys.argv.index('-o') + 1])
output.write_text('fixture probe object')
pathlib.Path(str(output) + '.gcno').write_text('fixture probe notes')
"""
    )
    plan["tools"]["compiler"]["sha256"] = capture._hash(compiler)
    profile = plan["profiles"][0]
    profile["configure"] = {
        "directory": str(build),
        "arguments": [
            "./configure",
            "--with-cc=" + str(run / "bin/compiler"),
            "--with-cc-opt=--coverage -g -O0 -fno-omit-frame-pointer",
            "--with-ld-opt=--coverage",
        ],
        "inputs": {str(script): capture._hash(script)},
        "generated": [
            str(build / name)
            for name in (
                "Makefile",
                "objs/Makefile",
                "objs/ngx_auto_config.h",
                "objs/ngx_auto_headers.h",
                "objs/autoconf.err",
            )
        ],
    }
    profile["steps"].insert(0, {"id": "runtime-build", "argv": ["fixture-build"]})
    steps = [s for p in plan["profiles"] for s in p["steps"]]
    plan["identity"]["config"].update(
        selected_tests=[s["id"] for s in steps],
        test_commands=[s["argv"] for s in steps],
    )
    spec = importlib.util.spec_from_file_location(
        "configure_actual_run", capture.__file__
    )
    original = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(original)
    fake_run = capture._run

    def invoke(directory, key, argv, cwd, overrides=None):
        if argv[0] == "./configure":
            return original._run(directory, key, argv, cwd, overrides)
        return fake_run(directory, key, argv, cwd, overrides)

    monkeypatch.setattr(capture, "_run", invoke)

    def configure():
        monkeypatch.setenv("CT_COVERAGE_PHASE", "runtime")
        active = run / "step-active.json"
        capture._write(
            active,
            {"phase": "runtime", "id": "runtime-build", "argv": ["fixture-build"]},
        )
        try:
            with monkeypatch.context() as context:
                context.chdir(build)
                capture.configure(run, profile["configure"]["arguments"])
        finally:
            active.unlink()

    campaign.update(configure=configure, configure_build=build)
    return campaign


def test_configure_mutable_autotest_reproducer(configured_campaign):
    """The same retained argv now works only inside the exact configure hook."""
    campaign = configured_campaign
    campaign["begin"]()
    campaign["configure"]()
    run, plan = campaign["run"], campaign["plan"]
    entry = plan["profiles"][0]["configure"]
    receipt = json.loads(next((run / "records").glob("configure-*.json")).read_text())
    assert receipt["result"]["argv"] == entry["arguments"]
    assert receipt["result"]["directory"] == entry["directory"]
    assert receipt["generated"] == {
        name: capture._hash(name) for name in entry["generated"]
    }
    probes = [json.loads(Path(p).read_text()) for p in receipt["probes"]]
    assert [p["result"]["returncode"] for p in probes] == [0, 0, 7]
    assert all(
        p["result"]["argv"][0] == plan["tools"]["compiler"]["path"] for p in probes
    )
    assert [Path(p["source"]["path"]).read_text() for p in probes[1:]] == [
        "int main(void) { return 0; }\n",
        "FAIL\n",
    ]
    assert not list((run / "records").glob("compile-*.json"))
    assert not (run / "configure-active.json").exists()
    assert (
        capture.compiler(run, plan["profiles"][0]["compiles"][0]["arguments"][1:]) == 0
    )
    assert len(list((run / "records").glob("compile-*.json"))) == 1
    with pytest.raises(ValueError, match="unplanned instrumented compilation"):
        capture.compiler(run, ["--coverage", "unplanned.c"])


@pytest.mark.parametrize("kind", ["compile", "report"])
def test_candidate_actions_cannot_enter_configure(
    configured_campaign, monkeypatch, kind
):
    campaign = configured_campaign
    campaign["begin"]()
    monkeypatch.setenv("FIXTURE_CONFIGURE_ACTION", kind)
    with pytest.raises(ValueError, match="violated configure boundary"):
        campaign["configure"]()
    assert (campaign["run"] / "configure-invalid.json").exists()
    assert not list((campaign["run"] / "records").glob("compile-*.json"))
    assert not list((campaign["run"] / "records").glob("report-*.json"))


def test_failed_configure_aborts_candidate(configured_campaign, monkeypatch):
    campaign = configured_campaign
    campaign["begin"]()
    monkeypatch.setenv("FIXTURE_CONFIGURE_FAIL", "1")
    with pytest.raises(ValueError, match="command failed"):
        campaign["configure"]()
    run = campaign["run"]
    receipt = json.loads(next((run / "records").glob("configure-*.json")).read_text())
    assert receipt["result"]["returncode"] == 9
    assert "fixture configure failed" in Path(receipt["result"]["stderr"]).read_text()
    monkeypatch.setenv("CT_COVERAGE_PHASE", "runtime")
    with pytest.raises(ValueError, match="command failed"):
        capture.compiler(
            run, campaign["plan"]["profiles"][0]["compiles"][0]["arguments"][1:]
        )
    assert not list((run / "records").glob("compile-*.json"))


@pytest.mark.parametrize(
    "name",
    ["Makefile", "objs/Makefile", "objs/ngx_auto_config.h", "objs/ngx_auto_headers.h"],
)
@pytest.mark.parametrize("action", ["compile", "report", "checkpoint", "finish"])
def test_generated_config_identity_gates_every_candidate_action(
    configured_campaign, name, action, monkeypatch
):
    campaign = configured_campaign
    campaign["begin"]()
    campaign["configure"]()
    path = campaign["configure_build"] / name
    info = path.stat()
    path.write_text("changed configure bytes\n")
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
    monkeypatch.setenv("CT_COVERAGE_PHASE", "runtime")
    profile = campaign["plan"]["profiles"][0]
    with pytest.raises(ValueError, match="generated configure identity changed"):
        if action == "compile":
            capture.compiler(campaign["run"], profile["compiles"][0]["arguments"][1:])
        elif action == "report":
            capture.report(campaign["run"], profile["report"]["arguments"])
        elif action == "checkpoint":
            capture.checkpoint(campaign["run"], "runtime")
        else:
            capture.finish(campaign["run"])


@pytest.mark.parametrize(
    "change", ["phase", "argv", "cwd", "step", "input", "compiler", "stale", "missing"]
)
def test_exact_configure_admission_boundaries(configured_campaign, change, monkeypatch):
    campaign = configured_campaign
    plan, run = campaign["plan"], campaign["run"]
    campaign["begin"]()
    entry = plan["profiles"][0]["configure"]
    argv = entry["arguments"][:]
    phase, identifier, directory = "runtime", "runtime-build", entry["directory"]
    if change == "phase":
        phase = "unit"
    elif change == "argv":
        argv.append("--unplanned")
    elif change == "cwd":
        directory = str(campaign["root"])
    elif change == "step":
        identifier = "runtime-tests"
    elif change == "input":
        Path(next(iter(entry["inputs"]))).write_text("changed input")
    elif change == "compiler":
        Path(plan["tools"]["compiler"]["path"]).write_text("changed compiler")
    elif change == "stale":
        Path(entry["generated"][0]).write_text("stale")
    elif change == "missing":
        monkeypatch.setenv("CT_COVERAGE_PHASE", "runtime")
        with pytest.raises(FileNotFoundError):
            capture.compiler(run, plan["profiles"][0]["compiles"][0]["arguments"][1:])
        return
    monkeypatch.setenv("CT_COVERAGE_PHASE", phase)
    capture._write(
        run / "step-active.json",
        {"phase": phase, "id": identifier, "argv": ["fixture-build"]},
    )
    monkeypatch.chdir(directory)
    with pytest.raises(ValueError, match="configure|reused"):
        capture.configure(run, argv)
    assert not list((run / "records").glob("compile-*.json"))


@pytest.mark.parametrize("builder", ["ci-build.sh", "testkit-stage.sh"])
@pytest.mark.parametrize("capture_mode", [False, True])
@pytest.mark.parametrize("failure", [0, 9])
def test_builder_configure_hook_preserves_argv_and_status(
    tmp_path, builder, capture_mode, failure
):
    # Execute the maintained local helper with a script fixture, never nginx.
    source = (Path(__file__).parents[1] / "tools" / builder).read_text()
    helper = source[source.index("capture_configure() {") :]
    helper = helper[: helper.index("\n}\n") + 3]
    root = tmp_path / "module"
    gate = root / "ci/coverage/gate"
    gate.mkdir(parents=True)
    stub = gate / "capture.py"
    stub.write_text(
        "import json, os, subprocess, sys\n"
        "open(os.environ['HOOK_EVENT'], 'w').write(json.dumps(sys.argv[1:]))\n"
        "sys.exit(subprocess.run(['env', '-u', 'OPENROUTER_API_KEY', *sys.argv[4:]], check=False).returncode)\n"
    )
    configure = tmp_path / "configure"
    configure.write_text(
        "#!" + sys.executable + "\nimport json, os, sys\n"
        "open(os.environ['CONFIGURE_EVENT'], 'w').write(json.dumps(sys.argv[1:]))\n"
        "sys.exit(int(os.environ['CONFIGURE_EXIT']))\n"
    )
    configure.chmod(0o700)
    env = dict(
        os.environ,
        MODULE_DIR=str(root),
        ROOT=str(root),
        CT_COVERAGE_CAPTURE=str(tmp_path / "captured"),
        HOOK_EVENT=str(tmp_path / "hook"),
        CONFIGURE_EVENT=str(tmp_path / "event"),
        CONFIGURE_EXIT=str(failure),
        CT_COVERAGE_CONFIGURE_HOOK="1" if capture_mode else "",
    )
    argv = [
        str(configure),
        "--with-cc=/fixture/compiler",
        "--with-cc-opt=--coverage -g -O0",
        "--with-ld-opt=--coverage",
    ]
    done = subprocess.run(
        [
            "env",
            "-u",
            "OPENROUTER_API_KEY",
            "bash",
            "-c",
            helper + '\ncapture_configure "$@"',
            "fixture",
            *argv,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == failure
    assert json.loads((tmp_path / "event").read_text()) == argv[1:]
    assert (tmp_path / "hook").exists() is capture_mode
    if capture_mode:
        assert json.loads((tmp_path / "hook").read_text()) == [
            "configure",
            str(tmp_path / "captured"),
            "--",
            *argv,
        ]
    assert "capture_configure ./configure" in source


@pytest.mark.parametrize(
    "change",
    [
        "unit",
        "command",
        "inputs-empty",
        "input-hash",
        "script-omitted",
        "generated-type",
        "generated-missing",
        "generated-duplicate",
        "generated-outside",
        "generated-input",
    ],
)
def test_configure_plan_is_explicit_and_strict(configured_campaign, change):
    campaign = configured_campaign
    profile = campaign["plan"]["profiles"][0]
    entry = profile["configure"]
    if change == "unit":
        campaign["plan"]["profiles"][1]["configure"] = profile.pop("configure")
    elif change == "command":
        entry["arguments"][0] = "/unplanned/configure"
    elif change == "inputs-empty":
        entry["inputs"] = {}
    elif change == "input-hash":
        entry["inputs"][next(iter(entry["inputs"]))] = "bad"
    elif change == "script-omitted":
        entry["inputs"] = {str(campaign["root"] / "src/module.c"): "0" * 64}
    elif change == "generated-type":
        entry["generated"] = [None]
    elif change == "generated-missing":
        entry["generated"].pop()
    elif change == "generated-duplicate":
        entry["generated"].append(entry["generated"][0])
    elif change == "generated-outside":
        entry["generated"].append(str(campaign["configure_build"].parent / "outside"))
    else:
        entry["generated"].append(next(iter(entry["inputs"])))
    with pytest.raises(ValueError, match="configure"):
        campaign["begin"]()


def test_configure_receipts_are_included_in_unchanged_seal_api(configured_campaign):
    campaign = configured_campaign
    campaign["begin"]()
    campaign["configure"]()
    campaign["complete"]()
    manifest = json.loads(capture.finish(campaign["run"]))
    mapping = json.loads((campaign["run"] / "bundle/paths.json").read_text())
    identity = manifest["before"]
    files = {f["path"]: f for f in identity["files"]}
    entry = campaign["plan"]["profiles"][0]["configure"]
    for path in entry["generated"]:
        assert files[mapping[path]]["roles"] == ["generated"]
        assert files[mapping[path]]["sha256"] == capture._hash(path)
    script = next(iter(entry["inputs"]))
    assert "dependency" in files[mapping[script]]["roles"]
    receipt = next((campaign["run"] / "records").glob("configure-*.json"))
    assert files[mapping[str(receipt)]]["roles"] == ["generated"]
    assert len([p for p in mapping if "/probes-" in p and p.endswith(".c")]) == 2
    assert manifest["before"] == manifest["after"]


def test_configure_cannot_be_replayed(configured_campaign):
    campaign = configured_campaign
    campaign["begin"]()
    campaign["configure"]()
    with pytest.raises(FileExistsError):
        campaign["configure"]()


@pytest.mark.parametrize(
    "flag", ["-c", "-E", "-shared", "@response", "-include/fixture/module.h"]
)
def test_configure_probe_is_not_general_compiler_admission(
    configured_campaign, flag, monkeypatch
):
    campaign = configured_campaign
    campaign["begin"]()
    entry = campaign["plan"]["profiles"][0]["configure"]
    source = campaign["configure_build"] / "objs/autotest.c"
    source.parent.mkdir()
    source.write_text("int main(void) { return 0; }\n")
    key = capture._key(["runtime", entry])
    capture._write(
        campaign["run"] / "configure-active.json",
        {"phase": "runtime", "key": key, "entry": entry},
    )
    monkeypatch.chdir(campaign["configure_build"])
    monkeypatch.setenv("CT_COVERAGE_PHASE", "runtime")
    with pytest.raises(ValueError, match="unsupported compiler call inside configure"):
        capture.compiler(
            campaign["run"],
            ["--coverage", flag, "-o", "objs/autotest", "objs/autotest.c"],
        )
    assert (campaign["run"] / "configure-invalid.json").exists()


@pytest.mark.parametrize("identifier", capture.CONTROL_SCRIPTS)
@pytest.mark.parametrize("kind", ["compile", "report"])
def test_active_auxiliary_control_cannot_enter_candidate_boundary(
    campaign, monkeypatch, identifier, kind
):
    command = add_control_step(campaign, identifier)
    campaign["begin"]()
    monkeypatch.setenv("CT_COVERAGE_PHASE", "unit")
    capture._write(
        campaign["run"] / "step-active.json",
        {"phase": "unit", "id": identifier, "argv": command},
    )
    profile = campaign["plan"]["profiles"][1]
    before = len(campaign["calls"])
    with pytest.raises(ValueError, match="inside auxiliary control boundary"):
        if kind == "compile":
            capture.compiler(campaign["run"], profile["compiles"][0]["arguments"][1:])
        else:
            capture.report(campaign["run"], profile["report"]["arguments"])
    assert len(campaign["calls"]) == before
    assert (campaign["run"] / "control-invalid.json").exists()


def test_testkit_configure_is_bound_to_its_own_build(configured_campaign, monkeypatch):
    campaign = configured_campaign
    plan = campaign["plan"]
    runtime, testkit = plan["profiles"][0], plan["profiles"][2]
    testkit["configure"] = runtime.pop("configure")
    runtime["steps"].pop(0)
    testkit["steps"].insert(
        0, {"id": "testkit-build", "argv": ["fixture-testkit-build"]}
    )
    steps = [s for profile in plan["profiles"] for s in profile["steps"]]
    plan["identity"]["config"].update(
        selected_tests=[s["id"] for s in steps],
        test_commands=[s["argv"] for s in steps],
    )
    campaign["begin"]()
    monkeypatch.setenv("CT_COVERAGE_PHASE", "testkit")
    active = campaign["run"] / "step-active.json"
    capture._write(
        active,
        {"phase": "testkit", "id": "testkit-build", "argv": ["fixture-testkit-build"]},
    )
    try:
        with monkeypatch.context() as context:
            context.chdir(campaign["configure_build"])
            capture.configure(campaign["run"], testkit["configure"]["arguments"])
    finally:
        active.unlink()
    assert (
        capture.compiler(campaign["run"], testkit["compiles"][0]["arguments"][1:]) == 0
    )
    assert len(list((campaign["run"] / "records").glob("compile-*.json"))) == 1


@pytest.fixture
def build_input_campaign(campaign, monkeypatch, tmp_path):
    """Exact Makefile vectors, inert process boundary, real filesystem hashes."""
    plan, root, run = campaign["plan"], campaign["root"], campaign["run"]
    unit = root / "ci/tests/unit"
    unit.mkdir(parents=True)
    tree = tmp_path / "nginx"
    includes = [
        tree / "src/core",
        tree / "src/event",
        tree / "src/os/unix",
        tree / "objs",
    ]
    for path in includes:
        path.mkdir(parents=True)
    header = includes[-1] / "ngx_auto_config.h"
    header.write_text("#define FIXTURE 1\n")
    entries = []
    for name, source in (
        ("ngx_rbtree.san.o", includes[0] / "ngx_rbtree.c"),
        ("layout_check.o", unit / "layout_check.c"),
    ):
        source.write_text("int fixture;\n")
        plan["inputs"].append(
            {"path": str(source), "sha256": capture._hash(source), "roles": ["tracked"]}
        )
        campaign["candidate"]["files"][str(source)] = capture._hash(source)
        flags = [
            "-O1",
            "-g",
            "-std=c99",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unused-parameter",
        ]
        if name == "ngx_rbtree.san.o":
            flags += [
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                "-fno-sanitize-recover=all",
            ]
        output = str(unit / name)
        entries.append(
            {
                "id": "rbtree" if name == "ngx_rbtree.san.o" else "layout",
                "source": str(source),
                "directory": str(unit),
                "kind": "object",
                "link_only": [],
                "output": output,
                "arguments": [
                    plan["tools"]["compiler"]["path"],
                    *flags,
                    *["-I" + str(path) for path in includes],
                    "-c",
                    str(source),
                    "-o",
                    output,
                ],
            }
        )
    profile = plan["profiles"][1]
    profile["build_inputs"] = entries
    compiled = profile["compiles"][0]
    compiled["kind"] = "object"
    compiled["arguments"].insert(2, "-c")
    link_output = compiled["output"] + ".linked"
    profile["links"] = [
        {
            "directory": str(root),
            "inputs": [compiled["output"], entries[0]["output"]],
            "output": link_output,
            "arguments": [
                plan["tools"]["compiler"]["path"],
                "--coverage",
                "-pthread",
                compiled["output"],
                entries[0]["output"],
                "-o",
                link_output,
            ],
        }
    ]
    original_run, original_deps = capture._run, capture._dependencies

    def invoke(directory, key, argv, cwd, overrides=None):
        result = original_run(directory, key, argv, cwd, overrides)
        if argv in [entry["arguments"] for entry in entries]:
            Path(argv[-1] + ".gcno").unlink()
        return result

    def dependencies(plan, entry):
        if entry in entries:
            return (
                {
                    entry["source"]: capture._hash(entry["source"]),
                    str(header): capture._hash(header),
                },
                [],
                [],
            )
        return original_deps(plan, entry)

    original_process = capture.subprocess.run

    def fallback(argv, **kwargs):
        if (
            argv[:4]
            == ["env", "-u", "OPENROUTER_API_KEY", plan["tools"]["compiler"]["path"]]
            and "--coverage" not in argv
        ):
            return subprocess.CompletedProcess(argv, 0)
        return original_process(argv, **kwargs)

    monkeypatch.setattr(capture, "_run", invoke)
    monkeypatch.setattr(capture.subprocess, "run", fallback)
    monkeypatch.setattr(capture, "_dependencies", dependencies)

    def build(entry=None):
        monkeypatch.setenv("CT_COVERAGE_PHASE", "unit")
        with monkeypatch.context() as context:
            context.chdir(unit)
            for item in entries if entry is None else [entry]:
                assert capture.compiler(run, item["arguments"][1:]) == 0

    campaign.update(build=build, build_header=header, build_entries=entries)
    return campaign


def test_unit_build_input_producer_contract(build_input_campaign):
    campaign = build_input_campaign
    campaign["begin"]()
    campaign["build"]()
    for entry in campaign["build_entries"]:
        path = (
            campaign["run"]
            / "records"
            / ("build-input-" + capture._key(["unit", entry]) + ".json")
        )
        assert path.is_file(), "declared noncoverage object lacks its producer receipt"
        record = json.loads(path.read_text())
        assert record["entry"] == entry
        assert record["phase"] == "unit"
        assert record["result"]["argv"] == entry["arguments"]
        assert record["result"]["directory"] == entry["directory"]
        assert record["output"] == capture._hash(entry["output"])
        assert record["dependencies"][0][entry["source"]] == capture._hash(
            entry["source"]
        )
    campaign["produce"]("unit")
    artifacts = json.loads((campaign["run"] / "records/unit.json").read_text())[
        "artifacts"
    ]
    for entry in campaign["build_entries"]:
        assert {
            "path": entry["output"],
            "sha256": capture._hash(entry["output"]),
            "roles": ["generated"],
        } in artifacts
        assert not any(
            a["path"] == entry["output"] and "module" in a["roles"] for a in artifacts
        )
    link = campaign["plan"]["profiles"][1]["links"][0]
    receipt = (
        campaign["run"] / "records" / ("link-" + capture._key(["unit", link]) + ".json")
    )
    bound = json.loads(receipt.read_text())["build_inputs"]
    entry = campaign["build_entries"][0]
    producer = (
        campaign["run"]
        / "records"
        / ("build-input-" + capture._key(["unit", entry]) + ".json")
    )
    assert bound == {
        entry["output"]: {
            "id": entry["id"],
            "key": capture._key(["unit", entry]),
            "sha256": capture._hash(producer),
        }
    }


@pytest.mark.parametrize(
    "change",
    [
        "profile",
        "type",
        "shape",
        "id",
        "duplicate-id",
        "duplicate-output",
        "input-overlap",
        "kind",
        "link-only",
        "source",
        "directory",
        "output",
        "compiler",
        "coverage",
        "response",
        "custom-linker",
        "include-count",
        "include-roots",
        "compile-count",
        "output-count",
        "source-count",
        "unlisted-object",
        "cross-profile",
        "static-substitute",
    ],
    ids=str,
)
def test_unit_build_input_plan_boundary(build_input_campaign, change):
    c = build_input_campaign
    plan = c["plan"]
    profile = plan["profiles"][1]
    entry = profile["build_inputs"][0]
    if change == "profile":
        plan["profiles"][0]["build_inputs"] = profile.pop("build_inputs")
    elif change == "type":
        profile["build_inputs"] = {}
    elif change == "shape":
        entry["extra"] = True
    elif change == "id":
        entry["id"] = "Bad_id"
    elif change == "duplicate-id":
        profile["build_inputs"][1]["id"] = entry["id"]
    elif change == "duplicate-output":
        profile["build_inputs"].append(copy.deepcopy(entry))
        profile["build_inputs"][-1]["id"] = "other"
    elif change == "input-overlap":
        Path(entry["output"]).write_text("prebuilt")
        plan["inputs"].append(
            {
                "path": entry["output"],
                "sha256": capture._hash(entry["output"]),
                "roles": ["dependency"],
            }
        )
    elif change == "kind":
        entry["kind"] = "linked"
    elif change == "link-only":
        entry["link_only"] = ["-lcrypto"]
    elif change in ("source", "directory", "output"):
        entry[change] = str(
            c["root"] / ("different.c" if change == "source" else "different")
        )
    elif change == "compiler":
        entry["arguments"][0] = "/usr/bin/cc"
    elif change in (
        "coverage",
        "response",
        "custom-linker",
        "compile-count",
        "output-count",
        "source-count",
    ):
        entry["arguments"].insert(
            1,
            {
                "coverage": "--coverage",
                "response": "@response",
                "custom-linker": "-fuse-ld=lld",
                "compile-count": "-c",
                "output-count": "-o",
                "source-count": entry["source"],
            }[change],
        )
    elif change == "include-count":
        entry["arguments"] = [arg for arg in entry["arguments"] if "/event" not in arg]
    elif change == "include-roots":
        index = next(
            i for i, arg in enumerate(entry["arguments"]) if arg.startswith("-I")
        )
        entry["arguments"][index] = "-I/tmp/other"
    elif change == "unlisted-object":
        profile["links"][0]["inputs"].append(str(c["root"] / "unknown.o"))
    elif change == "cross-profile":
        profile["links"][0]["inputs"].append(
            plan["profiles"][0]["compiles"][0]["output"]
        )
        profile["links"][0]["arguments"].insert(
            -2, plan["profiles"][0]["compiles"][0]["output"]
        )
    else:
        profile.pop("build_inputs")
        for item in c["build_entries"]:
            Path(item["output"]).write_text("prebuilt")
            plan["inputs"].append(
                {
                    "path": item["output"],
                    "sha256": capture._hash(item["output"]),
                    "roles": ["dependency"],
                }
            )
    with pytest.raises(ValueError, match="build|profile|inventory|keys|linker"):
        c["begin"]()


@pytest.mark.parametrize("when", ["start", "compile"], ids=str)
def test_unit_build_input_must_start_absent(build_input_campaign, when):
    c = build_input_campaign
    entry = c["build_entries"][0]
    if when == "compile":
        c["begin"]()
    Path(entry["output"]).write_text("old object")
    with pytest.raises(ValueError, match="fresh|reused"):
        if when == "start":
            c["begin"]()
        else:
            c["build"](entry)


@pytest.mark.parametrize(
    "change",
    [
        "failure",
        "no-output",
        "empty-output",
        "notes",
        "counters",
        "other-notes",
        "same-mtime-dependency",
        "source-omitted",
        "dependency-bytes",
    ],
    ids=str,
)
def test_unit_build_input_compile_failure_poison(
    build_input_campaign, monkeypatch, change
):
    c = build_input_campaign
    c["begin"]()
    entry = c["build_entries"][0]
    original_run, original_deps = capture._run, capture._dependencies

    def invoke(*args, **kwargs):
        result = original_run(*args, **kwargs)
        if args[1].startswith("build-input-"):
            output = Path(entry["output"])
            if change == "failure":
                result["returncode"] = 17
            elif change == "no-output":
                output.unlink()
            elif change == "empty-output":
                output.write_bytes(b"")
            elif change in ("notes", "counters"):
                output.with_suffix(
                    ".gcno" if change == "notes" else ".gcda"
                ).write_text("unexpected")
            elif change == "other-notes":
                output.with_name("unexpected.gcno").write_text("unexpected")
            elif change == "same-mtime-dependency":
                path = c["build_header"]
                before = path.stat()
                path.write_text("#define FIXTURE 2\n")
                os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        return result

    def dependencies(plan, current):
        values = original_deps(plan, current)
        if change == "source-omitted":
            del values[0][current["source"]]
        elif change == "dependency-bytes":
            values[0][current["source"]] = "0" * 64
        return values

    monkeypatch.setattr(capture, "_run", invoke)
    monkeypatch.setattr(capture, "_dependencies", dependencies)
    with pytest.raises(
        (ValueError, FileNotFoundError),
        match="failed|object|No such file|dependency|notes/counters",
    ):
        c["build"](entry)
    receipt = (
        c["run"]
        / "records"
        / ("build-input-" + capture._key(["unit", entry]) + ".json")
    )
    assert not receipt.exists()
    assert receipt.with_suffix(".lock").exists()
    with pytest.raises(FileExistsError, match="File exists"):
        c["build"](entry)
    profile = c["plan"]["profiles"][1]
    for step in profile["steps"]:
        capture.execute(c["run"], step["id"], step["argv"])
    capture.report(c["run"], profile["report"]["arguments"])
    with pytest.raises(FileNotFoundError, match="build-input-"):
        capture.checkpoint(c["run"], "unit")


@pytest.mark.parametrize("change", ["phase", "cwd", "argv", "response"], ids=str)
def test_unit_build_input_exact_dispatch(build_input_campaign, monkeypatch, change):
    c = build_input_campaign
    c["begin"]()
    entry = c["build_entries"][0]
    monkeypatch.setenv("CT_COVERAGE_PHASE", "runtime" if change == "phase" else "unit")
    monkeypatch.chdir(c["root"] if change == "cwd" else entry["directory"])
    args = entry["arguments"][1:]
    if change in ("argv", "response"):
        args = ["@response" if change == "response" else "-O3", *args]
    calls = len(c["calls"])
    with pytest.raises(ValueError, match="unplanned build input"):
        capture.compiler(c["run"], args)
    assert len(c["calls"]) == calls
    assert not Path(entry["output"]).exists()


def test_unit_build_input_repeated_producer(build_input_campaign):
    c = build_input_campaign
    c["begin"]()
    c["build"]()
    entry = c["build_entries"][0]
    receipt = (
        c["run"]
        / "records"
        / ("build-input-" + capture._key(["unit", entry]) + ".json")
    )
    before = receipt.read_bytes()
    with pytest.raises(FileExistsError, match="File exists"):
        c["build"](entry)
    assert receipt.read_bytes() == before


@pytest.mark.parametrize(
    "change",
    [
        "missing-receipt",
        "missing-lock",
        "fabricated-receipt",
        "missing-object",
        "missing-dependency",
        "object",
        "dependency",
        "source",
        "result-argv",
        "result-cwd",
        "result-log",
        "result-failure",
        "result-log-bytes",
        "notes",
    ],
    ids=str,
)
def test_unit_build_input_link_requires_current_producer(build_input_campaign, change):
    c = build_input_campaign
    c["begin"]()
    c["build"]()
    entry = c["build_entries"][0]
    receipt = (
        c["run"]
        / "records"
        / ("build-input-" + capture._key(["unit", entry]) + ".json")
    )
    if change == "missing-receipt":
        receipt.unlink()
    elif change == "missing-lock":
        receipt.with_suffix(".lock").unlink()
    elif change == "fabricated-receipt":
        receipt.write_text(
            json.dumps(
                {
                    "entry": entry,
                    "phase": "unit",
                    "output": capture._hash(entry["output"]),
                }
            )
        )
    elif change == "missing-object":
        Path(entry["output"]).unlink()
    elif change == "missing-dependency":
        c["build_header"].unlink()
    elif change == "object":
        Path(entry["output"]).write_text("replaced")
    elif change in ("dependency", "source"):
        target = c["build_header"] if change == "dependency" else Path(entry["source"])
        previous = target.stat()
        target.write_text("changed\n")
        os.utime(target, ns=(previous.st_atime_ns, previous.st_mtime_ns))
    elif change == "notes":
        Path(entry["output"]).with_suffix(".gcno").write_text("unexpected")
    else:
        record = json.loads(receipt.read_text())
        if change == "result-log-bytes":
            Path(record["result"]["stdout"]).write_text("changed")
        else:
            result = record["result"]
            result[
                {
                    "result-argv": "argv",
                    "result-cwd": "directory",
                    "result-log": "stdout",
                    "result-failure": "returncode",
                }[change]
            ] = {
                "result-argv": ["fabricated"],
                "result-cwd": str(c["root"]),
                "result-log": str(c["build_header"]),
                "result-failure": 9,
            }[change]
            receipt.write_text(json.dumps(record))
            # Even a rewritten completion hash cannot rescue false process identity.
            receipt.with_suffix(".lock").write_text(capture._key(record))
    profile = c["plan"]["profiles"][1]
    for compiled in profile["compiles"]:
        assert capture.compiler(c["run"], compiled["arguments"][1:]) == 0
    before = len(c["calls"])
    with pytest.raises(
        (ValueError, FileNotFoundError),
        match="build-input-|identity|dependency|changed|failed|notes/counters|No such file",
    ):
        capture.compiler(c["run"], profile["links"][0]["arguments"][1:])
    assert len(c["calls"]) == before


@pytest.mark.parametrize(
    "change",
    [
        "object",
        "dependency",
        "receipt",
        "receipt-bytes",
        "before-link",
        "before-receipt-bytes",
    ],
    ids=str,
)
def test_unit_build_input_changes_during_link(
    build_input_campaign, monkeypatch, change
):
    c = build_input_campaign
    c["begin"]()
    c["build"]()
    original = capture._run

    def invoke(*args, **kwargs):
        result = original(*args, **kwargs)
        if args[1].startswith("linker-" if change.startswith("before-") else "link-"):
            entry = c["build_entries"][0]
            if change == "dependency":
                c["build_header"].write_text("changed during link")
            elif change in ("receipt", "receipt-bytes", "before-receipt-bytes"):
                path = (
                    c["run"]
                    / "records"
                    / ("build-input-" + capture._key(["unit", entry]) + ".json")
                )
                path.write_text(
                    "{}"
                    if change == "receipt"
                    else json.dumps(json.loads(path.read_text()), indent=2)
                )
            else:
                Path(entry["output"]).write_text("changed during link")
        return result

    monkeypatch.setattr(capture, "_run", invoke)
    with pytest.raises(
        ValueError,
        match="build input producer/output identity|build input dependency identity|link inputs changed before execution|link build input producer identity",
    ):
        c["produce"]("unit", checkpoint=False)
    if change.startswith("before-"):
        assert not any(key.startswith("link-") for key, *_ in c["calls"]), (
            "stale build input reached linker"
        )


@pytest.mark.parametrize(
    "change",
    [
        "object",
        "dependency",
        "missing-source",
        "missing-object",
        "missing-receipt",
        "omitted-layout",
        "missing-instrumented",
        "link-binding",
        "notes",
    ],
    ids=str,
)
def test_unit_build_input_checkpoint_rechecks_producers(build_input_campaign, change):
    c = build_input_campaign
    c["begin"]()
    c["build"]()
    c["produce"]("unit", checkpoint=False)
    entry = c["build_entries"][0]
    profile = c["plan"]["profiles"][1]
    receipt = (
        c["run"]
        / "records"
        / ("build-input-" + capture._key(["unit", entry]) + ".json")
    )
    if change == "object":
        Path(entry["output"]).write_text("after link")
    elif change == "dependency":
        c["build_header"].write_text("after link")
    elif change == "missing-source":
        Path(entry["source"]).unlink()
    elif change == "missing-object":
        Path(entry["output"]).unlink()
    elif change == "missing-receipt":
        receipt.unlink()
    elif change == "omitted-layout":
        layout = c["build_entries"][1]
        (
            c["run"]
            / "records"
            / ("build-input-" + capture._key(["unit", layout]) + ".json")
        ).unlink()
    elif change == "missing-instrumented":
        compiled = profile["compiles"][0]
        (
            c["run"]
            / "records"
            / ("compile-" + capture._key(["unit", compiled]) + ".json")
        ).unlink()
    elif change == "link-binding":
        link = profile["links"][0]
        path = c["run"] / "records" / ("link-" + capture._key(["unit", link]) + ".json")
        record = json.loads(path.read_text())
        record["build_inputs"] = {}
        path.write_text(json.dumps(record))
    else:
        Path(entry["output"]).with_suffix(".gcda").write_text("unexpected")
    with pytest.raises(
        (ValueError, FileNotFoundError),
        match="identity|dependency|No such file|notes/counters",
    ):
        capture.checkpoint(c["run"], "unit")
    assert not (c["run"] / "records/unit.json").exists()


@pytest.mark.parametrize("changed", [False, True], ids=["unchanged", "changed-header"])
def test_unit_build_input_binds_configured_headers(
    build_input_campaign, configured_campaign, monkeypatch, changed
):
    c = build_input_campaign
    assert c is configured_campaign
    generated = (
        Path(c["plan"]["profiles"][0]["configure"]["directory"])
        / "objs/ngx_auto_config.h"
    )
    original = capture._dependencies

    def dependencies(plan, entry):
        values = original(plan, entry)
        if entry in c["build_entries"]:
            values[0][str(generated)] = capture._hash(generated)
        return values

    monkeypatch.setattr(capture, "_dependencies", dependencies)
    c["begin"]()
    c["configure"]()
    c["build"]()
    if changed:
        generated.write_text("changed configured header")
        with pytest.raises(ValueError, match="generated configure identity changed"):
            c["produce"]("unit")
    else:
        c["produce"]("unit")
        artifacts = json.loads((c["run"] / "records/unit.json").read_text())[
            "artifacts"
        ]
        assert {
            "path": str(generated),
            "sha256": capture._hash(generated),
            "roles": ["dependency"],
        } in artifacts


@pytest.mark.parametrize("kind", ["directory", "symlink"], ids=str)
def test_unit_build_input_output_regular_file(build_input_campaign, monkeypatch, kind):
    c = build_input_campaign
    c["begin"]()
    entry = c["build_entries"][0]
    original = capture._run

    def invoke(*args, **kwargs):
        result = original(*args, **kwargs)
        if args[1].startswith("build-input-"):
            output = Path(entry["output"])
            output.unlink()
            if kind == "directory":
                output.mkdir()
            else:
                output.symlink_to(c["build_header"])
        return result

    monkeypatch.setattr(capture, "_run", invoke)
    with pytest.raises(ValueError, match="regular file|canonical absolute"):
        c["build"](entry)


@pytest.mark.parametrize("when", ["start", "compile"], ids=str)
@pytest.mark.parametrize("suffix", [".gcno", ".gcda", ".o.gcno", ".o.gcda"], ids=str)
def test_unit_build_input_rejects_preexisting_coverage(
    build_input_campaign, when, suffix
):
    c = build_input_campaign
    entry = c["build_entries"][0]
    if when == "compile":
        c["begin"]()
    Path(entry["output"]).with_suffix(suffix).write_text("stale")
    with pytest.raises(ValueError, match="unexpected notes/counters"):
        if when == "start":
            c["begin"]()
        else:
            c["build"](entry)


@pytest.mark.parametrize(
    "listed_only", [False, True], ids=["static-operand", "phantom-input"]
)
def test_unit_build_input_static_link_census(
    build_input_campaign, tmp_path, listed_only
):
    c = build_input_campaign
    static = tmp_path / "static.o"
    static.write_text("independent static input")
    c["plan"]["inputs"].append(
        {"path": str(static), "sha256": capture._hash(static), "roles": ["dependency"]}
    )
    link = c["plan"]["profiles"][1]["links"][0]
    link["inputs"].append(str(static))
    if listed_only:
        with pytest.raises(ValueError, match="omitted explicit linker input"):
            c["begin"]()
    else:
        link["arguments"].insert(-2, str(static))
        c["begin"]()
        c["build"]()
        c["produce"]("unit")


# Independent source census from C393, not generated from capture.UNIT_REPORTS.
UNIT_ONLY_CASES = [
    ("cc_delta", "test_cc_delta", 49, [], "cc_delta", "generated slice only"),
    (
        "cc_delta",
        "test_cc_delta_narrow_time",
        54,
        ["-DNGX_CC_TEST_NARROW_TIME=1"],
        "cc_delta",
        "generated slice only",
    ),
    ("vary_gen", "test_vary_gen", 86, [], None, "arithmetic mirror"),
    ("vary_encoding_collapse", "test_vary_encoding_collapse", 95, [], None, "mirror"),
    (
        "variant_gen",
        "test_variant_gen",
        114,
        ["-lssl", "-lcrypto"],
        "variant",
        "generated slice only",
    ),
    (
        "key_fold",
        "test_key_fold",
        126,
        ["-lssl", "-lcrypto"],
        "key_fold",
        "generated slice only",
    ),
    ("tok_sort", "test_tok_sort", 139, [], "tok_sort", "generated slice only"),
    ("vary_marker_fastpath", "test_vary_marker_fastpath", 150, [], None, "mirror"),
    (
        "digest_fail",
        "test_digest_fail",
        158,
        ["-lssl", "-lcrypto"],
        None,
        "local mirror; no production include",
    ),
    (
        "digest",
        "test_digest",
        170,
        ["-lssl", "-lcrypto"],
        "digest",
        "generated slice only",
    ),
    (
        "admin_purge_key",
        "test_admin_purge_key",
        186,
        [],
        "admin_purge_key",
        "generated slice only",
    ),
    (
        "admin_purge_key",
        "test_admin_purge_key.san",
        193,
        [
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-fno-sanitize-recover=all",
        ],
        "admin_purge_key",
        "generated slice only",
    ),
    (
        "access_marker_resolve",
        "test_access_marker_resolve",
        258,
        [],
        "access_marker_resolve",
        "generated slice only",
    ),
    (
        "marker_store_key",
        "test_marker_store_key",
        267,
        [],
        "marker_store_key",
        "generated slice only",
    ),
    (
        "admin_purge_all",
        "test_admin_purge_all",
        288,
        [],
        "admin_purge_all",
        "generated slice only",
    ),
    (
        "purge_digest_order",
        "test_purge_digest_order",
        296,
        [],
        "purge_digest_order",
        "generated slice only",
    ),
    (
        "stripe_resolver",
        "test_stripe_resolver",
        348,
        [],
        "stripe_resolver",
        "generated slice only",
    ),
    (
        "cookie_names",
        "test_cookie_names",
        357,
        [],
        "cookie_names",
        "generated slice only",
    ),
    (
        "access_gen",
        "test_access_gen",
        364,
        [],
        "access_gen",
        "generated slice only",
    ),
]


@pytest.fixture
def unit_report_campaign(campaign, monkeypatch, request):
    """Record-shaped inert data; no compiler, gcov or runtime execution claim."""
    case = getattr(request, "param", UNIT_ONLY_CASES[0])
    stem, output_name, site, flags, generated, rationale = case
    plan, root = campaign["plan"], campaign["root"]
    unit = root / "ci/tests/unit"
    unit.mkdir(parents=True)
    source = unit / ("test_" + stem + ".c")
    source.write_text("int fixture(void) { return 1; }\n")
    plan["inputs"].append(
        {"path": str(source), "sha256": capture._hash(source), "roles": ["tracked"]}
    )
    campaign["candidate"]["files"][str(source)] = capture._hash(source)
    slices = []
    if generated:
        include = unit / ("generated_" + generated + ".inc")
        include.write_text("int slice(void) { return 2; }\n")
        slices.append(str(include))
    output = str(unit / output_name)
    libraries = flags if "-lssl" in flags else []
    options = [] if libraries else flags
    entry = {
        "source": str(source),
        "directory": str(root),
        "output": output,
        "kind": "linked",
        "notes": output + ".gcno",
        "counters": output + ".gcda",
        "report_sources": [],
        "zero_branch_allowed": False,
        "link_only": libraries,
        "arguments": [
            plan["tools"]["compiler"]["path"],
            "-g",
            "-O0",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I" + str(unit),
            "--coverage",
            *options,
            str(source),
            "-o",
            output,
            *libraries,
        ],
        "report_scope": "unit-only",
        "unit_identity": {
            "source_site": f"ci/tests/unit/run.sh:{site}",
            "rationale": rationale,
            "test_step": "unit-binary",
        },
    }
    profile = plan["profiles"][1]
    profile["compiles"].append(entry)
    profile["steps"].append({"id": "unit-binary", "argv": [output]})
    config = plan["identity"]["config"]
    config["selected_tests"] = [s["id"] for p in plan["profiles"] for s in p["steps"]]
    config["test_commands"] = [s["argv"] for p in plan["profiles"] for s in p["steps"]]
    controls = {"count": 3, "document": None, "skip_binary": False, "keep_counter": False}
    original_run, original_deps = capture._run, capture._dependencies

    def document():
        doc = {
            "current_working_directory": str(root),
            "data_file": entry["counters"],
            "format_version": "2",
            "gcc_version": "fixture",
            "files": [
                {
                    "file": name,
                    "functions": [
                        {"name": "fixture", "execution_count": controls["count"]}
                    ],
                    "lines": [
                        {"line_number": 1, "count": controls["count"], "branches": []}
                    ],
                }
                for name in [str(source), *slices]
            ],
        }
        return controls["document"] if controls["document"] is not None else doc

    def invoke(directory, key, argv, cwd, overrides=None):
        result = original_run(directory, key, argv, cwd, overrides)
        if key.startswith("gcov-") and argv[-1] == entry["counters"]:
            Path(result["stdout"]).write_text(json.dumps(document()))
        elif argv == ["fixture-test", "unit"]:
            if not controls["keep_counter"]:
                Path(entry["counters"]).unlink()
        elif argv == profile["steps"][-1]["argv"]:
            if not controls["skip_binary"]:
                Path(entry["counters"]).write_text(
                    controls.get("counter_text", "fresh binary execution fixture")
                )
        elif argv[0] == plan["tools"]["gcovr"]["path"] and "--json" in argv:
            report_path = Path(argv[argv.index("--json") + 1])
            multiplier = 3 if "--add-tracefile" in argv else 1
            report_path.write_text(json.dumps(campaign["document"](multiplier)))
        for stream in ("stdout", "stderr"):
            result[stream + "_sha256"] = capture._hash(result[stream])
        return result

    def dependencies(plan, compiled):
        closure, generated, other = original_deps(plan, compiled)
        if compiled == entry:
            closure.update({name: capture._hash(name) for name in slices})
        return closure, generated, other

    monkeypatch.setattr(capture, "_run", invoke)
    monkeypatch.setattr(capture, "_dependencies", dependencies)
    campaign.update(
        entry=entry, unit_controls=controls, unit_document=document, slices=slices
    )
    return campaign


@pytest.mark.parametrize(
    "unit_report_campaign",
    UNIT_ONLY_CASES,
    ids=[case[1] for case in UNIT_ONLY_CASES],
    indirect=True,
)
def test_unit_only_finite_associations(unit_report_campaign):
    c = unit_report_campaign
    c["begin"]()
    c["produce"]("unit")
    receipt = capture._json(c["run"] / "records/unit.json")
    # Driver/slice execution never adds production coverage credit.
    assert list(receipt["records"]) == [str(c["root"] / "src/module.c")]
    assert receipt["records"][str(c["root"] / "src/module.c")]["1"] == [2, [1, 1]]
    key = capture._key(["unit", c["entry"]])
    direct = capture._json(c["run"] / ("logs/gcov-" + key + ".out"))
    assert direct == c["unit_document"]()
    assert capture._hash(c["entry"]["counters"])


def test_unit_only_seal_preserves_production_only_consumer(unit_report_campaign):
    c = unit_report_campaign
    c["begin"]()
    c["complete"]()
    result = capture.finish(c["run"])
    seal.verify_seal(
        c["run"] / "bundle", result, encode(trusted_materialized_identity(c))
    )
    assert all(
        name.startswith(str(c["root"] / "src/"))
        for name in capture._json(c["run"] / "records/unit.json")["records"]
    )


@pytest.mark.parametrize("abi", ["unix64", "unix32"], ids=str)
@pytest.mark.parametrize("selection", ["binary", "driver"], ids=str)
def test_unit_only_abi_and_selected_driver(unit_report_campaign, abi, selection):
    c = unit_report_campaign
    c["plan"]["platform"] = abi
    if abi == "unix32":
        c["entry"]["arguments"].insert(7, "-m32")
    if selection == "driver":
        c["plan"]["profiles"][1]["steps"][-1]["argv"] = [
            "bash",
            str(c["root"] / "ci/tests/unit/run.sh"),
        ]
        c["plan"]["identity"]["config"]["test_commands"] = [
            s["argv"] for p in c["plan"]["profiles"] for s in p["steps"]
        ]
    c["begin"]()
    c["produce"]("unit")


@pytest.mark.parametrize(
    "change",
    [
        "outside-output",
        "outside-source",
        "production-relabel",
        "inactive-runtime-tu",
        "runtime",
        "testkit",
        "unknown-scope",
        "scope-type",
        "identity-missing",
        "identity-extra",
        "source-site",
        "rationale",
        "missing-selected-binary",
        "wrong-selected-binary",
        "steps-type",
        "steps-entry",
        "kind",
        "flags",
        "extra-source",
        "link-only",
        "report-sources",
        "zero-branch",
        "missing-static-source",
        "arbitrary-empty-production",
        "production-identity",
    ],
    ids=str,
)
def test_unit_only_plan_rejections(unit_report_campaign, change):
    c, plan = unit_report_campaign, unit_report_campaign["plan"]
    entry, profile = c["entry"], plan["profiles"][1]
    if change == "outside-output":
        entry["output"] += "-unclassified"
    elif change == "outside-source":
        entry["source"] = str(c["root"] / "ci/tests/unit/test_error_helpers.c")
    elif change == "production-relabel":
        entry["source"] = str(c["root"] / "src/module.c")
    elif change == "inactive-runtime-tu":
        entry["source"] = str(c["root"].parent / "runtime/probe.c")
    elif change in ("runtime", "testkit"):
        profile["compiles"].remove(entry)
        plan["profiles"][0 if change == "runtime" else 2]["compiles"].append(entry)
    elif change in ("unknown-scope", "scope-type"):
        entry["report_scope"] = "ignored" if change == "unknown-scope" else []
    elif change == "identity-missing":
        del entry["unit_identity"]
    elif change == "identity-extra":
        entry["unit_identity"]["extra"] = "ignored"
    elif change == "source-site":
        entry["unit_identity"]["source_site"] = "ci/tests/unit/run.sh:40"
    elif change == "rationale":
        entry["unit_identity"]["rationale"] = " "
    elif change == "missing-selected-binary":
        entry["unit_identity"]["test_step"] = "unit-tests"
    elif change == "wrong-selected-binary":
        profile["steps"][-1]["argv"] = ["/bin/true"]
    elif change == "steps-type":
        profile["steps"] = None
    elif change == "steps-entry":
        profile["steps"] = [None]
    elif change == "kind":
        entry["kind"] = "object"
    elif change == "flags":
        entry["arguments"].insert(1, "-DUNCLASSIFIED=1")
    elif change == "extra-source":
        entry["arguments"].append(str(c["root"] / "src/module.c"))
    elif change == "link-only":
        entry["link_only"] = ["-lssl"]
        entry["arguments"].append("-lssl")
    elif change == "report-sources":
        entry["report_sources"] = [str(c["root"] / "src/module.c")]
    elif change == "zero-branch":
        entry["zero_branch_allowed"] = True
    elif change == "missing-static-source":
        plan["inputs"] = [i for i in plan["inputs"] if i["path"] != entry["source"]]
    elif change == "arbitrary-empty-production":
        entry.pop("report_scope")
        entry.pop("unit_identity")
    else:
        entry["report_scope"] = "production"
        entry["report_sources"] = [str(c["root"] / "src/module.c")]
    if isinstance(profile["steps"], list) and all(
        isinstance(step, dict) for step in profile["steps"]
    ):
        plan["identity"]["config"]["test_commands"] = [
            s["argv"] for p in plan["profiles"] for s in p["steps"]
        ]
    with pytest.raises(ValueError, match="unit|scope|semantics|production"):
        c["begin"]()


@pytest.mark.parametrize(
    "change",
    [
        "no-records",
        "driver-missing",
        "slice-missing",
        "no-execution",
        "unexpected-src",
        "omitted-src-mapping",
        "unrelated-driver",
        "functions",
        "lines",
        "negative-count",
    ],
    ids=str,
)
def test_unit_only_direct_witness_rejections(unit_report_campaign, change):
    c = unit_report_campaign
    doc = c["unit_document"]()
    if change == "no-records":
        doc["files"] = []
    elif change == "driver-missing":
        doc["files"].pop(0)
    elif change == "slice-missing":
        doc["files"].pop()
    elif change == "no-execution":
        for source in doc["files"]:
            source["lines"][0]["count"] = 0
    elif change in ("unexpected-src", "omitted-src-mapping"):
        source = copy.deepcopy(doc["files"][0])
        source["file"] = str(c["root"] / "src/module.c")
        if change == "omitted-src-mapping":
            doc["files"] = [source]
        else:
            doc["files"].append(source)
    elif change == "unrelated-driver":
        doc["files"][0]["file"] = str(c["root"] / "ci/tests/unit/unclassified.c")
    elif change == "functions":
        doc["files"][0]["functions"] = []
    elif change == "lines":
        doc["files"][0]["lines"] = []
    else:
        doc["files"][0]["lines"][0]["count"] = -1
    c["unit_controls"]["document"] = doc
    c["begin"]()
    with pytest.raises(
        ValueError, match="completeness|executed|unplanned production|executable"
    ):
        c["produce"]("unit")


@pytest.mark.parametrize(
    "change", ["notes", "counters", "selected-run", "generated-include"], ids=str
)
def test_unit_only_lifecycle_rejection_and_restoration(unit_report_campaign, change):
    c = unit_report_campaign
    c["begin"]()
    c["produce"]("unit", checkpoint=False)
    if change == "selected-run":
        target = c["run"] / ("records/step-" + capture._key("unit-binary") + ".json")
    elif change == "generated-include":
        target = Path(c["slices"][0])
    else:
        target = Path(c["entry"][change])
    original, info = target.read_bytes(), target.stat()
    if change == "generated-include":
        target.write_bytes(original.replace(b"return 2", b"return 3"))
        os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
    else:
        target.unlink()
    with pytest.raises((OSError, ValueError), match="No such file|dependency changed"):
        capture.checkpoint(c["run"], "unit")
    target.write_bytes(original)
    os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
    if change == "counters":
        # A recreated counter (new inode/ctime) is not the designated write.
        with pytest.raises(ValueError, match="counter.*selected test"):
            capture.checkpoint(c["run"], "unit")
        return
    capture.checkpoint(c["run"], "unit")
    assert (c["run"] / "records/unit.json").is_file()


def test_unit_only_does_not_accept_counter_from_other_selected_test(
    unit_report_campaign,
):
    c = unit_report_campaign
    c["unit_controls"]["skip_binary"] = True
    c["unit_controls"]["keep_counter"] = True
    c["begin"]()
    c["produce"]("unit", checkpoint=False)
    assert Path(c["entry"]["counters"]).read_text() == "fresh:unit"
    with pytest.raises(ValueError, match="counter.*selected test"):
        capture.checkpoint(c["run"], "unit")


@pytest.mark.parametrize("same_bytes", [False, True], ids=["cumulative", "same-bytes"])
def test_unit_only_designated_counter_update(unit_report_campaign, same_bytes):
    c = unit_report_campaign
    c["unit_controls"]["keep_counter"] = True
    if same_bytes:
        c["unit_controls"]["counter_text"] = "fresh:unit"
    c["begin"]()
    c["produce"]("unit")
    result = capture._json(
        c["run"] / ("records/step-" + capture._key("unit-binary") + ".json")
    )
    before, after = result["unit_counters"][c["entry"]["counters"]]
    assert before is not None
    assert before != after
    assert (before[0] == after[0]) is same_bytes
    assert after[0] == capture._hash(c["entry"]["counters"])


@pytest.mark.parametrize("change", ["unchanged", "identical-copy"], ids=str)
def test_unit_only_counter_witness_rechecked_at_finish(unit_report_campaign, change):
    # The checkpoint recorded the designated writer's inode and times; an
    # identical copy swapped in afterwards keeps the bytes, not the witness.
    c = unit_report_campaign
    c["begin"]()
    c["complete"]()
    counter = Path(c["entry"]["counters"])
    if change == "unchanged":
        seal.verify_seal(
            c["run"] / "bundle",
            capture.finish(c["run"]),
            encode(trusted_materialized_identity(c)),
        )
        return
    copy_path = counter.with_name(counter.name + ".copy")
    shutil.copy2(counter, copy_path)
    os.replace(copy_path, counter)
    with pytest.raises(ValueError, match="counter.*selected test"):
        capture.finish(c["run"])
    assert not any((c["run"] / "bundle").iterdir())


@pytest.mark.parametrize("path", ["staging", "published"], ids=str)
def test_unit_only_counter_witness_rechecked_after_copy(
    unit_report_campaign, monkeypatch, path
):
    # finish() checks the witness before copying; an identical copy swapped in
    # during materialization passes every digest check, so the witness is
    # checked again before the bundle, inventory or seal is published.
    c = unit_report_campaign
    c["begin"]()
    c["complete"]()
    run = c["run"]
    counter = Path(c["entry"]["counters"])
    if path == "published":
        _interrupt_finalization(c, monkeypatch, "inventory")
    before = _bundle_bytes(run)
    original = capture._materialize
    swapped = []

    def swap_then_copy(bundle, *args, **kwargs):
        copy_path = counter.with_name(counter.name + ".copy")
        shutil.copy2(counter, copy_path)
        os.replace(copy_path, counter)
        swapped.append(Path(bundle).name)
        return original(bundle, *args, **kwargs)

    monkeypatch.setattr(capture, "_materialize", swap_then_copy)
    with pytest.raises(ValueError, match="counter.*selected test"):
        capture.finish(run)
    assert swapped == ["bundle" if path == "published" else "bundle.attempt-0"]
    assert _bundle_bytes(run) == before
    assert not (run / "producer-inventory.json").exists()
    assert not (run / "seal.json").exists()
    assert not [p for p in run.iterdir() if p.name.startswith("bundle.")]


def _rewrite_counter(counter, data):
    """Rewrite bytes with an mtime distinct from the step's even in one clock tick.

    The new mtime is whole seconds past both earlier values: a filesystem with
    coarse timestamps rounds a request down, which would swallow a 1 ns step.
    """
    before = counter.stat().st_mtime_ns
    counter.write_bytes(data)
    written = counter.stat()
    later = (max(before, written.st_mtime_ns) // 1_000_000_000 + 2) * 1_000_000_000
    os.utime(counter, ns=(written.st_atime_ns, later))
    assert counter.stat().st_mtime_ns != before
    assert counter.read_bytes() == data


@pytest.mark.parametrize(
    "change",
    ["missing", "malformed", "unchanged", "post-step", "post-step-same-bytes"],
    ids=str,
)
def test_unit_only_counter_witness_rejection_and_restoration(
    unit_report_campaign, change
):
    c = unit_report_campaign
    c["begin"]()
    c["produce"]("unit", checkpoint=False)
    receipt = c["run"] / ("records/step-" + capture._key("unit-binary") + ".json")
    original = receipt.read_bytes()
    counter = Path(c["entry"]["counters"])
    counter_bytes = counter.read_bytes()
    result = json.loads(original)
    if change == "missing":
        del result["unit_counters"]
    elif change == "malformed":
        result["unit_counters"] = []
    elif change == "unchanged":
        witness = result["unit_counters"][str(counter)]
        witness[0] = witness[1]
    elif change == "post-step":
        counter.write_bytes(b"counter from a later selected test")
    else:
        _rewrite_counter(counter, counter_bytes)
    receipt.write_text(json.dumps(result))
    with pytest.raises(ValueError, match="counter.*selected test"):
        capture.checkpoint(c["run"], "unit")
    receipt.write_bytes(original)
    if change.startswith("post-step"):
        # Restoring the bytes is itself a later rewrite: the designated step
        # is no longer the last writer, so the witness stays rejected.
        _rewrite_counter(counter, counter_bytes)
        with pytest.raises(ValueError, match="counter.*selected test"):
            capture.checkpoint(c["run"], "unit")
        return
    capture.checkpoint(c["run"], "unit")


@pytest.mark.parametrize("failure", ["skipped", "returncode", "exception"], ids=str)
def test_unit_only_counter_marker_restored(unit_report_campaign, monkeypatch, failure):
    c = unit_report_campaign
    c["unit_controls"].update(keep_counter=True, skip_binary=True)
    c["begin"]()
    c["produce"]("unit", checkpoint=False)
    counter = Path(c["entry"]["counters"])
    original_bytes, info = counter.read_bytes(), counter.stat()
    (c["run"] / ("records/step-" + capture._key("unit-binary") + ".json")).unlink()
    original_run = capture._run

    def invoke(directory, key, argv, cwd, overrides=None):
        if argv == [c["entry"]["output"]]:
            assert counter.stat().st_mtime_ns == 0
            assert counter.read_bytes() == original_bytes
            if failure != "skipped":
                os.utime(counter, ns=(info.st_atime_ns, info.st_mtime_ns + 1))
            if failure == "exception":
                raise ValueError("fixture execution exception")
        result = original_run(directory, key, argv, cwd, overrides)
        if failure == "returncode":
            result["returncode"] = 1
        return result

    monkeypatch.setattr(capture, "_run", invoke)
    # Stat right after execute() and before any read (checkpoint() and the
    # read_bytes() below both read the counter): on a relatime/strictatime
    # filesystem a later read would move atime and mask the restoration.
    if failure == "skipped":
        capture.execute(c["run"], "unit-binary", [c["entry"]["output"]])
        after = counter.stat()
        with pytest.raises(ValueError, match="counter.*selected test"):
            capture.checkpoint(c["run"], "unit")
    else:
        with pytest.raises(ValueError, match="execution exception|command failed"):
            capture.execute(c["run"], "unit-binary", [c["entry"]["output"]])
        after = counter.stat()
    assert after.st_mtime_ns == info.st_mtime_ns
    assert after.st_atime_ns == info.st_atime_ns
    assert counter.read_bytes() == original_bytes
    assert not (c["run"] / "step-active.json").exists()


@pytest.mark.parametrize("kind", ["directory", "symlink", "dangling-symlink"], ids=str)
def test_unit_only_non_regular_counter_rejected_before_marking(
    unit_report_campaign, monkeypatch, kind
):
    """A non-regular counter path fails before any timestamp change."""
    c = unit_report_campaign
    c["unit_controls"].update(keep_counter=True, skip_binary=True)
    c["begin"]()
    c["produce"]("unit", checkpoint=False)
    counter = Path(c["entry"]["counters"])
    (c["run"] / ("records/step-" + capture._key("unit-binary") + ".json")).unlink()
    target = counter.with_name("counter-target")
    if kind == "symlink":
        os.replace(counter, target)
        counter.symlink_to(target)
    else:
        counter.unlink()
        if kind == "directory":
            counter.mkdir()
        else:
            counter.symlink_to(target)
    # Let the coarse kernel clock tick past the setup: an os.utime() on the
    # path (or its target) would then move a ctime that no restore can undo.
    time.sleep(0.05)
    info = os.lstat(counter)
    target_info = target.stat() if target.exists() else None

    def invoke(*args, **kwargs):
        raise AssertionError("step ran with a non-regular counter path")

    monkeypatch.setattr(capture, "_run", invoke)
    with pytest.raises(ValueError, match="counter path is not a regular file"):
        capture.execute(c["run"], "unit-binary", [c["entry"]["output"]])
    after = os.lstat(counter)
    assert after.st_ctime_ns == info.st_ctime_ns
    assert (after.st_atime_ns, after.st_mtime_ns) == (
        info.st_atime_ns,
        info.st_mtime_ns,
    )
    if target_info is not None:
        moved = target.stat()
        assert (moved.st_ctime_ns, moved.st_atime_ns, moved.st_mtime_ns) == (
            target_info.st_ctime_ns,
            target_info.st_atime_ns,
            target_info.st_mtime_ns,
        )
    assert not (c["run"] / "step-active.json").exists()


@pytest.mark.parametrize("failure", ["skipped", "returncode", "exception"], ids=str)
def test_unit_only_counter_times_saved_before_any_read(
    unit_report_campaign, monkeypatch, failure
):
    """Simulate strictatime on any mount: each content read of the counter moves atime."""
    c = unit_report_campaign
    c["unit_controls"].update(keep_counter=True, skip_binary=True)
    c["begin"]()
    c["produce"]("unit", checkpoint=False)
    counter = Path(c["entry"]["counters"])
    (c["run"] / ("records/step-" + capture._key("unit-binary") + ".json")).unlink()
    os.utime(counter, ns=(1_000_000_000, counter.stat().st_mtime_ns))
    info = counter.stat()
    original_hash, original_run = capture._hash, capture._run

    def hashed(path):
        if Path(path) == counter:
            current = counter.stat()
            os.utime(counter, ns=(current.st_atime_ns + 7, current.st_mtime_ns))
        return original_hash(path)

    def invoke(directory, key, argv, cwd, overrides=None):
        if argv == [c["entry"]["output"]] and failure == "exception":
            raise ValueError("fixture execution exception")
        result = original_run(directory, key, argv, cwd, overrides)
        if argv == [c["entry"]["output"]] and failure == "returncode":
            result["returncode"] = 1
        return result

    monkeypatch.setattr(capture, "_hash", hashed)
    monkeypatch.setattr(capture, "_run", invoke)
    if failure == "skipped":
        capture.execute(c["run"], "unit-binary", [c["entry"]["output"]])
    else:
        with pytest.raises(ValueError, match="execution exception|command failed"):
            capture.execute(c["run"], "unit-binary", [c["entry"]["output"]])
    after = counter.stat()
    assert (after.st_atime_ns, after.st_mtime_ns) == (
        info.st_atime_ns,
        info.st_mtime_ns,
    )


@pytest.mark.parametrize("explicit", [False, True], ids=["default", "explicit"])
def test_production_report_scope_compatibility(campaign, explicit):
    if explicit:
        for profile in campaign["plan"]["profiles"]:
            profile["compiles"][0]["report_scope"] = "production"
    campaign["begin"]()
    campaign["complete"]()
    assert (campaign["run"] / "records/unit.json").is_file()


@pytest.mark.parametrize("field", ["notes", "counters"], ids=str)
def test_unit_only_empty_instrumentation_is_rejected(unit_report_campaign, field):
    c = unit_report_campaign
    c["begin"]()
    c["produce"]("unit", checkpoint=False)
    target = Path(c["entry"][field])
    original = target.read_bytes()
    target.write_bytes(b"")
    # Notes have a compile-time identity check before the nonempty check;
    # counters have their fresh checkpoint identity only.
    if field == "notes":
        record_path = c["run"] / (
            "records/compile-" + capture._key(["unit", c["entry"]]) + ".json"
        )
        record = capture._json(record_path)
        record["notes"] = capture._hash(target)
        record_path.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="nonempty notes/counters"):
        capture.checkpoint(c["run"], "unit")
    if field == "counters":
        # Restored bytes are a later rewrite, not the designated step's write.
        # On a coarse filesystem clock the step write, the truncation and this
        # restore can share one tick, so give the rewrite a distinct mtime.
        _rewrite_counter(target, original)
        with pytest.raises(ValueError, match="counter.*selected test"):
            capture.checkpoint(c["run"], "unit")
        return
    target.write_bytes(original)
    if field == "notes":
        record["notes"] = capture._hash(target)
        record_path.write_text(json.dumps(record))
    capture.checkpoint(c["run"], "unit")


def test_unit_only_empty_notes_reject_before_receipt(unit_report_campaign, monkeypatch):
    c = unit_report_campaign
    original_run = capture._run

    def invoke(directory, key, argv, cwd, overrides=None):
        result = original_run(directory, key, argv, cwd, overrides)
        if argv == c["entry"]["arguments"]:
            Path(c["entry"]["notes"]).write_bytes(b"")
        return result

    monkeypatch.setattr(capture, "_run", invoke)
    c["begin"]()
    with pytest.raises(ValueError, match="nonempty notes"):
        c["produce"]("unit", checkpoint=False)
    assert not (
        c["run"] / ("records/compile-" + capture._key(["unit", c["entry"]]) + ".json")
    ).exists()


def test_unit_only_inventory_matches_independent_census():
    expected = {
        output: (stem, site, tuple(flags), generated, rationale)
        for stem, output, site, flags, generated, rationale in UNIT_ONLY_CASES
    }
    assert len(expected) == 19
    assert capture.UNIT_REPORTS == expected


def _run_sh_compile(lines, site):
    """Statement starting at 1-based line `site`, backslash continuations joined."""
    if not 1 <= site <= len(lines):
        return None
    text = lines[site - 1]
    index = site
    while text.endswith("\\") and index < len(lines):
        text = text[:-1] + " " + lines[index].strip()
        index += 1
    try:
        return shlex.split(text)
    except ValueError:
        return [text]


def test_unit_reports_sites_match_run_sh_compile_lines():
    """Each recorded site is the real run.sh compile of that entry's binary."""
    run_sh = Path(__file__).parent / "unit" / "run.sh"
    lines = run_sh.read_text(encoding="utf-8").splitlines()
    problems = []
    for output, (stem, site, flags, _gen, _why) in capture.UNIT_REPORTS.items():
        tokens = _run_sh_compile(lines, site)
        if tokens is None:
            problems.append(f"{output}: site {site} is outside run.sh")
            continue
        source = f"$DIR/test_{stem}.c"
        target = f"$DIR/{output}"
        if (
            tokens[:2] != ["$CC", "$CFLAGS"]
            or source not in tokens
            or tokens.count("-o") != 1
            or tokens[tokens.index("-o") + 1 : tokens.index("-o") + 2] != [target]
            or [t for t in tokens[2:] if t not in (source, "-o", target)] != list(flags)
        ):
            problems.append(
                f"{output}: site {site} is not the compile of {source} -> {target} "
                f"with flags {list(flags)}; run.sh has {tokens}"
            )
    assert not problems, (
        "UNIT_REPORTS site drift vs ci/tests/unit/run.sh:\n" + "\n".join(problems)
    )


def inactive_notes(directory):
    """GCC14.2 little-endian header with no records, not a size-only oracle."""
    cwd = str(directory).encode() + b"\0"
    return (
        b"oncg*24B" + struct.pack("<III", 123, 0, len(cwd)) + cwd + struct.pack("<I", 1)
    )


def inactive_elf(platform="unix64", code_size=0):
    bits = 2 if platform == "unix64" else 1
    size, stride = (64, 64) if bits == 2 else (52, 40)
    data = bytearray(size + stride * 2)
    data[:7] = b"\x7fELF" + bytes((bits, 1, 1))
    struct.pack_into("<HHI", data, 16, 1, 62 if bits == 2 else 3, 1)
    struct.pack_into("<Q" if bits == 2 else "<I", data, 40 if bits == 2 else 32, size)
    struct.pack_into("<H", data, size - 12, size)
    struct.pack_into("<HH", data, 58 if bits == 2 else 46, stride, 2)
    struct.pack_into("<I", data, size + stride + 4, 1)
    struct.pack_into("<Q" if bits == 2 else "<I", data, size + stride + 8, 6)
    struct.pack_into(
        "<Q" if bits == 2 else "<I",
        data,
        size + stride + (32 if bits == 2 else 20),
        code_size,
    )
    return bytes(data)


TEST_REF_REGISTRATION = """
#include <ngx_config.h>
#include <ngx_core.h>

extern ngx_module_t  ngx_http_test_ref_module;

ngx_module_t *ngx_modules[] = {
    &ngx_http_test_ref_module,
    NULL
};

char *ngx_module_names[] = {
    "ngx_http_test_ref_module",
    NULL
};

char *ngx_module_order[] = {
    NULL
};

"""


@pytest.fixture
def inactive_campaign(configured_campaign, monkeypatch):
    """Inert simulator: no native compiler, nginx build or runtime campaign."""
    c = configured_campaign
    plan, run = c["plan"], c["run"]
    profile = plan["profiles"][0]
    build = c["configure_build"]
    bodies = {
        "ngx_modules.c": '#include <ngx_config.h>\n#include <ngx_core.h>\nextern ngx_module_t ngx_core_module;\nngx_module_t *ngx_modules[] = { &ngx_core_module, NULL };\nchar *ngx_module_names[] = { "ngx_core_module", NULL };\n',
        "ngx_http_cache_turbo_module_modules.c": '#include <ngx_config.h>\n#include <ngx_core.h>\nextern ngx_module_t ngx_http_cache_turbo_module;\nngx_module_t *ngx_modules[] = { &ngx_http_cache_turbo_module, NULL };\nchar *ngx_module_names[] = { "ngx_http_cache_turbo_module", NULL };\nchar *ngx_module_order[] = { "ngx_http_cache_turbo_module", "ngx_http_copy_filter_module", NULL };\n',
        # Verbatim nginx 1.31.3 configure output for the testkit build's
        # reference module (ci/tools/testkit-stage.sh adds it).
        "ngx_http_test_ref_module_modules.c": TEST_REF_REGISTRATION,
    }
    script = build / "configure"
    with script.open("a") as stream:
        for name, body in bodies.items():
            stream.write(f"\npathlib.Path({'objs/' + name!r}).write_text({body!r})\n")
    profile["configure"]["inputs"][str(script)] = capture._hash(script)
    profile["configure"]["generated"].extend(str(build / "objs" / n) for n in bodies)
    plan["identity"]["config"]["compiler_version"] = "fixture compiler 14.2.0"
    probe = c["root"] / "src/ngx_http_cache_turbo_probe.c"
    probe.write_text("#ifdef NGX_TEST_HARNESS\nint probe(void) { return 1; }\n#endif\n")
    c["candidate"]["files"][str(probe)] = capture._hash(probe)
    plan["inputs"].append(
        {"path": str(probe), "sha256": capture._hash(probe), "roles": ["tracked"]}
    )
    live = copy.deepcopy(plan["profiles"][2]["compiles"][0])
    live.update(
        source=str(probe),
        output=str(Path(live["output"]).with_name("testkit-probe.o")),
        report_sources=[str(probe)],
    )
    live["notes"], live["counters"] = live["output"] + ".gcno", live["output"] + ".gcda"
    live["arguments"] = [
        plan["tools"]["compiler"]["path"],
        "--coverage",
        "-c",
        str(probe),
        "-o",
        live["output"],
    ]
    plan["profiles"][2]["compiles"].append(live)
    link = plan["profiles"][2]["links"][0]
    link["inputs"].append(live["output"])
    link["arguments"].insert(-2, live["output"])
    entries = []
    for source in [probe, *(build / "objs" / n for n in bodies)]:
        entry = copy.deepcopy(profile["compiles"][0])
        output = build / (source.stem + ".o")
        entry.update(
            source=str(source),
            directory=str(build),
            output=str(output),
            notes=str(output.with_suffix(".gcno")),
            counters=str(output.with_suffix(".gcda")),
            report_sources=[],
        )
        entry["arguments"] = [
            plan["tools"]["compiler"]["path"],
            "--coverage",
            "-c",
            str(source),
            "-o",
            str(output),
        ]
        body = probe.read_bytes() if source == probe else bodies[source.name].encode()
        dependencies = {str(source): hashlib.sha256(body).hexdigest()}
        for name in ("ngx_auto_config.h", "ngx_auto_headers.h"):
            dependencies[str(build / "objs" / name)] = hashlib.sha256(
                ("configured:objs/" + name + "\n").encode()
            ).hexdigest()
        entry["inactive_identity"] = {
            "configuration": capture._key(
                [plan["identity"]["config"], profile["configure"]]
            ),
            "dependencies": dependencies,
            "macros_sha256": hashlib.sha256(b"#define FIXTURE 1\n").hexdigest(),
            "preprocessed_sha256": hashlib.sha256(
                b"fixture declarations only\n"
            ).hexdigest(),
            "links": [profile["links"][0]["output"]],
        }
        profile["compiles"].append(entry)
        profile["links"][0]["inputs"].append(str(output))
        profile["links"][0]["arguments"].insert(-2, str(output))
        entries.append(entry)
    base_run, base_dependencies = capture._run, capture._dependencies
    settings = {
        "code": 0,
        "notes": None,
        "macros": b"#define FIXTURE 1\n",
        "preprocessed": b"fixture declarations only\n",
        "diagnostic": None,
        "gcov_files": [],
        "version": "14.2.0",
        "fail_compile": False,
        "extra_dependency": False,
    }

    def invoke(directory, key, argv, cwd, overrides=None):
        entry = next(
            (
                e
                for e in entries
                if ("-o" in argv and argv[argv.index("-o") + 1] == e["output"])
                or argv[-1] == e["counters"]
                or (e["source"] in argv and "-E" in argv)
            ),
            None,
        )
        special = argv[-1] == "--version" and argv[0] in (
            plan["tools"]["compiler"]["path"],
            plan["tools"]["gcov"]["path"],
        )
        if argv[-1] == "--version" and not special:
            return base_run(directory, key, argv, cwd, overrides)
        if (
            entry is None
            and not special
            and argv[0]
            not in (
                "fixture-test",
                plan["tools"]["gcov"]["path"],
                plan["tools"]["gcovr"]["path"],
            )
        ):
            return base_run(directory, key, argv, cwd, overrides)
        out, err = (
            directory / "logs" / (key + ".out"),
            directory / "logs" / (key + ".err"),
        )
        out.write_bytes(b"")
        err.write_bytes(b"")
        code = 0
        if special:
            out.write_text("fixture compiler " + settings["version"] + "\n")
        elif entry is not None and "-E" in argv:
            out.write_bytes(settings["macros" if "-dM" in argv else "preprocessed"])
        elif entry is not None and argv[0] == plan["tools"]["compiler"]["path"]:
            Path(entry["output"]).write_bytes(
                inactive_elf(plan["platform"], settings["code"])
            )
            Path(entry["notes"]).write_bytes(
                settings["notes"]
                if settings["notes"] is not None
                else inactive_notes(entry["directory"])
            )
            code = 7 if settings["fail_compile"] else 0
        elif argv[0] == "fixture-test":
            for p in plan["profiles"]:
                if p["id"] == argv[1]:
                    for e in p["compiles"]:
                        if "inactive_identity" not in e:
                            Path(e["counters"]).write_text("executed live fixture")
        elif entry is not None:
            err.write_text(
                settings["diagnostic"]
                if settings["diagnostic"] is not None
                else entry["notes"]
                + ":no functions found\n"
                + entry["counters"]
                + ":cannot open data file, assuming not executed\n"
            )
            out.write_text(
                json.dumps(
                    {
                        "format_version": "2",
                        "gcc_version": settings["version"],
                        "current_working_directory": entry["directory"],
                        "data_file": entry["counters"],
                        "files": settings["gcov_files"],
                    }
                )
            )
        else:
            selected = [
                p
                for p in plan["profiles"]
                if "--add-tracefile" in argv
                or p["id"] == os.environ.get("CT_COVERAGE_PHASE")
            ]
            direct = next(
                (
                    e
                    for p in selected
                    for e in p["compiles"]
                    if e["counters"] == argv[-1]
                ),
                None,
            )
            expected = {}
            for p in selected:
                for e in p["compiles"]:
                    if "inactive_identity" not in e and (direct is None or e is direct):
                        for source in e["report_sources"]:
                            expected[source] = expected.get(source, 0) + 1
            doc = {"gcovr/format_version": "0.6", "files": []}
            for source, multiplier in expected.items():
                file = c["document"](multiplier)["files"][0]
                file["file"] = source
                doc["files"].append(file)
            if argv[0] == plan["tools"]["gcovr"]["path"]:
                Path(argv[argv.index("--json") + 1]).write_text(json.dumps(doc))
            else:
                out.write_text(json.dumps(doc))
        return {
            "argv": argv,
            "directory": str(cwd),
            "returncode": code,
            "stdout": str(out),
            "stderr": str(err),
            "stdout_sha256": capture._hash(out),
            "stderr_sha256": capture._hash(err),
        }

    def dependencies(plan, entry):
        if "inactive_identity" not in entry:
            return base_dependencies(plan, entry)
        result = {
            p: capture._hash(p) for p in entry["inactive_identity"]["dependencies"]
        }
        if settings["extra_dependency"]:
            result[str(probe)] = capture._hash(probe)
        return result, [], []

    monkeypatch.setattr(capture, "_run", invoke)
    monkeypatch.setattr(capture, "_dependencies", dependencies)

    def produce(phase, checkpoint=True):
        current = next(p for p in plan["profiles"] if p["id"] == phase)
        monkeypatch.setenv("CT_COVERAGE_PHASE", phase)
        for entry in current["compiles"]:
            with monkeypatch.context() as context:
                context.chdir(entry["directory"])
                assert capture.compiler(run, entry["arguments"][1:]) == 0
        for link in current["links"]:
            assert capture.compiler(run, link["arguments"][1:]) == 0
        for step in current["steps"]:
            capture.execute(run, step["id"], step["argv"])
        capture.report(run, current["report"]["arguments"])
        if checkpoint:
            capture.checkpoint(run, phase)

    def complete():
        for phase in capture.PROFILES:
            produce(phase)
        monkeypatch.setenv("CT_COVERAGE_PHASE", "merge")
        capture.report(run, plan["merge"]["arguments"])

    def prepare():
        c["begin"]()
        c["configure"]()
        produce("runtime", checkpoint=False)

    c.update(
        inactive_entries=entries,
        inactive_settings=settings,
        prepare=prepare,
        live_probe=live,
        produce=produce,
        complete=complete,
    )
    return c


@pytest.fixture
def presets_campaign(inactive_campaign):
    c = inactive_campaign
    plan = c["plan"]
    profile = plan["profiles"][0]
    source = c["root"] / "src/ngx_http_cache_turbo_presets.c"
    source.write_text("const int presets[] = {1, 2};\n")
    digest = capture._hash(source)
    c["candidate"]["files"][str(source)] = digest
    plan["inputs"].append({"path": str(source), "sha256": digest, "roles": ["tracked"]})
    entry = copy.deepcopy(c["inactive_entries"][0])
    output = c["configure_build"] / "presets.o"
    entry.update(
        source=str(source),
        output=str(output),
        notes=str(output.with_suffix(".gcno")),
        counters=str(output.with_suffix(".gcda")),
    )
    entry["arguments"] = [
        plan["tools"]["compiler"]["path"],
        "--coverage",
        "-c",
        str(source),
        "-o",
        str(output),
    ]
    dependencies = entry["inactive_identity"]["dependencies"]
    dependencies.pop(c["inactive_entries"][0]["source"])
    dependencies[str(source)] = digest
    profile["compiles"].append(entry)
    profile["links"][0]["inputs"].append(str(output))
    profile["links"][0]["arguments"].insert(-2, str(output))
    c["inactive_entries"].append(entry)
    c["presets"] = entry
    return c


def test_inactive_presets_complete_lifecycle(presets_campaign):
    c = presets_campaign
    c["begin"]()
    c["configure"]()
    c["complete"]()
    capture.finish(c["run"])
    entry = c["presets"]
    profile = capture._json(c["run"] / "records/runtime.json")
    retained = {i["path"] for i in profile["artifacts"]}
    assert {entry["output"], entry["notes"]} <= retained
    assert entry["counters"] not in retained
    assert entry["source"] not in profile["records"]
    assert Path(c["live_probe"]["counters"]).is_file()


@pytest.mark.parametrize("change", ["source", "dependency", "preprocessing", "counter"])
def test_inactive_presets_checkpoint_rejects_stale_evidence(
    presets_campaign, tmp_path, change
):
    c = presets_campaign
    c["prepare"]()
    entry = c["presets"]
    receipt = (
        c["run"] / "records" / ("compile-" + capture._key(["runtime", entry]) + ".json")
    )
    proof = capture._json(receipt)["inactive"]
    paths = {
        "source": Path(entry["source"]),
        "dependency": c["configure_build"] / "objs/ngx_auto_config.h",
        "preprocessing": Path(proof["preprocessed"]["stdout"]),
        "counter": Path(entry["counters"]),
    }
    path = paths[change]
    before = path.read_bytes() if path.exists() else None
    info = path.stat() if path.exists() else None
    path.write_bytes(b"unexpected bytes")
    if info:
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
    old_logs = set((c["run"] / "logs").iterdir())
    with pytest.raises((ValueError, OSError)):
        capture.checkpoint(c["run"], "runtime")
    rejected = tmp_path / "rejected-presets-logs"
    rejected.mkdir()
    for log in set((c["run"] / "logs").iterdir()) - old_logs:
        log.rename(rejected / log.name)
    if before is None:
        path.unlink()
    else:
        path.write_bytes(before)
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
    capture.checkpoint(c["run"], "runtime")
    assert (c["run"] / "records/runtime.json").is_file()


def test_inactive_presets_cannot_hide_report_source(presets_campaign):
    c = presets_campaign
    c["presets"]["report_sources"] = [c["presets"]["source"]]
    with pytest.raises(ValueError, match="unsupported inactive"):
        c["begin"]()


def test_inactive_presets_requires_tracked_source(presets_campaign):
    c = presets_campaign
    item = next(i for i in c["plan"]["inputs"] if i["path"] == c["presets"]["source"])
    item["roles"] = ["untracked"]
    with pytest.raises(ValueError, match="independently inventoried source"):
        c["begin"]()


def test_inactive_presets_requires_independent_source_pin(presets_campaign):
    c = presets_campaign
    c["presets"]["inactive_identity"]["dependencies"][c["presets"]["source"]] = "0" * 64
    with pytest.raises(ValueError, match="independently inventoried source"):
        c["begin"]()


def test_inactive_complete_lifecycle_keeps_census_and_live_production(
    inactive_campaign,
):
    c = inactive_campaign
    c["begin"]()
    c["configure"]()
    c["complete"]()
    capture.finish(c["run"])
    profile = capture._json(c["run"] / "records/runtime.json")
    retained = {i["path"] for i in profile["artifacts"]}
    for entry in c["inactive_entries"]:
        assert {entry["output"], entry["notes"]} <= retained
        assert entry["counters"] not in retained
        assert not Path(entry["counters"]).exists()
        assert entry["source"] not in profile["records"]
    assert (
        c["live_probe"]["source"]
        in capture._json(c["run"] / "records/testkit.json")["records"]
    )
    assert Path(c["live_probe"]["counters"]).is_file()
    assert (
        capture._json(c["run"] / "bundle/producer-results.json")["schema_version"] == 1
    )


@pytest.mark.parametrize("platform", ["unix64", "unix32"])
def test_inactive_notes_and_elf_boundary(inactive_campaign, platform):
    c = inactive_campaign
    c["plan"]["platform"] = platform
    c["prepare"]()
    entry = c["inactive_entries"][0]
    assert capture._inactive_object(c["run"], c["plan"], entry) == "14.2.0"
    capture.checkpoint(c["run"], "runtime")


@pytest.mark.parametrize(
    "change",
    [
        "extra-function",
        "truncated",
        "empty",
        "magic",
        "version",
        "cwd",
        "checksum",
        "extra-zero",
    ],
)
def test_inactive_notes_reject_nonempty_or_malformed(inactive_campaign, change):
    c = inactive_campaign
    notes = bytearray(inactive_notes(c["inactive_entries"][0]["directory"]))
    if change == "extra-function":
        notes += struct.pack("<II", 0x01000000, 0)
    elif change == "truncated":
        del notes[-1:]
    elif change == "empty":
        notes.clear()
    elif change == "magic":
        notes[0] ^= 1
    elif change == "version":
        notes[5] ^= 1
    elif change == "cwd":
        notes[21] ^= 1
    elif change == "checksum":
        notes[12] = 1
    else:
        notes += b"\0" * 4
    c["inactive_settings"]["notes"] = bytes(notes)
    with pytest.raises(ValueError, match="zero-FUNCTION"):
        c["prepare"]()


@pytest.mark.parametrize(
    "change",
    [
        "code",
        "compile-error",
        "macro-change",
        "preprocessed-change",
        "active-macro",
        "dependency-omission",
    ],
)
def test_inactive_compile_requires_independent_positive_proof(
    inactive_campaign, monkeypatch, change
):
    c = inactive_campaign
    settings = c["inactive_settings"]
    expected = "identity mismatch"
    if change == "code":
        settings["code"] = 1
        expected = "emitted executable code"
    elif change == "compile-error":
        settings["fail_compile"] = True
        expected = "capture command failed"
    elif change == "macro-change":
        settings["macros"] += b"#define CHANGED 1\n"
    elif change == "preprocessed-change":
        settings["preprocessed"] += b"int function(void);\n"
    elif change == "active-macro":
        settings["macros"] += b"#define NGX_TEST_HARNESS 1\n"
        c["inactive_entries"][0]["inactive_identity"]["macros_sha256"] = hashlib.sha256(
            settings["macros"]
        ).hexdigest()
        expected = "live testkit macro"
    else:
        # The independent extractor sees an extra header, not learned exclusions.
        c["inactive_entries"][0]["inactive_identity"]["dependencies"].pop(
            str(c["configure_build"] / "objs/ngx_auto_headers.h")
        )
        original = capture._dependencies

        def extract(plan, entry):
            deps, includes, macros = original(plan, entry)
            if "inactive_identity" in entry:
                header = c["configure_build"] / "objs/ngx_auto_headers.h"
                deps[str(header)] = capture._hash(header)
            return deps, includes, macros

        monkeypatch.setattr(capture, "_dependencies", extract)
        expected = "independently declared dependency mismatch"
    with pytest.raises(ValueError, match=expected):
        c["prepare"]()


@pytest.mark.parametrize(
    "change",
    [
        "object",
        "notes",
        "receipt",
        "source",
        "stale-notes",
        "configuration",
        "unexpected-counter",
        "missing-live-counter",
        "proof",
    ],
)
def test_inactive_checkpoint_reject_restore_control(
    inactive_campaign, tmp_path, change
):
    c = inactive_campaign
    c["prepare"]()
    entry = c["inactive_entries"][0]
    receipt = (
        c["run"] / "records" / ("compile-" + capture._key(["runtime", entry]) + ".json")
    )
    paths = {
        "object": Path(entry["output"]),
        "notes": Path(entry["notes"]),
        "receipt": receipt,
        "source": Path(entry["source"]),
        "stale-notes": Path(entry["notes"]),
        "configuration": c["configure_build"] / "objs/ngx_auto_config.h",
        "unexpected-counter": Path(entry["counters"]),
        "missing-live-counter": Path(
            c["plan"]["profiles"][0]["compiles"][0]["counters"]
        ),
        "proof": Path(capture._json(receipt)["inactive"]["macros"]["stdout"]),
    }
    path = paths[change]
    before = path.read_bytes() if path.exists() else None
    info = path.stat() if path.exists() else None
    if change in ("object", "notes", "receipt", "source", "missing-live-counter"):
        path.unlink()
    else:
        path.write_bytes(
            b"stale bytes"
            if change != "unexpected-counter"
            else b"unexpected execution"
        )
        if info:
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
    old_logs = set((c["run"] / "logs").iterdir())
    with pytest.raises((ValueError, OSError)):
        capture.checkpoint(c["run"], "runtime")
    # Keep every rejected diagnostic; the restored pass must create fresh logs.
    rejected = tmp_path / "rejected-checkpoint-logs"
    rejected.mkdir()
    for log in set((c["run"] / "logs").iterdir()) - old_logs:
        log.rename(rejected / log.name)
    if before is None:
        path.unlink()
    else:
        path.write_bytes(before)
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
    capture.checkpoint(c["run"], "runtime")
    assert (c["run"] / "records/runtime.json").is_file()


@pytest.mark.parametrize(
    "change", ["empty", "extra", "wrong-path", "wrong-order", "files"]
)
def test_inactive_gcov_diagnostics_are_exact(inactive_campaign, change):
    c = inactive_campaign
    c["prepare"]()
    entry = c["inactive_entries"][0]
    diagnostic = (
        entry["notes"]
        + ":no functions found\n"
        + entry["counters"]
        + ":cannot open data file, assuming not executed\n"
    )
    if change == "empty":
        diagnostic = ""
    elif change == "extra":
        diagnostic += "unexpected warning\n"
    elif change == "wrong-path":
        diagnostic = diagnostic.replace(entry["notes"], "/wrong.gcno")
    elif change == "wrong-order":
        diagnostic = "\n".join(reversed(diagnostic.strip().splitlines())) + "\n"
    else:
        c["inactive_settings"]["gcov_files"] = [{}]
    c["inactive_settings"]["diagnostic"] = diagnostic
    with pytest.raises(ValueError, match="unexpected inactive gcov"):
        capture.checkpoint(c["run"], "runtime")


@pytest.mark.parametrize(
    "change",
    [
        "unknown-source",
        "testkit-probe",
        "config",
        "link-omission",
        "production-credit",
        "missing-dependency",
        "malformed-dependencies",
        "macro-hash",
        "missing-live-probe",
        "source-hash",
        "generated-origin",
    ],
)
def test_inactive_plan_finite_boundary(inactive_campaign, change):
    c = inactive_campaign
    plan = c["plan"]
    entry = c["inactive_entries"][0]
    identity = entry["inactive_identity"]
    if change == "unknown-source":
        entry["source"] = plan["profiles"][0]["compiles"][0]["source"]
    elif change == "testkit-probe":
        c["live_probe"]["inactive_identity"] = copy.deepcopy(identity)
    elif change == "config":
        identity["configuration"] = "0" * 64
    elif change == "link-omission":
        plan["profiles"][0]["links"][0]["inputs"].remove(entry["output"])
    elif change == "production-credit":
        entry["report_sources"] = [entry["source"]]
    elif change == "missing-dependency":
        identity["dependencies"].clear()
    elif change == "malformed-dependencies":
        identity["dependencies"] = []
    elif change == "macro-hash":
        identity["macros_sha256"] = "bad"
    elif change == "missing-live-probe":
        c["live_probe"]["report_sources"] = []
    elif change == "source-hash":
        identity["dependencies"][entry["source"]] = "0" * 64
    else:
        plan["profiles"][0]["configure"]["generated"].remove(
            c["inactive_entries"][1]["source"]
        )
        for current in c["inactive_entries"]:
            current["inactive_identity"]["configuration"] = capture._key(
                [plan["identity"]["config"], plan["profiles"][0]["configure"]]
            )
    with pytest.raises(ValueError, match="inactive|live testkit|finite"):
        c["begin"]()


@pytest.mark.parametrize(
    "change",
    [
        "magic",
        "class",
        "machine",
        "header",
        "table",
        "stride",
        "count",
        "no-executable-section",
        "truncated",
    ],
)
def test_inactive_elf_rejects_malformed_census(inactive_campaign, change):
    c = inactive_campaign
    c["prepare"]()
    entry = c["inactive_entries"][0]
    path = Path(entry["output"])
    data = bytearray(path.read_bytes())
    if change == "magic":
        data[0] ^= 1
    elif change == "class":
        data[4] = 1
    elif change == "machine":
        data[18] = 3
    elif change == "header":
        data[52] = 0
    elif change == "table":
        struct.pack_into("<Q", data, 40, len(data))
    elif change == "stride":
        struct.pack_into("<H", data, 58, 0)
    elif change == "count":
        struct.pack_into("<H", data, 60, 0)
    elif change == "no-executable-section":
        struct.pack_into("<Q", data, 64 + 64 + 8, 0)
    else:
        del data[-1:]
    path.write_bytes(data)
    with pytest.raises(ValueError, match="ELF"):
        capture._inactive_object(c["run"], c["plan"], entry)


@pytest.mark.parametrize("field", ["output", "notes", "counters"])
def test_inactive_outputs_must_be_fresh(inactive_campaign, field):
    c = inactive_campaign
    path = Path(c["inactive_entries"][0][field])
    path.write_text("stale output")
    with pytest.raises(ValueError, match="fresh and absent"):
        c["begin"]()


def test_inactive_registration_template_has_positive_content_proof(inactive_campaign):
    c = inactive_campaign
    c["prepare"]()
    for entry in c["inactive_entries"][1:]:
        path = Path(entry["source"])
        original = path.read_text()
        capture._registration_content(path)
        path.write_text(original + "int injected(void) { return 1; }\n")
        with pytest.raises(ValueError, match="data-only template"):
            capture._registration_content(path)
        path.write_text(original)
        capture._registration_content(path)


@pytest.mark.parametrize("change", ["unsupported", "mismatch", "receipt-argv"])
def test_inactive_notes_require_matched_compiler_gcov(inactive_campaign, change):
    c = inactive_campaign
    c["prepare"]()
    versions = c["run"] / "records/versions.json"
    records = capture._json(versions)
    result = records["gcov"]
    if change == "receipt-argv":
        result["argv"][0] = "/different/gcov"
    else:
        Path(result["stdout"]).write_text(
            "fixture gcov " + ("15.2.0" if change == "unsupported" else "14.3.0") + "\n"
        )
        result["stdout_sha256"] = capture._hash(result["stdout"])
    versions.write_text(json.dumps(records))
    with pytest.raises(ValueError, match="version"):
        capture._inactive_object(c["run"], c["plan"], c["inactive_entries"][0])


def test_inactive_testkit_registrations_keep_profile_origin(
    inactive_campaign, monkeypatch
):
    c = inactive_campaign
    runtime, _, testkit = c["plan"]["profiles"]
    entries = c["inactive_entries"][1:]
    inactive_outputs = {e["output"] for e in c["inactive_entries"]}
    runtime["compiles"] = [
        e for e in runtime["compiles"] if "inactive_identity" not in e
    ]
    for field in ("inputs", "arguments"):
        runtime["links"][0][field] = [
            a for a in runtime["links"][0][field] if a not in inactive_outputs
        ]
    testkit["configure"] = runtime.pop("configure")
    testkit["compiles"].extend(entries)
    step = {"id": "testkit-build", "argv": ["fixture-build"]}
    testkit["steps"].insert(0, step)
    steps = [s for p in c["plan"]["profiles"] for s in p["steps"]]
    c["plan"]["identity"]["config"].update(
        selected_tests=[s["id"] for s in steps],
        test_commands=[s["argv"] for s in steps],
    )
    for entry in entries:
        testkit["links"][0]["inputs"].append(entry["output"])
        testkit["links"][0]["arguments"].insert(-2, entry["output"])
        entry["inactive_identity"]["configuration"] = capture._key(
            [c["plan"]["identity"]["config"], testkit["configure"]]
        )
        entry["inactive_identity"]["links"] = [testkit["links"][0]["output"]]
    c["begin"]()
    monkeypatch.setenv("CT_COVERAGE_PHASE", "testkit")
    active = c["run"] / "step-active.json"
    capture._write(active, {"phase": "testkit", **step})
    try:
        with monkeypatch.context() as context:
            context.chdir(c["configure_build"])
            capture.configure(c["run"], testkit["configure"]["arguments"])
    finally:
        active.unlink()
    c["complete"]()
    capture.finish(c["run"])
    assert not any(Path(e["counters"]).exists() for e in entries)
    assert Path(c["live_probe"]["counters"]).is_file()


def test_inactive_counter_absence_rechecked_at_finish(inactive_campaign):
    c = inactive_campaign
    c["begin"]()
    c["configure"]()
    c["complete"]()
    path = Path(c["inactive_entries"][0]["counters"])
    path.write_text("late unexpected counters")
    with pytest.raises(ValueError, match="unexpected counters"):
        capture.finish(c["run"])
    path.unlink()
    capture.finish(c["run"])


@pytest.mark.parametrize("digest", [None, "not-a-sha256"])
def test_inactive_dependency_digest_rejected(inactive_campaign, digest):
    c = inactive_campaign
    entry = c["inactive_entries"][0]
    header = str(c["configure_build"] / "objs/ngx_auto_headers.h")
    entry["inactive_identity"]["dependencies"][header] = digest
    with pytest.raises(ValueError, match="invalid inactive dependency hash"):
        c["begin"]()


@pytest.mark.parametrize(
    "change", ["order", "no-order", "other-module", "cache-turbo-module"], ids=str
)
def test_inactive_reference_registration_template(inactive_campaign, change):
    # The testkit reference module's generated file is admitted only as its
    # exact template: its own single module and an empty order table.
    c = inactive_campaign
    c["prepare"]()
    path = Path(c["inactive_entries"][3]["source"])
    assert path.name == "ngx_http_test_ref_module_modules.c"
    original = path.read_text()
    capture._registration_content(path)
    if change == "order":
        modified = original.replace(
            "char *ngx_module_order[] = {\n",
            'char *ngx_module_order[] = {\n    "ngx_http_test_ref_module",\n',
        )
    elif change == "no-order":
        modified = original[: original.index("char *ngx_module_order")]
    elif change == "other-module":
        modified = original.replace("ngx_http_test_ref_module", "ngx_http_other_module")
    else:
        modified = original.replace(
            "ngx_http_test_ref_module", "ngx_http_cache_turbo_module"
        )
    path.write_text(modified)
    with pytest.raises(
        ValueError, match="data-only template|registration module"
    ):
        capture._registration_content(path)
    path.write_text(original)
    capture._registration_content(path)


def test_inactive_registration_outside_finite_class_rejected(inactive_campaign):
    c = inactive_campaign
    entry = c["inactive_entries"][3]
    other = Path(entry["source"]).with_name("ngx_http_other_module_modules.c")
    c["plan"]["profiles"][0]["configure"]["generated"].append(str(other))
    entry["inactive_identity"]["dependencies"][str(other)] = entry[
        "inactive_identity"
    ]["dependencies"].pop(entry["source"])
    entry["source"] = str(other)
    entry["arguments"][entry["arguments"].index("-c") + 1] = str(other)
    profile = c["plan"]["profiles"][0]
    for e in c["inactive_entries"]:
        e["inactive_identity"]["configuration"] = capture._key(
            [c["plan"]["identity"]["config"], profile["configure"]]
        )
    with pytest.raises(ValueError, match="finite inactive configure-generated class"):
        c["begin"]()


@pytest.mark.parametrize("change", ["empty", "duplicate", "wrong-dynamic-module"])
def test_inactive_registration_declaration_identity(inactive_campaign, change):
    c = inactive_campaign
    c["prepare"]()
    path = Path(c["inactive_entries"][2]["source"])
    original = path.read_text()
    capture._registration_content(path)
    if change == "empty":
        modified = ""
    elif change == "duplicate":
        modified = original + "extern ngx_module_t ngx_http_cache_turbo_module;\n"
    else:
        modified = original.replace(
            "ngx_http_cache_turbo_module", "ngx_http_other_module"
        )
    path.write_text(modified)
    with pytest.raises(
        ValueError, match="registration declarations|registration module"
    ):
        capture._registration_content(path)
    path.write_text(original)
    capture._registration_content(path)


@pytest.mark.parametrize(
    "change", ["guard", "preprocess-argv", "preprocess-directory", "preprocess-hash"]
)
def test_inactive_bound_proof_reject_restore(inactive_campaign, change):
    c = inactive_campaign
    c["prepare"]()
    entry = c["inactive_entries"][0]
    receipt = (
        c["run"] / "records" / ("compile-" + capture._key(["runtime", entry]) + ".json")
    )
    proof = capture._json(receipt)["inactive"]
    assert (
        capture._inactive_verify(c["run"], c["plan"], "runtime", entry, proof)
        == "14.2.0"
    )
    original_proof = copy.deepcopy(proof)
    path = Path(
        entry["source"] if change == "guard" else proof["preprocessed"]["stdout"]
    )
    original_bytes = path.read_bytes()
    if change == "guard":
        path.write_bytes(original_bytes.replace(b"#ifdef NGX_TEST_HARNESS", b"#if 0"))
    elif change == "preprocess-argv":
        proof["preprocessed"]["argv"][-1] = "-dM"
    elif change == "preprocess-directory":
        proof["preprocessed"]["directory"] = str(c["root"])
    else:
        path.write_bytes(b"changed independently bound preprocessing\n")
        proof["preprocessed"]["stdout_sha256"] = capture._hash(path)
    with pytest.raises(ValueError, match="guard missing|preprocessing proof changed"):
        capture._inactive_verify(c["run"], c["plan"], "runtime", entry, proof)
    path.write_bytes(original_bytes)
    assert (
        capture._inactive_verify(c["run"], c["plan"], "runtime", entry, original_proof)
        == "14.2.0"
    )


def test_inactive_counter_created_during_gcov_rejected(inactive_campaign):
    c = inactive_campaign
    c["prepare"]()
    entry = c["inactive_entries"][0]
    result = capture._run(
        c["run"],
        "late-counter-gcov",
        [
            c["plan"]["tools"]["gcov"]["path"],
            "--json-format",
            "--stdout",
            "--branch-counts",
            "--branch-probabilities",
            entry["counters"],
        ],
        entry["directory"],
    )
    capture._inactive_gcov(result, entry, "14.2.0")
    counters = Path(entry["counters"])
    counters.write_text("unexpected late counters")
    with pytest.raises(ValueError, match="unexpected counters after inactive gcov"):
        capture._inactive_gcov(result, entry, "14.2.0")
    counters.unlink()
    capture._inactive_gcov(result, entry, "14.2.0")


def test_inactive_checkpoint_dependency_receipt_reject_restore(
    inactive_campaign, tmp_path
):
    c = inactive_campaign
    c["prepare"]()
    entry = c["inactive_entries"][0]
    receipt = (
        c["run"] / "records" / ("compile-" + capture._key(["runtime", entry]) + ".json")
    )
    original = receipt.read_bytes()
    record = capture._json(receipt)
    other_source = c["plan"]["profiles"][0]["compiles"][0]["source"]
    record["dependencies"][0][other_source] = capture._hash(other_source)
    receipt.write_text(json.dumps(record))
    logs_before = set((c["run"] / "logs").iterdir())
    with pytest.raises(ValueError, match="independently declared dependency mismatch"):
        capture.checkpoint(c["run"], "runtime")
    rejected = tmp_path / "rejected-receipt-logs"
    rejected.mkdir()
    for log in set((c["run"] / "logs").iterdir()) - logs_before:
        log.rename(rejected / log.name)
    receipt.write_bytes(original)
    capture.checkpoint(c["run"], "runtime")


@pytest.fixture
def candidate_repo(tmp_path):
    """A disposable real index/diff, with no dependency on host Git identity."""
    def git(*args):
        return capture._git(tmp_path, *args)

    git("init", "--quiet")
    source = tmp_path / "tracked.c"
    source.write_text("baseline\n")
    git("add", "tracked.c")
    # Only fixture history, never a delivery commit; no developer hook runs.
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "-c", "core.hooksPath=/dev/null",
        "commit", "--quiet", "--no-gpg-sign", "-m", "fixture")
    return tmp_path, source, git


@pytest.fixture
def foreign_git_env(tmp_path, monkeypatch):
    """Repository-selection variables a Git hook would export, aimed elsewhere."""
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    capture._git(foreign, "init", "--quiet")
    (foreign / "foreign.c").write_text("foreign\n")
    capture._git(foreign, "add", "foreign.c")
    index = foreign / ".git/index"
    before = index.read_bytes()
    for name, value in (
        ("GIT_DIR", foreign / ".git"), ("GIT_WORK_TREE", foreign),
        ("GIT_INDEX_FILE", index), ("GIT_COMMON_DIR", foreign / ".git"),
        ("GIT_OBJECT_DIRECTORY", foreign / ".git/objects"),
    ):
        monkeypatch.setenv(name, str(value))
    return index, before


@pytest.fixture
def rejecting_global_hooks(tmp_path_factory, monkeypatch):
    """A developer's global hooksPath whose hooks record a run and reject."""
    home = tmp_path_factory.mktemp("home")
    hooks = home / "hooks"
    hooks.mkdir()
    for name in ("pre-commit", "commit-msg"):
        hook = hooks / name
        hook.write_text('#!/bin/sh\n: > "$0.ran"\nexit 1\n')
        hook.chmod(0o755)
    (home / ".gitconfig").write_text(f"[core]\n\thooksPath = {hooks}\n")
    monkeypatch.setenv("HOME", str(home))
    for name in ("XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    return hooks


def test_rejecting_global_hooks_control(tmp_path, rejecting_global_hooks):
    # Positive control: without the override the global hook does reject.
    repo = tmp_path / "control"
    repo.mkdir()
    capture._git(repo, "init", "--quiet")
    (repo / "fixture.c").write_text("fixture\n")
    capture._git(repo, "add", "fixture.c")
    with pytest.raises(subprocess.CalledProcessError):
        capture._git(repo, "-c", "user.name=Fixture",
                     "-c", "user.email=fixture@example.invalid",
                     "commit", "--quiet", "--no-gpg-sign", "-m", "fixture")
    assert (rejecting_global_hooks / "pre-commit.ran").exists()


@pytest.mark.parametrize("fixture", ["candidate_repo", "git_campaign"], ids=str)
def test_fixture_commits_ignore_global_hooks(rejecting_global_hooks, request, fixture):
    request.getfixturevalue(fixture)
    assert not list(rejecting_global_hooks.glob("*.ran"))


def test_disposable_git_never_uses_inherited_index(tmp_path, foreign_git_env):
    index, before = foreign_git_env
    repo = tmp_path / "fixture"
    repo.mkdir()
    capture._git(repo, "init", "--quiet")
    (repo / "fixture.c").write_text("fixture\n")
    capture._git(repo, "add", "fixture.c")
    capture._git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "core.hooksPath=/dev/null",
                 "commit", "--quiet", "--no-gpg-sign", "-m", "fixture")
    assert index.read_bytes() == before
    assert capture._git(repo, "ls-files").decode() == "fixture.c\n"


def test_candidate_census_binds_source_root_under_hook_env(
    candidate_repo, tmp_path_factory, monkeypatch
):
    root, source, _git = candidate_repo
    expected = capture._candidate(root)
    other = tmp_path_factory.mktemp("other")
    capture._git(other, "init", "--quiet")
    for name, value in (("GIT_DIR", other / ".git"), ("GIT_WORK_TREE", other),
                        ("GIT_INDEX_FILE", other / ".git/index")):
        monkeypatch.setenv(name, str(value))
    assert capture._candidate(root) == expected
    assert expected["files"] == {str(source): capture._hash(source)}


def test_candidate_unstaged_deletion_binds_diff_and_index(candidate_repo):
    root, source, git = candidate_repo
    before = capture._candidate(root)
    assert before["files"] == {str(source): capture._hash(source)}
    source.unlink()
    deleted = capture._candidate(root)
    assert deleted["files"] == {}
    assert deleted["index"] == before["index"]
    assert deleted["diff"] != before["diff"]
    assert deleted["diff"] == hashlib.sha256(git("diff", "--binary", "HEAD")).hexdigest()
    git("add", "-u")
    staged = capture._candidate(root)
    assert staged["files"] == {}
    assert staged["index"] != deleted["index"]
    assert staged["diff"] == deleted["diff"]


@pytest.mark.parametrize("kind", ["symlink", "dangling-symlink", "directory"], ids=str)
def test_candidate_deleted_path_replacements_still_rejected(candidate_repo, kind):
    root, source, _git = candidate_repo
    source.unlink()
    if kind == "directory":
        source.mkdir()
    else:
        target = root / "target"
        if kind == "symlink":
            target.write_text("target")
        source.symlink_to(target)
    with pytest.raises(ValueError, match="canonical absolute|bounded regular"):
        capture._candidate(root)


def test_candidate_unreported_missing_file_is_error(tmp_path, monkeypatch):
    replies = {
        ("ls-files", "--cached", "--others", "--exclude-standard", "-z"): b"lost.c\0",
        ("ls-files", "--deleted", "-z"): b"",
    }
    monkeypatch.setattr(capture, "_git", lambda _root, *args: replies[args])
    with pytest.raises(FileNotFoundError, match="lost.c"):
        capture._candidate(tmp_path)


def test_actual_dependency_extractor_missing_is_explicit(tmp_path, monkeypatch):
    monkeypatch.setenv("CT_TEST_DEPENDENCY_EXTRACTOR", str(tmp_path / "missing.py"))
    with pytest.raises(pytest.skip.Exception, match="actual dependency extractor unavailable"):
        actual_dependency_extractor.__wrapped__()


def test_actual_dependency_extractor_configured_path(tmp_path, monkeypatch):
    path = tmp_path / "extractor.py"
    path.write_text("# dependency prerequisite witness\n")
    monkeypatch.setenv("CT_TEST_DEPENDENCY_EXTRACTOR", str(path))
    assert actual_dependency_extractor.__wrapped__() == path


@pytest.fixture
def git_campaign(campaign, monkeypatch):
    """Use the real Git census with the source-only execution simulator."""
    for name in (
        "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ):
        monkeypatch.delenv(name, raising=False)
    real = runpy.run_path(capture.__file__)
    monkeypatch.setattr(capture, "_git", real["_git"])
    monkeypatch.setattr(capture, "_candidate", real["_candidate"])
    root = campaign["root"]
    capture._git(root, "init", "--quiet")
    capture._git(root, "add", "src/module.c")
    capture._git(
        root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "-c", "core.hooksPath=/dev/null",
        "commit", "--quiet", "--no-gpg-sign", "-m", "fixture",
    )
    before = capture._candidate(root)
    plan = campaign["plan"]
    plan["identity"]["candidate"] = {
        "head": before["head"], "merge_base": before["head"],
    }
    plan["identity"]["base"]["head"] = before["head"]
    for item in plan["inputs"]:
        if item["roles"] == ["binary_diff"]:
            Path(item["path"]).write_bytes(capture._git(root, "diff", "--binary", "HEAD"))
        elif item["roles"] == ["raw_index"]:
            Path(item["path"]).write_bytes((root / ".git/index").read_bytes())
        item["sha256"] = capture._hash(item["path"])
    return campaign


@pytest.mark.parametrize("layout", ["direct", "nested", "negated"])
def test_capture_directory_rejects_unignored_before_side_effects(git_campaign, layout):
    c = git_campaign
    root = c["root"]
    relative = "new-parent/capture" if layout == "nested" else ".coverage-capture"
    if layout == "negated":
        (root / ".git/info/exclude").write_text(".coverage-capture/\n!.coverage-capture/\n")
    run = root / relative
    before = capture._candidate(root)
    c["path"].write_text(json.dumps(c["plan"]))
    with pytest.raises(ValueError, match="capture directory must be outside source_root or Git-ignored"):
        capture.start(c["path"], run)
    assert not (root / relative.split("/")[0]).exists()
    assert c["calls"] == []
    assert capture._candidate(root) == before


@pytest.mark.parametrize("layout", ["external", "prefix-sibling", "ignored", "ignored-parent"])
def test_capture_directory_valid_layout_preserves_candidate(git_campaign, layout):
    c = git_campaign
    root = c["root"]
    if layout == "external":
        run = c["run"]
    elif layout == "prefix-sibling":
        run = root.with_name(root.name + "-capture")
    else:
        (root / ".git/info/exclude").write_text(".coverage-capture/\n")
        run = root / ".coverage-capture"
        if layout == "ignored-parent":
            run /= "nested/capture"
    c["path"].write_text(json.dumps(c["plan"]))
    before = capture._candidate(root)
    capture.start(c["path"], run)
    assert (run / "state.json").is_file()
    assert (run / "records/versions.json").is_file()
    assert capture._candidate(root) == before
    c["complete"](run)
    result = capture.finish(run)
    assert json.loads(result)["before"] == json.loads(result)["after"]
    assert (run / "producer-inventory.json").is_file()
    assert capture._candidate(root) == before


def test_capture_directory_git_error_is_not_ignored(campaign, monkeypatch):
    c = campaign
    run = c["root"] / ".coverage-capture"
    c["path"].write_text(json.dumps(c["plan"]))

    def fail(*args):
        raise subprocess.CalledProcessError(128, args)

    monkeypatch.setattr(capture, "_git", fail)
    with pytest.raises(subprocess.CalledProcessError) as error:
        capture.start(c["path"], run)
    assert error.value.returncode == 128
    assert not run.exists()
    assert c["calls"] == []


def test_retained_unit_outputs_stay_out_of_source_census(tmp_path):
    # finish() compares `git ls-files --others --exclude-standard`; the unit
    # drivers' retained outputs (manifest, headers, binaries) must not count
    # as new source, while any other new file under ci/tests/unit still does.
    module = Path(__file__).parents[2]
    hooks = (module / "ci/tools/coverage.sh").read_text()
    retained = re.findall(r'\("[A-Z_]+_TEST_OUT", "([a-z-]+)", "test_\w+"\)', hooks)
    assert len(retained) == 6
    repo = tmp_path / "repo"
    (repo / "ci/tests/unit").mkdir(parents=True)
    capture._git(repo, "init", "-q")
    (repo / ".gitignore").write_bytes((module / ".gitignore").read_bytes())
    for name in retained:
        for leaf in ("manifest.json", "generated_registry.h", "test_stats_vhost_registry"):
            (repo / "ci/tests/unit" / name / leaf).parent.mkdir(exist_ok=True)
            (repo / "ci/tests/unit" / name / leaf).write_text(name)
    (repo / "ci/tests/unit/new_driver.c").write_text("int x;\n")
    (repo / "ci/tests/unit/capture-other").mkdir()
    (repo / "ci/tests/unit/capture-other/manifest.json").write_text("{}")
    census = capture._git(repo, "ls-files", "--others", "--exclude-standard").decode().split()
    assert sorted(census) == [
        ".gitignore",
        "ci/tests/unit/capture-other/manifest.json",
        "ci/tests/unit/new_driver.c",
    ]


@pytest.mark.parametrize("change", ["tracked", "untracked"])
def test_ignored_capture_directory_retains_complete_source_census(git_campaign, change):
    c = git_campaign
    root = c["root"]
    (root / ".git/info/exclude").write_text(".coverage-capture/\n")
    run = root / ".coverage-capture"
    c["path"].write_text(json.dumps(c["plan"]))
    capture.start(c["path"], run)
    source = root / ("src/module.c" if change == "tracked" else "new-source.c")
    source.write_text("changed\n")
    with pytest.raises(ValueError, match="candidate source/index identity changed during capture"):
        capture.finish(run)
