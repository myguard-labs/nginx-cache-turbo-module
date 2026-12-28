"""Capture a predeclared coverage campaign; seal only its immutable bundle.

The caller supplies the expected compilation inventory before execution. Native
admission must establish that inventory's completeness. This records execution,
not producer authentication or protection against concurrent hostile writers.
The final seal still needs independently trusted expectations at consumption.
"""

import argparse
import copy
import hashlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import tomllib

_SPEC = importlib.util.spec_from_file_location(
    "coverage_fixture_seal", Path(__file__).with_name("seal.py")
)
if _SPEC is None:
    raise ImportError("unable to create coverage seal module spec")
_seal = importlib.util.module_from_spec(_SPEC)
_LOADER = _SPEC.loader
if _LOADER is None:
    raise ImportError("coverage seal module spec has no loader")
_LOADER.exec_module(_seal)


def _snapshot(root, identity):
    result = copy.deepcopy(identity)
    seen = set()
    for item in result["files"]:
        path = root
        for part in item["path"].split("/"):
            path = path / part
            if path.is_symlink():
                raise ValueError(f"{item['path']}: symlink")
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{item['path']}: not a regular file")
        if not path.resolve(strict=True).is_relative_to(root):
            raise ValueError(f"{item['path']}: outside source_root")
        inode = (info.st_dev, info.st_ino)
        if inode in seen:
            raise ValueError(f"{item['path']}: duplicate filesystem identity")
        seen.add(inode)
        item["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def assemble_fixture_seal(root: Path, inventory_json: bytes) -> bytes:
    """Hash the explicit inventory twice; callers must independently trust expectations."""
    try:
        try:
            root = Path(root)
        except TypeError as exc:
            raise ValueError("source_root: invalid path") from exc
        resolved = root.resolve(strict=True)
        if not root.is_absolute() or root != resolved or not resolved.is_dir():
            raise ValueError("source_root: expected canonical directory")
        document = _seal._document(  # pylint: disable=protected-access
            inventory_json, "schema_version identity", "inventory"
        )
        identity = copy.deepcopy(document["identity"])
        _seal._object(identity, "source_root candidate base config files", "identity")  # pylint: disable=protected-access
        if not isinstance(identity["files"], list):
            raise ValueError("identity.files: expected inventory")  # noqa: TRY004
        for item in identity["files"]:
            _seal._object(item, "path roles", "identity.files")  # pylint: disable=protected-access
            item["sha256"] = "0" * 64
        _seal._identity(identity, root, "identity")  # pylint: disable=protected-access
        before = _snapshot(root, identity)
        after = _snapshot(root, identity)
        if before != after:
            raise ValueError("before/after identity mismatch")
        return json.dumps(
            {"schema_version": 1, "before": before, "after": after},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except OSError as exc:
        raise ValueError(f"filesystem identity error: {exc}") from exc


LIMIT = 64 * 1024 * 1024
PROFILES = ("runtime", "unit", "testkit")
CONTROL_SCRIPTS = {
    "unit-stats-control": "test_stats_coverage.py",
    "unit-capacity-control": "test_capacity_coverage.py",
}


# Independent C393 run.sh census: output -> source stem, site, extra flags,
# generated executable slice, rationale. This is finite admission, not discovery.
UNIT_REPORTS = {
    "test_cc_delta": ("cc_delta", 49, (), "cc_delta", "generated slice only"),
    "test_cc_delta_narrow_time": (
        "cc_delta",
        54,
        ("-DNGX_CC_TEST_NARROW_TIME=1",),
        "cc_delta",
        "generated slice only",
    ),
    "test_vary_gen": ("vary_gen", 86, (), None, "arithmetic mirror"),
    "test_vary_encoding_collapse": ("vary_encoding_collapse", 95, (), None, "mirror"),
    "test_variant_gen": (
        "variant_gen",
        114,
        ("-lssl", "-lcrypto"),
        "variant",
        "generated slice only",
    ),
    "test_key_fold": (
        "key_fold",
        126,
        ("-lssl", "-lcrypto"),
        "key_fold",
        "generated slice only",
    ),
    "test_tok_sort": ("tok_sort", 139, (), "tok_sort", "generated slice only"),
    "test_vary_marker_fastpath": ("vary_marker_fastpath", 150, (), None, "mirror"),
    "test_digest_fail": (
        "digest_fail",
        158,
        ("-lssl", "-lcrypto"),
        None,
        "local mirror; no production include",
    ),
    "test_digest": (
        "digest",
        170,
        ("-lssl", "-lcrypto"),
        "digest",
        "generated slice only",
    ),
    "test_admin_purge_key": (
        "admin_purge_key",
        186,
        (),
        "admin_purge_key",
        "generated slice only",
    ),
    "test_admin_purge_key.san": (
        "admin_purge_key",
        193,
        (
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-fno-sanitize-recover=all",
        ),
        "admin_purge_key",
        "generated slice only",
    ),
    "test_access_marker_resolve": (
        "access_marker_resolve",
        258,
        (),
        "access_marker_resolve",
        "generated slice only",
    ),
    "test_marker_store_key": (
        "marker_store_key",
        267,
        (),
        "marker_store_key",
        "generated slice only",
    ),
    "test_admin_purge_all": (
        "admin_purge_all",
        288,
        (),
        "admin_purge_all",
        "generated slice only",
    ),
    "test_purge_digest_order": (
        "purge_digest_order",
        296,
        (),
        "purge_digest_order",
        "generated slice only",
    ),
    "test_stripe_resolver": (
        "stripe_resolver",
        348,
        (),
        "stripe_resolver",
        "generated slice only",
    ),
    "test_cookie_names": (
        "cookie_names",
        357,
        (),
        "cookie_names",
        "generated slice only",
    ),
    "test_access_gen": (
        "access_gen",
        364,
        (),
        "access_gen",
        "generated slice only",
    ),
}


def _json(path):
    with Path(path).open("rb") as stream:
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("capture JSON exceeds size limit")
    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=_seal._pairs,  # pylint: disable=protected-access
        parse_constant=_seal._constant,  # pylint: disable=protected-access
    )


def _write(path, value):
    # Exclusive publication: a duplicate invocation must not replace evidence.
    with Path(path).open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, separators=(",", ":"))
        stream.write("\n")


def _path(value):
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("expected canonical absolute capture path")
    path = Path(value)
    if not path.is_absolute() or str(path) != value or path.resolve() != path:
        raise ValueError("expected canonical absolute capture path")
    return path


def _hash(path):
    path = _path(str(path))
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > LIMIT:
        raise ValueError(f"{path}: expected bounded regular file")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tool_hash(path):
    # Supported compiler driver names are commonly symlinks (cc/gcc). Retain
    # the driver spelling for the real extractor, pin the resolved binary.
    if not isinstance(path, str) or not Path(path).is_absolute():
        raise ValueError("expected absolute tool path")
    return _hash(Path(path).resolve(strict=True))


def _argv(value):
    if (
        not isinstance(value, list)
        or not value
        or any(not isinstance(arg, str) or not arg or "\x00" in arg for arg in value)
    ):
        raise ValueError("expected nonempty argv")


# Inherited variables that make Git ignore `-C root` and select another
# repository, index or object store (Git's `rev-parse --local-env-vars`; the
# same set run.py removes). A Git hook exports several of them.
GIT_REPOSITORY_ENV = (
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT", "GIT_OBJECT_DIRECTORY", "GIT_DIR", "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE", "GIT_GRAFT_FILE", "GIT_INDEX_FILE",
    "GIT_NO_REPLACE_OBJECTS", "GIT_REPLACE_REF_BASE", "GIT_PREFIX",
    "GIT_SHALLOW_FILE", "GIT_COMMON_DIR",
)


def _git(root, *args):
    env = {k: v for k, v in os.environ.items() if k not in GIT_REPOSITORY_ENV}
    return subprocess.check_output(
        [
            "env",
            "-u",
            "OPENROUTER_API_KEY",
            "GIT_OPTIONAL_LOCKS=0",
            "git",
            "-C",
            str(root),
            "-c",
            "diff.autoRefreshIndex=false",
            *args,
        ],
        env=env,
        timeout=60,
    )


def _candidate(root):
    paths = _git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
    deleted = set(_git(root, "ls-files", "--deleted", "-z").decode("utf-8").split("\0"))
    files = {}
    for name in paths.decode("utf-8").split("\0"):
        if name:
            path = _path(str(root / name))
            try:
                path.lstat()
            except FileNotFoundError:
                if name in deleted:
                    # The binary diff and raw index below still bind deletions.
                    continue
                raise
            files[str(path)] = _hash(path)
    index = Path(_git(root, "rev-parse", "--git-path", "index").decode().strip())
    if not index.is_absolute():
        index = root / index
    return {
        "head": _git(root, "rev-parse", "HEAD").decode().strip(),
        "merge_base": None,
        "files": files,
        "index": _hash(index),
        "diff": hashlib.sha256(_git(root, "diff", "--binary", "HEAD")).hexdigest(),
    }


def _key(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _validate_build_input(plan, entry):
    """Admit only the two shipped noncoverage Makefile object templates."""
    _seal._object(  # pylint: disable=protected-access
        entry, "id source directory arguments output link_only kind", "build_input"
    )
    _argv(entry["arguments"])
    unit = Path(plan["source_root"]) / "ci/tests/unit"
    output = _path(entry["output"])
    if (
        not isinstance(entry["id"], str)
        or re.fullmatch(r"[a-z][a-z0-9-]*", entry["id"]) is None
        or entry["kind"] != "object"
        or entry["link_only"] != []
        or _path(entry["directory"]) != unit
        or output.parent != unit
        or output.name not in ("layout_check.o", "ngx_rbtree.san.o")
    ):
        raise ValueError("unsupported unit build input shape")
    flags = [
        "-O1",
        "-g",
        "-std=c99",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unused-parameter",
    ]
    if output.name == "ngx_rbtree.san.o":
        flags += [
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-fno-sanitize-recover=all",
        ]
    prefix = [plan["tools"]["compiler"]["path"], *flags]
    args = entry["arguments"]
    includes = args[len(prefix) : len(prefix) + 4]
    if len(includes) != 4 or any(not arg.startswith("-I/") for arg in includes):
        raise ValueError("unsupported unit build input includes")
    core, event, unix, objs = [_path(arg[2:]) for arg in includes]
    if (
        core.name != "core"
        or event != core.parent / "event"
        or unix != core.parent / "os/unix"
        or objs.name != "objs"
    ):
        raise ValueError("unsupported unit build input include roots")
    source = (
        unit / "layout_check.c"
        if output.name == "layout_check.o"
        else core / "ngx_rbtree.c"
    )
    if (
        _path(entry["source"]) != source
        or args != [*prefix, *includes, "-c", str(source), "-o", str(output)]
        or entry["source"] not in {item["path"] for item in plan["inputs"]}
    ):
        raise ValueError("unsupported unit build input source/argv/static identity")


def _unit_report_sources(root, entry):
    unit = Path(root) / "ci/tests/unit"
    stem, _site, _flags, generated, _rationale = UNIT_REPORTS[
        Path(entry["output"]).name
    ]
    sources = [str(unit / ("test_" + stem + ".c"))]
    if generated is not None:
        sources.append(str(unit / ("generated_" + generated + ".inc")))
    return sources


def _validate_report_scope(plan, profile, entry):
    scope = entry.get("report_scope", "production")
    if scope == "production":
        if "unit_identity" in entry:
            raise ValueError("unit identity outside unit-only report scope")
        return
    if scope != "unit-only" or profile["id"] != "unit":
        raise ValueError("unsupported compile report scope/profile")
    unit = Path(plan["source_root"]) / "ci/tests/unit"
    output = _path(entry["output"])
    if output.parent != unit or output.name not in UNIT_REPORTS:
        raise ValueError("source/output outside finite unit-only class")
    stem, site, flags, _generated, rationale = UNIT_REPORTS[output.name]
    source = str(unit / ("test_" + stem + ".c"))
    base = [
        plan["tools"]["compiler"]["path"],
        "-g",
        "-O0",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-I" + str(unit),
        *(["-m32"] if plan["platform"] == "unix32" else []),
        "--coverage",
    ]
    libraries = list(flags) if "-lssl" in flags else []
    options = [] if libraries else list(flags)
    if (
        entry["source"] != source
        or entry["kind"] != "linked"
        or entry["arguments"]
        != [*base, *options, source, "-o", str(output), *libraries]
        or entry["link_only"] != libraries
        or entry["report_sources"] != []
        or entry["zero_branch_allowed"] is not False
        or source not in {item["path"] for item in plan["inputs"]}
    ):
        raise ValueError("unsupported unit-only source/vector/report association")
    identity = entry.get("unit_identity")
    _seal._object(identity, "source_site rationale test_step", "unit_identity")  # pylint: disable=protected-access
    if (
        identity["source_site"] != f"ci/tests/unit/run.sh:{site}"
        or identity["rationale"] != rationale
        or not isinstance(profile["steps"], list)
        or not any(
            step.get("id") == identity["test_step"]
            and step.get("argv") in ([str(output)], ["bash", str(unit / "run.sh")])
            for step in profile["steps"]
            if isinstance(step, dict)
        )
    ):
        raise ValueError("unit-only source-site/rationale/selected binary run mismatch")


def _unit_records(document, root, entry):
    records = _records(
        document, entry["directory"], _unit_report_sources(root, entry), root
    )
    if not any(value[0] > 0 for lines in records.values() for value in lines.values()):
        raise ValueError("unit-only report lacks executed driver/slice records")
    return records


def _validate_inactive(plan, profile, entry):
    """A finite declaration, never a classification learned from absent counters."""
    identity = entry["inactive_identity"]
    _seal._object(  # pylint: disable=protected-access
        identity,
        "configuration dependencies macros_sha256 preprocessed_sha256 links",
        "inactive_identity",
    )
    configure_entry = profile.get("configure")
    root = Path(plan["source_root"])
    source, output = _path(entry["source"]), _path(entry["output"])
    if (
        profile["id"] not in ("runtime", "testkit")
        or configure_entry is None
        or identity["configuration"]
        != _key([plan["identity"]["config"], configure_entry])
        or entry["kind"] != "object"
        or output.suffix != ".o"
        or entry["notes"] != str(output.with_suffix(".gcno"))
        or entry["counters"] != str(output.with_suffix(".gcda"))
        or entry.get("report_scope", "production") != "production"
        or entry["report_sources"] != []
        or entry["zero_branch_allowed"] is not False
        or entry["link_only"] != []
    ):
        raise ValueError("unsupported inactive profile/configuration/output identity")
    dependencies = identity["dependencies"]
    if not isinstance(dependencies, dict) or str(source) not in dependencies:
        raise ValueError("missing independently declared inactive dependencies")
    probe = root / "src/ngx_http_cache_turbo_probe.c"
    presets = root / "src/ngx_http_cache_turbo_presets.c"
    if source == probe and (
        profile["id"] != "runtime"
        or not any(
            p["id"] == "testkit"
            and any(
                e["source"] == str(probe)
                and "inactive_identity" not in e
                and e.get("report_scope", "production") == "production"
                and str(probe) in e["report_sources"]
                for e in p["compiles"]
            )
            for p in plan["profiles"]
        )
    ):
        raise ValueError(
            "runtime inactive probe requires live testkit production probe"
        )
    if source in (probe, presets):
        static = {i["path"]: i["sha256"] for i in plan["inputs"]}
        if (
            str(source) not in static
            or dependencies[str(source)] != static[str(source)]
            or (source == presets and not any(
                i["path"] == str(source) and "tracked" in i["roles"]
                for i in plan["inputs"]
            ))
        ):
            raise ValueError("inactive source lacks independently inventoried source")
    elif (
        source.parent != Path(configure_entry["directory"]) / "objs"
        or source.name not in REGISTRATION_ORDERS
        or str(source) not in configure_entry["generated"]
    ):
        raise ValueError("source outside finite inactive configure-generated class")
    for path, digest in dependencies.items():
        _path(path)
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError("invalid inactive dependency hash")
    for field in ("macros_sha256", "preprocessed_sha256"):
        if (
            not isinstance(identity[field], str)
            or re.fullmatch(r"[0-9a-f]{64}", identity[field]) is None
        ):
            raise ValueError("invalid inactive preprocessing identity")
    links = sorted(
        link["output"] for link in profile["links"] if str(output) in link["inputs"]
    )
    if not links or identity["links"] != links:
        raise ValueError("inactive object omitted from independently expected links")


# The finite configure-generated registration sources: the static core list
# and one file per dynamic module the plan's builds add (the runtime/testkit
# cache-turbo module and the testkit reference module ngx_http_test_ref_module,
# see ci/tools/testkit-stage.sh). Each value is the generated module list and
# its ngx_module_order body (None: the file has no order table).
REGISTRATION_ORDERS = {
    "ngx_modules.c": (None, None),
    "ngx_http_cache_turbo_module_modules.c": (
        ["ngx_http_cache_turbo_module"],
        '"ngx_http_cache_turbo_module","ngx_http_copy_filter_module",',
    ),
    # nginx writes an empty order table when the module's config sets none.
    "ngx_http_test_ref_module_modules.c": (["ngx_http_test_ref_module"], ""),
}


def _registration_content(source):
    """Recognize the finite nginx configure data-only registration templates."""
    text = re.sub(r"\s+", "", Path(source).read_text(encoding="utf-8"))
    names = re.findall(r"externngx_module_t(ngx_[a-z0-9_]+_module);", text)
    if not names or len(names) != len(set(names)):
        raise ValueError("invalid inactive registration declarations")
    expected = "#include<ngx_config.h>#include<ngx_core.h>"
    expected += "".join("externngx_module_t" + name + ";" for name in names)
    expected += (
        "ngx_module_t*ngx_modules[]={"
        + "".join("&" + n + "," for n in names)
        + "NULL};"
    )
    expected += (
        "char*ngx_module_names[]={" + "".join('"' + n + '",' for n in names) + "NULL};"
    )
    module, order = REGISTRATION_ORDERS.get(Path(source).name, (None, None))
    if module is not None:
        if names != module:
            raise ValueError("unexpected inactive dynamic registration module")
        expected += "char*ngx_module_order[]={" + order + "NULL};"
    if text != expected:
        raise ValueError(
            "inactive registration is not the generated data-only template"
        )


def _inactive_preprocess_argv(entry, macros):
    argv = list(entry["arguments"])
    index = argv.index("-o")
    del argv[index : index + 2]
    argv.remove("-c")
    return [*argv, "-E", "-dM" if macros else "-P"]


def _inactive_inputs(directory, plan, phase, entry, key):
    identity = entry["inactive_identity"]
    _configured(directory, plan, phase)
    configure_entry = _configure_entry(plan, phase)
    receipt = (
        directory / "records" / ("configure-" + _key([phase, configure_entry]) + ".json")
    )
    proof = {"configure_receipt": _hash(receipt)}
    for field, macros in (("macros", True), ("preprocessed", False)):
        result = _run(
            directory,
            "inactive-" + key + "-" + field,
            _inactive_preprocess_argv(entry, macros),
            entry["directory"],
        )
        _successful(result, diagnostics=True)
        if result["stdout_sha256"] != identity[field + "_sha256"]:
            raise ValueError("inactive preprocessing/configuration identity mismatch")
        proof[field] = result
    return proof


def _inactive_object(directory, plan, entry):
    """Strict GCC14 header-only notes and independent x86 ELF code census."""
    for field in ("output", "notes"):
        _hash(entry[field])
    versions = _json(directory / "records/versions.json")
    numbers = []
    for tool in ("compiler", "gcov"):
        result = versions[tool]
        _successful(result, diagnostics=True)
        if result["argv"] != [plan["tools"][tool]["path"], "--version"]:
            raise ValueError("inactive tool version receipt mismatch")
        first = Path(result["stdout"]).read_text(encoding="utf-8").splitlines()[0]
        match = re.search(r"(?:^|\s)(14\.([0-9])\.[0-9]+)$", first)
        if match is None:
            raise ValueError("unsupported inactive GCC notes version")
        numbers.append(match.group(1))
    if numbers[0] != numbers[1]:
        raise ValueError("inactive compiler/gcov version mismatch")
    notes = Path(entry["notes"]).read_bytes()
    cwd = entry["directory"].encode() + b"\0"
    version = ("B4" + numbers[0].split(".")[1] + "*").encode()[::-1]
    if (
        len(notes) != 24 + len(cwd)
        or notes[:8] != b"oncg" + version
        or notes[12:16] != b"\0" * 4
        or notes[16:20] != struct.pack("<I", len(cwd))
        or notes[20:-4] != cwd
        or notes[-4:] != struct.pack("<I", 1)
    ):
        raise ValueError(
            "inactive notes must contain a valid zero-FUNCTION GCC14 header only"
        )
    data = Path(entry["output"]).read_bytes()
    bits = 2 if plan["platform"] == "unix64" else 1
    size, offset, entsize, count = (64, 40, 58, 60) if bits == 2 else (52, 32, 46, 48)
    if (
        len(data) < size
        or data[:7] != b"\x7fELF" + bytes((bits, 1, 1))
        or struct.unpack_from("<HHI", data, 16) != (1, 62 if bits == 2 else 3, 1)
        or struct.unpack_from("<H", data, size - 12)[0] != size
    ):
        raise ValueError("inactive output is not a supported relocatable ELF object")
    section_start = struct.unpack_from("<Q" if bits == 2 else "<I", data, offset)[0]
    stride = struct.unpack_from("<H", data, entsize)[0]
    number = struct.unpack_from("<H", data, count)[0]
    if (
        stride != (64 if bits == 2 else 40)
        or not number
        or section_start < size
        or section_start + stride * number > len(data)
    ):
        raise ValueError("invalid inactive ELF section table")
    executable = False
    for pos in range(section_start, section_start + stride * number, stride):
        flags = struct.unpack_from("<Q" if bits == 2 else "<I", data, pos + 8)[0]
        length = struct.unpack_from(
            "<Q" if bits == 2 else "<I", data, pos + (32 if bits == 2 else 20)
        )[0]
        if flags & 4:
            executable = True
            if length:
                raise ValueError("inactive object contains emitted executable code")
    if not executable:
        raise ValueError("inactive ELF object lacks executable section census")
    return numbers[0]


def _inactive_verify(directory, plan, phase, entry, proof):
    identity = entry["inactive_identity"]
    configure_entry = _configure_entry(plan, phase)
    receipt = (
        directory
        / "records"
        / ("configure-" + _key([phase, configure_entry]) + ".json")
    )
    if proof["configure_receipt"] != _hash(receipt) or os.path.lexists(
        entry["counters"]
    ):
        raise ValueError("inactive configure receipt changed or unexpected counters")
    if Path(entry["source"]).name == "ngx_http_cache_turbo_probe.c":
        macros = Path(proof["macros"]["stdout"]).read_text(encoding="utf-8")
        if re.search(r"^#\s*define\s+NGX_TEST_HARNESS\b", macros, re.MULTILINE):
            raise ValueError("inactive runtime probe has live testkit macro")
        if "#ifdef NGX_TEST_HARNESS" not in Path(entry["source"]).read_text(
            encoding="utf-8"
        ):
            raise ValueError("inactive runtime probe guard missing")
    elif (
        Path(entry["source"])
        != Path(plan["source_root"]) / "src/ngx_http_cache_turbo_presets.c"
    ):
        _registration_content(entry["source"])
    for field, macros in (("macros", True), ("preprocessed", False)):
        result = proof[field]
        _successful(result, diagnostics=True)
        if (
            result["argv"] != _inactive_preprocess_argv(entry, macros)
            or result["directory"] != entry["directory"]
            or result["stdout_sha256"] != identity[field + "_sha256"]
        ):
            raise ValueError("inactive preprocessing proof changed")
    return _inactive_object(directory, plan, entry)


def _inactive_gcov(result, entry, version):
    _successful(result)
    expected = (
        entry["notes"]
        + ":no functions found\n"
        + entry["counters"]
        + ":cannot open data file, assuming not executed\n"
    )
    if Path(result["stderr"]).read_text(encoding="utf-8") != expected or _json(result["stdout"]) != {
        "format_version": "2",
        "gcc_version": version,
        "current_working_directory": entry["directory"],
        "data_file": entry["counters"],
        "files": [],
    }:
        raise ValueError("unexpected inactive gcov diagnostic/report")
    if os.path.lexists(entry["counters"]):
        raise ValueError("unexpected counters after inactive gcov")


def _validate(plan):
    _seal._object(  # pylint: disable=protected-access
        plan,
        "schema_version source_root identity inputs profiles merge tools platform",
        "plan",
    )
    if type(plan["schema_version"]) is not int or plan["schema_version"] != 1:
        raise ValueError("unsupported capture plan version")
    root = _path(plan["source_root"])
    if not root.is_dir() or plan["platform"] not in ("unix64", "unix32"):
        raise ValueError("invalid source root or ABI platform")
    _seal._object(plan["identity"], "candidate base config", "plan.identity")  # pylint: disable=protected-access
    _seal._object(  # pylint: disable=protected-access
        plan["tools"], "compiler linker gcov gcovr dependency_extractor", "tools"
    )
    for tool in plan["tools"].values():
        _seal._object(tool, "path sha256", "tool")  # pylint: disable=protected-access
        if _tool_hash(tool["path"]) != tool["sha256"]:
            raise ValueError("pinned tool identity mismatch")
    if not isinstance(plan["inputs"], list) or not plan["inputs"]:
        raise ValueError("missing independently inventoried inputs")
    paths, roles = set(), set()
    for item in plan["inputs"]:
        _seal._object(item, "path sha256 roles", "input")  # pylint: disable=protected-access
        path = _path(item["path"])
        if str(path) in paths or _hash(path) != item["sha256"]:
            raise ValueError("duplicate or mismatched input")
        paths.add(str(path))
        if (
            not isinstance(item["roles"], list)
            or not item["roles"]
            or item["roles"] != sorted(set(item["roles"]))
            or not set(item["roles"])
            <= {
                "tracked",
                "untracked",
                "dependency",
                "generated",
                "binary_diff",
                "raw_index",
                "exclusions",
                "base_report",
            }
        ):
            raise ValueError("invalid input roles")
        for role in [r for r in item["roles"] if r in _seal.SINGLE]:
            # A seal singleton declared twice cannot seal; refuse it before
            # any profile runs. Zero base reports stays a pending capture.
            if role in roles:
                raise ValueError(f"{role}: singleton input role declared twice")
        if {"tracked", "untracked"} <= set(item["roles"]):
            # The seal rejects this pair; refuse it before any profile runs.
            raise ValueError("input declares conflicting tracked and untracked roles")
        roles.update(item["roles"])
    # Producer capture can precede the separate baseline qualification. A
    # declared base report remains mandatory and hash-bound like every input.
    if not {"tracked", "binary_diff", "raw_index", "exclusions"} <= roles:
        raise ValueError("missing required static input role")
    profiles = plan["profiles"]
    if (
        not isinstance(profiles, list)
        or any(not isinstance(p, dict) for p in profiles)
        or [p.get("id") for p in profiles] != list(PROFILES)
    ):
        raise ValueError("expected runtime, unit and testkit profile inventories")
    outputs, step_ids = set(), set()
    for profile in profiles:
        fields = "id compiles links steps report"
        _seal._object(  # pylint: disable=protected-access
            profile,
            fields
            + (" configure" if "configure" in profile else "")
            + (" build_inputs" if "build_inputs" in profile else ""),
            "profile",
        )
        if "build_inputs" in profile:
            entries = profile["build_inputs"]
            if profile["id"] != "unit" or not isinstance(entries, list):
                raise ValueError("build inputs are reserved for the unit profile")
            ids = set()
            for entry in entries:
                _validate_build_input(plan, entry)
                if entry["id"] in ids:
                    raise ValueError("duplicate build input id")
                ids.add(entry["id"])
                name = entry["output"]
                if name in outputs or name in paths:
                    raise ValueError("duplicate build output or input/output overlap")
                outputs.add(name)
        if "configure" in profile:
            configure_entry = profile["configure"]
            _seal._object(  # pylint: disable=protected-access
                configure_entry, "directory arguments inputs generated", "configure"
            )
            build = _path(configure_entry["directory"])
            _argv(configure_entry["arguments"])
            if profile["id"] == "unit" or configure_entry["arguments"][0] != "./configure":
                raise ValueError("reserved configure phase/command boundary")
            if not isinstance(configure_entry["inputs"], dict) or not configure_entry["inputs"]:
                raise ValueError("missing configure input identity")
            for name, digest in configure_entry["inputs"].items():
                _path(name)
                if (
                    not isinstance(digest, str)
                    or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                ):
                    raise ValueError("invalid configure input identity")
            if str(build / "configure") not in configure_entry["inputs"]:
                raise ValueError("configure script omitted from input identity")
            generated = configure_entry["generated"]
            if not isinstance(generated, list) or any(
                not isinstance(name, str) for name in generated
            ):
                raise ValueError("invalid generated configure inventory")
            required = {
                str(build / name)
                for name in (
                    "Makefile",
                    "objs/Makefile",
                    "objs/ngx_auto_config.h",
                    "objs/ngx_auto_headers.h",
                    "objs/autoconf.err",
                )
            }
            if not isinstance(generated, list) or not required <= set(generated):
                raise ValueError("missing generated configure headers/Makefiles")
            for name in generated:
                if (
                    not _path(name).is_relative_to(build)
                    or name in outputs
                    or name in paths
                    or name in configure_entry["inputs"]
                ):
                    raise ValueError("duplicate/overlapping configure output")
                outputs.add(name)
        if not isinstance(profile["compiles"], list) or not profile["compiles"]:
            raise ValueError("missing expected compilations")
        for entry in profile["compiles"]:
            _seal._object(  # pylint: disable=protected-access
                entry,
                "source directory arguments output kind notes counters report_sources zero_branch_allowed link_only"
                + (" report_scope" if "report_scope" in entry else "")
                + (" unit_identity" if "unit_identity" in entry else "")
                + (" inactive_identity" if "inactive_identity" in entry else ""),
                "compile",
            )
            _argv(entry["arguments"])
            if (
                entry["kind"] not in ("object", "linked")
                or type(entry["zero_branch_allowed"]) is not bool
                or not isinstance(entry["link_only"], list)
                or len(set(entry["link_only"])) != len(entry["link_only"])
                or any(
                    not isinstance(arg, str)
                    or re.fullmatch(r"-[lL].+", arg) is None
                    or arg not in entry["arguments"]
                    for arg in entry["link_only"]
                )
            ):
                raise ValueError("unsupported compilation semantics")
            source = _path(entry["source"])
            _path(entry["directory"])
            if source.suffix != ".c":
                raise ValueError("expected C compilation source")
            if not isinstance(entry["report_sources"], list) or len(
                set(entry["report_sources"])
            ) != len(entry["report_sources"]):
                raise ValueError("invalid production source inventory")
            for name in entry["report_sources"]:
                if not _path(name).is_relative_to(root / "src"):
                    raise ValueError("expected production source outside src")
            _validate_report_scope(plan, profile, entry)
            if "inactive_identity" in entry:
                _validate_inactive(plan, profile, entry)
            if (
                entry.get("report_scope", "production") == "production"
                and not entry["report_sources"]
                and "inactive_identity" not in entry
                and (
                    source.is_relative_to(root / "src")
                    or source.is_relative_to(root / "ci")
                )
            ):
                raise ValueError("missing expected production sources")
            for field in ("output", "notes", "counters"):
                name = str(_path(entry[field]))
                if name in outputs or name in paths:
                    raise ValueError("duplicate output or input/output overlap")
                outputs.add(name)
            if entry["arguments"][0] != plan["tools"]["compiler"]["path"]:
                raise ValueError("expected direct pinned compiler")
        if not isinstance(profile["links"], list) or (
            profile["id"] != "unit" and not profile["links"]
        ):
            raise ValueError("missing expected link inventory")
        for link in profile["links"]:
            _seal._object(link, "directory arguments output inputs", "link")  # pylint: disable=protected-access
            _path(link["directory"])
            _argv(link["arguments"])
            if (
                link["arguments"][0] != plan["tools"]["compiler"]["path"]
                or not isinstance(link["inputs"], list)
                or not link["inputs"]
                or len(set(link["inputs"])) != len(link["inputs"])
            ):
                raise ValueError("invalid expected link inputs")
            for name in link["inputs"]:
                _path(name)
            arguments = link["arguments"]
            if (
                any(
                    arg.startswith(
                        ("@", "-B", "-fuse-ld", "-specs", "--specs", "-Wl,@")
                    )
                    for arg in arguments
                )
                or arguments.count("-o") != 1
                or arguments[-1] == "-o"
            ):
                raise ValueError("unsupported linker selection/response vector")
            operands = {
                str((Path(link["directory"]) / arg).resolve())
                for i, arg in enumerate(arguments[1:], 1)
                if not arg.startswith("-")
                and arguments[i - 1] != "-o"
                and (
                    Path(arg).suffix in (".o", ".a", ".so")
                    or str((Path(link["directory"]) / arg).resolve()) in link["inputs"]
                )
            }
            if operands != set(link["inputs"]):
                raise ValueError("omitted explicit linker input")
            name = str(_path(link["output"]))
            if name in outputs or name in paths:
                raise ValueError("duplicate link output")
            outputs.add(name)
        if not isinstance(profile["steps"], list) or not profile["steps"]:
            raise ValueError("missing selected execution steps")
        for step in profile["steps"]:
            _seal._object(step, "id argv", "step")  # pylint: disable=protected-access
            _seal._string(step["id"], "step.id")  # pylint: disable=protected-access
            _argv(step["argv"])
            if step["id"] in CONTROL_SCRIPTS:
                expected = [
                    "python3",
                    str(root / "ci/tests/unit" / CONTROL_SCRIPTS[step["id"]]),
                ]
                if profile["id"] != "unit" or step["argv"] != expected:
                    raise ValueError(
                        "reserved auxiliary control phase/command boundary"
                    )
            if step["id"] in step_ids:
                raise ValueError("duplicate execution step")
            step_ids.add(step["id"])
        report_spec = profile["report"]
        _seal._object(report_spec, "path arguments", "report")  # pylint: disable=protected-access
        _report_arguments(report_spec["arguments"])
        name = str(_path(report_spec["path"]))
        if name in outputs or name in paths:
            raise ValueError("duplicate report path")
        outputs.add(name)
    # Resolve after collecting every declaration. Notes, reports, other profiles
    # and linked binaries are never object producers, regardless of ordering.
    for profile in profiles:
        producers = {
            entry["output"]
            for entry in profile["compiles"]
            if entry["kind"] == "object"
        } | {entry["output"] for entry in profile.get("build_inputs", [])}
        reserved = {
            str(root / "ci/tests/unit" / name)
            for name in ("layout_check.o", "ngx_rbtree.san.o")
        }
        for link in profile["links"]:
            if any(
                name not in producers and (name not in paths or name in reserved)
                for name in link["inputs"]
            ):
                raise ValueError(
                    "link input outside profile compilation/static inventory"
                )
    _seal._object(plan["merge"], "path arguments", "merge")  # pylint: disable=protected-access
    _report_arguments(plan["merge"]["arguments"])
    name = str(_path(plan["merge"]["path"]))
    if name in outputs or name in paths:
        raise ValueError("duplicate merged report path")
    outputs.add(name)
    # Validate unchanged identity/configuration using a synthetic role census;
    # this does not fabricate any materialized files or acceptance hashes.
    check = copy.deepcopy(plan["identity"])
    check.update(
        source_root=str(root),
        files=[
            {"path": role, "roles": [role], "sha256": "0" * 64}
            for role in sorted(_seal.REQUIRED)
        ],
    )
    _seal._identity(check, root, "plan.identity")  # pylint: disable=protected-access
    config = plan["identity"]["config"]
    steps = [step for profile in profiles for step in profile["steps"]]
    if config["selected_tests"] != [s["id"] for s in steps] or config[
        "test_commands"
    ] != [s["argv"] for s in steps]:
        raise ValueError("selected execution/configuration mismatch")
    return outputs


def _state(directory):
    directory = _path(str(directory))
    state = _json(directory / "state.json")
    if _key(state["plan"]) != state["plan_hash"]:
        raise ValueError("capture plan identity changed")
    return directory, state


def start(plan_path, directory):
    """Admit a predeclared plan, prove fresh paths, and install temporary shims."""
    plan = _json(plan_path)
    outputs = _validate(plan)
    root = Path(plan["source_root"])
    directory = _path(str(directory))
    if directory.exists() or any(Path(path).exists() for path in outputs):
        raise ValueError("capture/output/counter paths must be fresh and absent")
    # The capture directory (records, logs, bin, bundle, inventory, seal) is
    # the tool's own: a plan output there is absent now but would later make
    # finish() see a foreign bundle or collide with a receipt.
    if any(
        Path(path).is_relative_to(directory) or directory.is_relative_to(path)
        for path in outputs
    ):
        raise ValueError("plan output overlaps the capture tool's reserved directory")
    if directory.is_relative_to(root):
        # The capture writes must stay outside the complete source census.
        # A trailing slash asks Git about the directory, not a matching file.
        try:
            _git(root, "check-ignore", "--", directory.relative_to(root).as_posix() + "/")
        except subprocess.CalledProcessError as exc:
            if exc.returncode != 1:
                raise
            raise ValueError(
                "capture directory must be outside source_root or Git-ignored"
            ) from exc
    for profile in plan["profiles"]:
        for entry in profile.get("build_inputs", []):
            _build_input_clean(entry)
    before = _candidate(root)
    static = {
        item["path"]: item["sha256"]
        for item in plan["inputs"]
        if set(item["roles"]) & {"tracked", "untracked"}
    }
    if (
        before["head"] != plan["identity"]["candidate"]["head"]
        or before["files"] != static
    ):
        raise ValueError("candidate or complete source inventory mismatch")
    for role, field in (("binary_diff", "diff"), ("raw_index", "index")):
        items = [item for item in plan["inputs"] if role in item["roles"]]
        if len(items) != 1 or items[0]["sha256"] != before[field]:
            raise ValueError(f"{role}: candidate identity mismatch")
    merge_base = (
        _git(
            Path(plan["source_root"]),
            "merge-base",
            "HEAD",
            plan["identity"]["base"]["head"],
        )
        .decode()
        .strip()
    )
    if merge_base != plan["identity"]["candidate"]["merge_base"]:
        raise ValueError("candidate merge base mismatch")
    directory.mkdir(parents=True)
    for name in ("records", "logs", "bin", "bundle"):
        (directory / name).mkdir()
    _write(
        directory / "state.json",
        {"plan": plan, "plan_hash": _key(plan), "before": before},
    )
    versions = {}
    for name in ("compiler", "linker", "gcov", "gcovr"):
        result = _run(
            directory,
            "version-" + name,
            [plan["tools"][name]["path"], "--version"],
            root,
        )
        _successful(result, diagnostics=True)
        text = Path(result["stdout"]).read_text(encoding="utf-8").splitlines()
        if not text:
            raise ValueError("missing tool version output")
        expected = plan["identity"]["config"].get(name + "_version")
        if expected is not None and text[0].removeprefix("gcovr ") != expected:
            raise ValueError("tool version/configuration mismatch")
        versions[name] = result
    _write(directory / "records" / "versions.json", versions)
    script = str(Path(__file__).resolve())
    for name, action in (("compiler", "compiler"), ("gcovr", "report")):
        shim = directory / "bin" / name
        shim.write_text(
            "#!/bin/sh\nexec env -u OPENROUTER_API_KEY PYTHONDONTWRITEBYTECODE=1 "
            + shlex.join([sys.executable, script, action, str(directory)])
            + ' "$@"\n',
            encoding="utf-8",
        )
        shim.chmod(0o700)


def _run(directory, key, argv, cwd, overrides=None):
    """Retain complete command output and exit; large/failed output is not proof.

    An override value of None removes that variable from the child environment.
    """
    _argv(argv)
    environment = os.environ.copy()
    environment.pop("OPENROUTER_API_KEY", None)
    for name, value in (overrides or {}).items():
        if value is None:
            environment.pop(name, None)
        else:
            environment[name] = value
    stdout, stderr = (
        directory / "logs" / (key + ".out"),
        directory / "logs" / (key + ".err"),
    )
    with stdout.open("xb") as out, stderr.open("xb") as err:
        done = subprocess.run(
            ["env", "-u", "OPENROUTER_API_KEY", *argv],
            cwd=cwd,
            stdout=out,
            stderr=err,
            check=False,
            env=environment,
        )
    return {
        "argv": argv,
        "directory": str(cwd),
        "returncode": done.returncode,
        "stdout": str(stdout),
        "stderr": str(stderr),
        "stdout_sha256": _hash(stdout),
        "stderr_sha256": _hash(stderr),
        "environment": {
            name: environment.get(name)
            for name in (
                "CC",
                "COVERAGE",
                "UNIT_CFLAGS",
                "STATS_TEST_OUT",
                "CAPACITY_TEST_OUT",
                "BUILD_ROOT",
                "TESTKIT_ROOT",
                "TEST_BASE_PORT",
                "TEST_NGINX_TIMEOUT",
                "CT_NO_CCACHE",
                "GCOV",
                "GCOV_PREFIX",
                "GCOV_PREFIX_STRIP",
                "LC_ALL",
                "LANG",
                "FORCE_COLOR",
                "NO_COLOR",
            )
        },
    }


def _successful(result, diagnostics=False):
    for stream in ("stdout", "stderr"):
        if _hash(result[stream]) != result[stream + "_sha256"]:
            raise ValueError("captured command evidence bytes changed")
    if result["returncode"] != 0 or (
        diagnostics and Path(result["stderr"]).read_bytes().strip()
    ):
        raise ValueError("capture command failed or gcov diagnostics lost")


# gcovr 7.2 logs these to stderr on every successful run; the deprecation
# warning comes from the --branches flag itself, at argument-parse time.
_GCOVR_PROGRESS = (
    b"(INFO) Reading coverage data...\n",
    b"(INFO) Writing coverage report...\n",
)
_GCOVR_BRANCHES_WARNING = (
    b"(WARNING) Deprecated option --branches used, "
    b"please use '--txt-metric branch' instead.\n"
)


def _report_successful(result):
    """gcovr progress is the only tolerated report stderr, in gcovr's order.

    Every other byte, including warnings and errors gcovr still logs under
    --gcov-ignore-errors=all, stays a lost diagnostic.
    """
    _successful(result)
    allowed = [
        *([_GCOVR_BRANCHES_WARNING] if "--branches" in result["argv"] else []),
        *_GCOVR_PROGRESS,
    ]
    lines = Path(result["stderr"]).read_bytes().splitlines(keepends=True)
    if lines != [line for line in allowed if line in lines]:
        raise ValueError("capture command failed or gcov diagnostics lost")


def _report_arguments(arguments):
    """The capture pins gcov itself; a planned report cannot choose another."""
    _argv(arguments)
    if any(
        arg == "--gcov-executable" or arg.startswith("--gcov-executable=")
        for arg in arguments
    ):
        raise ValueError("planned report arguments set --gcov-executable")


def _evidence(path, result):
    return [
        {"path": str(path), "sha256": _hash(path), "roles": ["generated"]},
        *[
            {
                "path": result[stream],
                "sha256": result[stream + "_sha256"],
                "roles": ["generated"],
            }
            for stream in ("stdout", "stderr")
        ],
    ]


def _counter_presence(path):
    """None when absent; True for a regular file. Metadata only, no content read.

    Any other existing path is rejected here, before execute() marks or
    restores its times: a restore puts back atime and mtime but never ctime.
    """
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        return None
    # lstat: a symlink (even a dangling one) is rejected here instead of
    # letting execute() change the times of its target.
    if not stat.S_ISREG(mode):
        raise ValueError("unit-only counter path is not a regular file")
    return True


def _counter_snapshot(path):
    """Observe writes, including identical-byte rewrites, without clearing counts."""
    path = Path(path)
    if not path.exists():
        return None
    info = path.stat()
    return [_hash(path), info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns]


def execute(directory, identifier, argv):
    directory, state = _state(directory)
    phase = os.environ.get("CT_COVERAGE_PHASE")
    matches = [
        step
        for p in state["plan"]["profiles"]
        if p["id"] == phase
        for step in p["steps"]
        if step["id"] == identifier and step["argv"] == argv
    ]
    if len(matches) != 1:
        raise ValueError("unplanned execution step")
    overrides = None
    if identifier in CONTROL_SCRIPTS:
        expected = [
            "python3",
            str(
                Path(state["plan"]["source_root"])
                / "ci/tests/unit"
                / CONTROL_SCRIPTS[identifier]
            ),
        ]
        if phase != "unit" or argv != expected:
            raise ValueError("reserved auxiliary control phase/command boundary")
        # These existing assertions deliberately build and remove temporary
        # counterexamples. Record their execution, not their transient objects
        # as candidate profile inputs. No other step may bypass the shim.
        tool = state["plan"]["tools"]["compiler"]
        if _tool_hash(tool["path"]) != tool["sha256"]:
            raise ValueError("auxiliary control compiler identity changed")
        overrides = {"CC": tool["path"]}
    # Existence only here: any content read before the times are saved below
    # would move atime on a strictatime/relatime filesystem, and an error path
    # would then restore the capture's own read instead of the original atime.
    unit_counters = {
        entry["counters"]: _counter_presence(entry["counters"])
        for profile in state["plan"]["profiles"]
        if profile["id"] == phase
        for entry in profile["compiles"]
        if entry.get("report_scope") == "unit-only"
        and entry["unit_identity"]["test_step"] == identifier
    }
    # Unit-only counters have one designated writer step. Mark only metadata:
    # a same-byte rewrite within one filesystem clock tick must remain visible.
    # Like the capture as a whole, this assumes no concurrent unrelated writer.
    counter_times = {}
    active = directory / "step-active.json"
    _write(active, {"phase": phase, "id": identifier, "argv": argv})
    succeeded = False
    try:
        for name, before in unit_counters.items():
            if before is not None:
                info = Path(name).stat()
                counter_times[name] = (info.st_atime_ns, info.st_mtime_ns)
                os.utime(name, ns=(info.st_atime_ns, 0))
                unit_counters[name] = _counter_snapshot(name)
        result = _run(
            directory,
            _key(["step", identifier]),
            argv,
            state["plan"]["source_root"],
            overrides,
        )
        succeeded = result["returncode"] == 0
    finally:
        try:
            counter_after = {name: _counter_snapshot(name) for name in unit_counters}
        finally:
            try:
                for name, times in counter_times.items():
                    # Restore untouched/error paths without clearing counts.
                    if Path(name).exists() and (
                        not succeeded or Path(name).stat().st_mtime_ns == 0
                    ):
                        os.utime(name, ns=times)
            finally:
                active.unlink()
    if unit_counters:
        result["unit_counters"] = {
            name: [before, counter_after[name]]
            for name, before in unit_counters.items()
        }
    violated = (directory / "control-invalid.json").exists()
    if violated:
        # A control that ignored a rejected candidate action may still exit 0:
        # its retained receipt must never be accepted as a successful step.
        result["control_violation"] = True
    _write(directory / "records" / ("step-" + _key(identifier) + ".json"), result)
    for stream in ("stdout", "stderr"):
        getattr(sys, stream).write(
            Path(result[stream]).read_text(encoding="utf-8", errors="replace")
        )
    _successful(result)
    if violated:
        raise ValueError("candidate action violated auxiliary control boundary")


def _configure_entry(plan, phase):
    return next(
        (p.get("configure") for p in plan["profiles"] if p["id"] == phase), None
    )


def _configure_inputs(entry):
    if {name: _hash(name) for name in entry["inputs"]} != entry["inputs"]:
        raise ValueError("configure input identity changed")


def _configured(directory, plan, phase):
    """A successful, unchanged configure is a prerequisite for candidate work."""
    if (directory / "configure-active.json").exists():
        invalid = directory / "configure-invalid.json"
        if not invalid.exists():
            _write(invalid, {"phase": phase, "action": "candidate"})
        raise ValueError("candidate action inside configure boundary")
    active_step = directory / "step-active.json"
    if active_step.exists() and _json(active_step)["id"] in CONTROL_SCRIPTS:
        invalid = directory / "control-invalid.json"
        if not invalid.exists():
            _write(invalid, {"phase": phase, "action": "candidate"})
        raise ValueError("candidate action inside auxiliary control boundary")
    entry = _configure_entry(plan, phase)
    if entry is None:
        return []
    path = directory / "records" / ("configure-" + _key([phase, entry]) + ".json")
    record = _json(path)
    if record["entry"] != entry:
        raise ValueError("configure receipt identity changed")
    _successful(record["result"])
    if (
        record["result"]["argv"] != entry["arguments"]
        or record["result"]["directory"] != entry["directory"]
    ):
        raise ValueError("configure command/result identity changed")
    if (directory / "configure-invalid.json").exists():
        raise ValueError("candidate action violated configure boundary")
    _configure_inputs(entry)
    if record["generated"] != {name: _hash(name) for name in entry["generated"]}:
        raise ValueError("generated configure identity changed")
    artifacts = _evidence(path, record["result"])
    artifacts.extend(
        {"path": name, "sha256": digest, "roles": ["generated"]}
        for name, digest in record["generated"].items()
    )
    artifacts.extend(
        {"path": name, "sha256": digest, "roles": ["dependency"]}
        for name, digest in entry["inputs"].items()
    )
    for receipt in record["probes"]:
        probe = _json(receipt)
        # A nonzero feature-probe result is expected; all bytes are retained.
        result = dict(probe["result"], returncode=0)
        _successful(result)
        artifacts.extend(_evidence(receipt, result))
        if probe["source"] is not None:
            artifacts.append(probe["source"])
        artifacts.extend(probe["outputs"])
    if not record["probes"]:
        raise ValueError("configure lacks recorded compiler probes")
    return artifacts


def configure(directory, argv):
    """Run the one predeclared configure recipe, then close its probe boundary.

    States: absent -> active -> recorded success or terminal failure. Only the
    exact admitted build step may open it, once. The same compiler shim records
    mutable autotests via the pinned real driver; it rejects candidate vectors.
    Closing the boundary restores strict compile/link/report admission. Failed
    configure and stale generated bytes never authorize candidate execution.
    """
    directory, state = _state(directory)
    plan = state["plan"]
    phase = os.environ.get("CT_COVERAGE_PHASE")
    entry = _configure_entry(plan, phase)
    step = _json(directory / "step-active.json")
    build_steps = [
        s
        for p in plan["profiles"]
        if p["id"] == phase
        for s in p["steps"]
        if s["id"] == str(phase) + "-build" and s["argv"] == step["argv"]
    ]
    if (
        entry is None
        or entry["arguments"] != argv
        or entry["directory"] != str(Path.cwd())
        or phase not in ("runtime", "testkit")
        or step["phase"] != phase
        or step["id"] != phase + "-build"
        or len(build_steps) != 1
    ):
        raise ValueError("unplanned configure phase/command boundary")
    expected_cc = "--with-cc=" + str(directory / "bin/compiler")
    if [arg for arg in argv if arg.startswith("--with-cc=")] != [expected_cc]:
        raise ValueError("configure must retain the candidate compiler shim")
    _configure_inputs(entry)
    tool = plan["tools"]["compiler"]
    if _tool_hash(tool["path"]) != tool["sha256"]:
        raise ValueError("configure compiler identity changed")
    key = _key([phase, entry])
    path = directory / "records" / ("configure-" + key + ".json")
    path.with_suffix(".lock").touch(exist_ok=False)
    if any(Path(name).exists() for name in entry["generated"]):
        raise ValueError("reused generated configure output")
    active = directory / "configure-active.json"
    _write(active, {"phase": phase, "key": key, "entry": entry})
    probes = directory / "records" / ("probes-" + key)
    probes.mkdir()
    try:
        result = _run(directory, "configure-" + key, argv, entry["directory"])
    finally:
        active.unlink()
    record = {
        "entry": entry,
        "result": result,
        "probes": [str(p) for p in sorted(probes.glob("*.json"))],
        "generated": {},
    }
    # Keep failure output even though it cannot admit any subsequent work.
    if result["returncode"] == 0:
        _configure_inputs(entry)
        record["generated"] = {name: _hash(name) for name in entry["generated"]}
    _write(path, record)
    for stream in ("stdout", "stderr"):
        getattr(sys, stream).write(
            Path(result[stream]).read_text(encoding="utf-8", errors="replace")
        )
    _successful(result)
    _configured(directory, plan, phase)


def _configure_probe(directory, plan, phase, argv):
    active = _json(directory / "configure-active.json")
    entry = _configure_entry(plan, phase)
    if (
        active["phase"] != phase
        or active["entry"] != entry
        or entry is None
        or str(Path.cwd()) != entry["directory"]
    ):
        raise ValueError("unplanned configure compiler boundary")
    arguments = argv[1:]
    source = Path(entry["directory"]) / "objs/autotest.c"
    output = source.with_suffix("")
    snapshot = None
    if arguments not in (["--version"], ["-v"], ["-V"]):
        sources = [
            str((Path.cwd() / arg).resolve()) for arg in arguments if arg.endswith(".c")
        ]
        if (
            sources != [str(source)]
            or arguments.count("-o") != 1
            or arguments[-1] == "-o"
            or str((Path.cwd() / arguments[arguments.index("-o") + 1]).resolve())
            != str(output)
            or any(
                arg in ("-c", "-E", "-S", "-shared", "-r", "-fsyntax-only")
                or arg.startswith(
                    ("@", "-B", "-specs", "--specs", "-Wl,@", "-include", "-imacros")
                )
                or Path(arg).suffix in (".o", ".a", ".so")
                for arg in arguments
            )
        ):
            raise ValueError(
                "candidate or unsupported compiler call inside configure boundary"
            )
        _hash(source)
        snapshot = source.read_bytes()
    probes = directory / "records" / ("probes-" + active["key"])
    number = len(list(probes.glob("*.json")))
    name = f"probe-{number:06d}"
    receipt = probes / (name + ".json")
    receipt.with_suffix(".lock").touch(exist_ok=False)
    saved_source = None
    if snapshot is not None:
        saved = probes / (name + ".c")
        with saved.open("xb") as stream:
            stream.write(snapshot)
        saved_source = {
            "path": str(saved),
            "sha256": _hash(saved),
            "roles": ["generated"],
        }
    result = _run(directory, active["key"] + "-" + name, argv, entry["directory"])
    outputs = []
    if snapshot is not None:
        for suffix in ("", ".gcno"):
            path = Path(str(output) + suffix)
            if path.exists():
                _hash(path)
                saved = probes / (name + suffix + ".output")
                with saved.open("xb") as stream:
                    stream.write(path.read_bytes())
                outputs.append(
                    {"path": str(saved), "sha256": _hash(saved), "roles": ["generated"]}
                )
    _write(receipt, {"result": result, "source": saved_source, "outputs": outputs})
    for stream in ("stdout", "stderr"):
        getattr(sys, stream).write(
            Path(result[stream]).read_text(encoding="utf-8", errors="replace")
        )
    return result["returncode"]


def _dependencies(plan, entry):
    tool = plan["tools"]["dependency_extractor"]
    if _tool_hash(tool["path"]) != tool["sha256"]:
        raise ValueError("dependency extractor identity changed")
    spec = importlib.util.spec_from_file_location(
        "coverage_native_dependencies", tool["path"]
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    arguments = [arg for arg in entry["arguments"] if arg not in entry["link_only"]]
    return module.dependencies(
        {
            "arguments": arguments,
            "directory": entry["directory"],
            "file": entry["source"],
            "platform": plan["platform"],
        }
    )


def _build_input_clean(entry):
    output = Path(entry["output"])
    if any(
        path.exists()
        for suffix in (".gcno", ".gcda")
        for path in (output.with_suffix(suffix), Path(str(output) + suffix))
    ):
        raise ValueError("noncoverage build input has unexpected notes/counters")


def _build_input_dependencies(directory, plan, entry):
    dependencies = _dependencies(plan, entry)
    if not dependencies[0] or entry["source"] not in dependencies[0]:
        raise ValueError("build input source omitted from dependency identity")
    for path, digest in dependencies[0].items():
        if _hash(path) != digest:
            raise ValueError("build input dependency bytes changed")
    # The unit phase may consume headers generated by a runtime configure.
    # Their original configure receipt must still hold, too.
    for profile in plan["profiles"]:
        if set(profile.get("configure", {}).get("generated", [])) & set(
            dependencies[0]
        ):
            _configured(directory, plan, profile["id"])
    return dependencies


def _build_input_record(directory, plan, entry):
    """Recheck a completed producer; no receipt alone can invent a completion."""
    key = _key(["unit", entry])
    path = directory / "records" / ("build-input-" + key + ".json")
    record = _json(path)
    lock = path.with_suffix(".lock")
    if (
        lock.read_text(encoding="utf-8") != _key(record)
        or record["entry"] != entry
        or record["phase"] != "unit"
        or record["result"]["argv"] != entry["arguments"]
        or record["result"]["directory"] != entry["directory"]
        or any(
            record["result"][stream]
            != str(directory / "logs" / ("build-input-" + key + suffix))
            for stream, suffix in (("stdout", ".out"), ("stderr", ".err"))
        )
        or record["output"] != _hash(entry["output"])
        or Path(entry["output"]).stat().st_size == 0
    ):
        raise ValueError("build input producer/output identity mismatch")
    _successful(record["result"])
    _build_input_clean(entry)
    if record["dependencies"] != list(
        _build_input_dependencies(directory, plan, entry)
    ):
        raise ValueError("build input dependency identity mismatch")
    return path, record


def _link_build_inputs(directory, plan, profile, link):
    bound = {}
    for entry in profile.get("build_inputs", []):
        if entry["output"] in link["inputs"]:
            path, _record = _build_input_record(directory, plan, entry)
            bound[entry["output"]] = {
                "id": entry["id"],
                "key": _key([profile["id"], entry]),
                "sha256": _hash(path),
            }
    return bound


def _build_input_compile(directory, plan, entry, argv):
    # A declaration starts absent. The exclusive lock makes failure terminal;
    # only this invocation publishes a receipt and its completion hash together.
    # A crash between those writes leaves a poisoned lock, never reusable proof.
    key = _key(["unit", entry])
    path = directory / "records" / ("build-input-" + key + ".json")
    lock = path.with_suffix(".lock")
    _write(lock, {"state": "started"})
    if Path(entry["output"]).exists():
        raise ValueError("reused build input object")
    _build_input_clean(entry)
    before = _build_input_dependencies(directory, plan, entry)
    coverage = {
        str(p): _hash(p)
        for p in Path(entry["directory"]).rglob("*")
        if p.suffix in (".gcno", ".gcda")
    }
    result = _run(directory, "build-input-" + key, argv, entry["directory"])
    _successful(result)
    after = _build_input_dependencies(directory, plan, entry)
    if before != after:
        raise ValueError("build input dependency identity mismatch")
    _build_input_clean(entry)
    if coverage != {
        str(p): _hash(p)
        for p in Path(entry["directory"]).rglob("*")
        if p.suffix in (".gcno", ".gcda")
    }:
        raise ValueError("noncoverage build input changed notes/counters")
    output = _hash(entry["output"])
    if Path(entry["output"]).stat().st_size == 0:
        raise ValueError("empty build input object")
    record = {
        "entry": entry,
        "phase": "unit",
        "result": result,
        "dependencies": before,
        "output": output,
    }
    _write(path, record)
    lock.write_text(_key(record), encoding="utf-8")
    return 0


def compiler(directory, arguments):
    directory, state = _state(directory)
    plan = state["plan"]
    argv = [plan["tools"]["compiler"]["path"], *arguments]
    phase = os.environ.get("CT_COVERAGE_PHASE")
    if (
        _tool_hash(plan["tools"]["compiler"]["path"])
        != plan["tools"]["compiler"]["sha256"]
    ):
        raise ValueError("compiler identity changed")
    if (directory / "configure-active.json").exists():
        try:
            return _configure_probe(directory, plan, phase, argv)
        except (OSError, ValueError, KeyError, IndexError):
            invalid = directory / "configure-invalid.json"
            if not invalid.exists():
                _write(invalid, {"phase": phase, "argv": argv})
            raise
    # Version queries made by the builder before configure remain harmless.
    if arguments not in (["--version"], ["-v"], ["-V"]):
        _configured(directory, plan, phase)
    build_inputs = [
        entry for p in plan["profiles"] for entry in p.get("build_inputs", [])
    ]
    matches = [
        entry
        for entry in build_inputs
        if phase == "unit"
        and entry["arguments"] == argv
        and entry["directory"] == str(Path.cwd())
    ]
    if matches:
        (entry,) = matches
        return _build_input_compile(directory, plan, entry, argv)
    links = [
        link
        for p in plan["profiles"]
        if p["id"] == phase
        for link in p["links"]
        if link["arguments"] == argv and link["directory"] == str(Path.cwd())
    ]
    if links:
        (link,) = links
        if (
            argv.count("-o") != 1
            or str((Path.cwd() / argv[argv.index("-o") + 1]).resolve())
            != link["output"]
            or ("--coverage" not in argv and "-fprofile-arcs" not in argv)
        ):
            raise ValueError("invalid expected instrumented link")
        key = _key([phase, link])
        (directory / "records" / ("link-" + key + ".lock")).touch(exist_ok=False)
        if Path(link["output"]).exists():
            raise ValueError("reused linked binary")
        (profile,) = [p for p in plan["profiles"] if p["id"] == phase]
        build_inputs = _link_build_inputs(directory, plan, profile, link)
        before = {path: _hash(path) for path in link["inputs"]}
        if any(os.environ.get(name) for name in ("COMPILER_PATH", "GCC_EXEC_PREFIX")):
            raise ValueError("unsupported implicit linker selection environment")
        probe = _run(
            directory,
            "linker-" + key,
            [argv[0], "-print-prog-name=ld"],
            link["directory"],
        )
        _successful(probe, diagnostics=True)
        selected = Path(probe["stdout"]).read_text(encoding="utf-8").strip()
        resolved = shutil.which(selected)
        linker = plan["tools"]["linker"]
        if (
            resolved is None
            or Path(resolved).resolve() != Path(linker["path"]).resolve()
            or _tool_hash(linker["path"]) != linker["sha256"]
        ):
            raise ValueError("configured linker identity mismatch")
        if before != {
            path: _hash(path) for path in link["inputs"]
        } or build_inputs != _link_build_inputs(directory, plan, profile, link):
            raise ValueError("link inputs changed before execution")
        result = _run(directory, "link-" + key, argv, link["directory"])
        _successful(result)
        if build_inputs != _link_build_inputs(directory, plan, profile, link):
            raise ValueError("link build input producer identity changed")
        if before != {path: _hash(path) for path in link["inputs"]}:
            raise ValueError("link inputs changed during execution")
        _write(
            directory / "records" / ("link-" + key + ".json"),
            {
                "entry": link,
                "result": result,
                "linker": probe,
                "inputs": before,
                "build_inputs": build_inputs,
                "output": _hash(link["output"]),
            },
        )
        return 0
    reserved = {entry["output"] for entry in build_inputs}
    if build_inputs and (
        any(arg.startswith("@") for arg in arguments)
        or any(
            str((Path.cwd() / arg.removeprefix("-o")).resolve()) in reserved
            for arg in arguments
        )
    ):
        raise ValueError("unplanned build input phase/cwd/argv")
    entries = [
        entry
        for p in plan["profiles"]
        if p["id"] == phase
        for entry in p["compiles"]
        if entry["arguments"] == argv and entry["directory"] == str(Path.cwd())
    ]
    if not entries:
        # Noncoverage controls still use the real driver.
        # A missing expected instrumented compile cannot be satisfied by them.
        if (
            "--coverage" in argv
            or "-fprofile-arcs" in argv
            or "-ftest-coverage" in argv
        ):
            raise ValueError("unplanned instrumented compilation")
        return subprocess.run(
            ["env", "-u", "OPENROUTER_API_KEY", *argv], check=False
        ).returncode
    (entry,) = entries
    if "--coverage" not in argv and not {"-fprofile-arcs", "-ftest-coverage"} <= set(
        argv
    ):
        raise ValueError("expected compilation missing instrumentation")
    if (
        ("-c" in argv) != (entry["kind"] == "object")
        or argv.count("-o") != 1
        or str((Path.cwd() / argv[argv.index("-o") + 1]).resolve()) != entry["output"]
        or [str((Path.cwd() / arg).resolve()) for arg in argv[1:] if arg.endswith(".c")]
        != [entry["source"]]
    ):
        raise ValueError("unsupported compile/output association")
    key = _key([phase, entry])
    (directory / "records" / ("compile-" + key + ".lock")).touch(exist_ok=False)
    if any(Path(entry[field]).exists() for field in ("output", "notes", "counters")):
        raise ValueError("reused object, notes or counters")
    before = _dependencies(plan, entry)
    inactive = None
    if "inactive_identity" in entry:
        if before[0] != entry["inactive_identity"]["dependencies"]:
            raise ValueError("inactive independently declared dependency mismatch")
        inactive = _inactive_inputs(directory, plan, phase, entry, key)
    result = _run(directory, "compile-" + key, argv, entry["directory"])
    _successful(result)
    after = _dependencies(plan, entry)
    if before != after or not before[0] or entry["source"] not in before[0]:
        raise ValueError("compiler dependency identity mismatch")
    if Path(entry["counters"]).exists():
        raise ValueError("counters existed before selected tests")
    for path, digest in before[0].items():
        if _hash(path) != digest:
            raise ValueError("dependency bytes changed during compilation")
    if (
        entry.get("report_scope", "production") == "unit-only"
        and not Path(entry["notes"]).stat().st_size
    ):
        raise ValueError("unit-only compilation lacks nonempty notes")
    if inactive is not None:
        _inactive_verify(directory, plan, phase, entry, inactive)
    _write(
        directory / "records" / ("compile-" + key + ".json"),
        {
            "entry": entry,
            "phase": phase,
            "result": result,
            "dependencies": before,
            "output": _hash(entry["output"]),
            "notes": _hash(entry["notes"]),
            **({"inactive": inactive} if inactive is not None else {}),
        },
    )
    return 0


def _gcov_environment(path):
    """Bind the pinned gcov for gcovr, which honours $GCOV when
    --gcov-executable is absent and shlex-splits it as a command line.

    gcovr 7.2 logs through colorlog, which colours even a redirected stderr
    whenever FORCE_COLOR is present (it outranks NO_COLOR); those ANSI bytes
    would fail the exact progress-line check in _report_successful().
    """
    return {"GCOV": shlex.quote(path), "FORCE_COLOR": None, "NO_COLOR": "1"}


def _gcov_option(path):
    """A gcovr.cfg under --root outranks $GCOV; only the command line beats
    it, and argparse keeps the last value, so this goes after the plan's."""
    return ["--gcov-executable", shlex.quote(path)]


GCOVR_CONFIG_FILES = ("gcovr.cfg", "gcovr.toml")


def _reject_gcovr_config(root):
    """A repo-supplied gcovr config could add filters or excludes that change
    the captured coverage; --gcov-executable is pinned on the command line, the
    rest of a config is not, so refuse one under the source root. pyproject.toml
    is only refused when its parsed tool.gcovr table exists (a general project
    file) or when it cannot be parsed (fail closed).
    """
    root = Path(root)
    for name in GCOVR_CONFIG_FILES:
        if (root / name).exists() or (root / name).is_symlink():
            raise ValueError("source-root gcovr configuration is not allowed")
    pyproject = root / "pyproject.toml"
    if pyproject.exists() or pyproject.is_symlink():
        # Parsed, so an escaped key such as [tool."gco\u0076r"] is seen as the
        # decoded tool.gcovr table. Unreadable or malformed TOML fails closed.
        try:
            document = tomllib.loads(pyproject.read_bytes().decode("utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
            raise ValueError("source-root gcovr configuration is not allowed") from error
        tool = document.get("tool")
        if isinstance(tool, dict) and "gcovr" in tool:
            raise ValueError("source-root gcovr configuration is not allowed")


def report(directory, arguments):
    directory, state = _state(directory)
    plan = state["plan"]
    phase = os.environ.get("CT_COVERAGE_PHASE")
    _configured(directory, plan, phase)
    matches = [p["report"] for p in plan["profiles"] if p["id"] == phase]
    expected = plan["merge"] if phase == "merge" else (matches[0] if matches else None)
    if expected is None or arguments != expected["arguments"]:
        raise ValueError("unplanned report invocation")
    tool = plan["tools"]["gcovr"]
    gcov = plan["tools"]["gcov"]
    if (
        _tool_hash(tool["path"]) != tool["sha256"]
        or _tool_hash(gcov["path"]) != gcov["sha256"]
        or Path(expected["path"]).exists()
    ):
        raise ValueError("report tool changed or stale report reused")
    _reject_gcovr_config(plan["source_root"])
    if phase == "merge":
        inputs = [
            arguments[i + 1]
            for i, arg in enumerate(arguments[:-1])
            if arg == "--add-tracefile"
        ]
        if len(inputs) != len(PROFILES) or set(inputs) != {
            p["report"]["path"] for p in plan["profiles"]
        }:
            raise ValueError("incomplete merge inputs")
        for profile in PROFILES:
            _json(directory / "records" / (profile + ".json"))
    result = _run(
        directory,
        "report-" + str(phase),
        [tool["path"], *arguments, *_gcov_option(gcov["path"])],
        plan["source_root"],
        _gcov_environment(gcov["path"]),
    )
    # Replay the retained streams before validation, as execute() does, so
    # the gcovr summary and any diagnostic or threshold message stay visible.
    for stream in ("stdout", "stderr"):
        getattr(sys, stream).write(
            Path(result[stream]).read_text(encoding="utf-8", errors="replace")
        )
    _report_successful(result)
    _write(
        directory / "records" / ("report-" + str(phase) + ".json"),
        {"result": result, "sha256": _hash(expected["path"])},
    )


def _records(document, root, expected, owner_root=None):
    if not isinstance(document, dict) or not isinstance(document.get("files"), list):
        raise ValueError("empty or malformed coverage report")  # noqa: TRY004 - unavailable contract
    records = {}
    for source in document["files"]:
        path = str(_path(str(Path(root) / source["file"])))
        if path not in expected:
            if Path(path).is_relative_to(Path(owner_root or root) / "src"):
                raise ValueError("unplanned production report source")
            continue
        if path in records or not isinstance(source.get("functions"), list):
            raise ValueError("duplicate or malformed production report")
        lines = source.get("lines")
        if not isinstance(lines, list) or not lines or not source["functions"]:
            raise ValueError("missing executable production instrumentation")
        branches = {}
        parts = {}
        groups = set()
        for line in lines:
            if (
                type(line.get("line_number")) is not int
                or line["line_number"] < 1
                or type(line.get("count")) is not int
                or line["count"] < 0
                or not isinstance(line.get("branches"), list)
            ):
                raise ValueError("malformed executable coverage record")
            number = line["line_number"]
            # GCC groups per function: two functions starting on one physical
            # line yield one record each. A repeat inside the same function
            # group (or any repeat without a producer function) stays a
            # duplicate.
            group = (number, line.get("function_name"))
            if (
                group in groups
                or (number, None) in groups
                or (number in branches and not isinstance(group[1], str))
            ):
                raise ValueError("duplicate executable line")
            groups.add(group)
            values = [b.get("count") for b in line["branches"]]
            if any(type(value) is not int or value < 0 for value in values):
                raise ValueError("invalid emitted branch counters")
            if number in branches:
                # Reaching here means another, differently named function on
                # this line (a repeat in one function raised above). Keep each
                # function's branch list separate, ordered by function name so
                # the result does not depend on gcovr's emit order. Equal
                # lengths do not prove equal topology (unrelated functions can
                # share a count), and a positional sum would let one
                # function's covered branches hide another's uncovered ones.
                parts[number].append((group[1], values))
                merged = [
                    value
                    for _name, item in sorted(parts[number], key=lambda p: p[0])
                    for value in item
                ]
                branches[number] = (branches[number][0] + line["count"], merged)
                continue
            parts[number] = [(group[1], values)]
            branches[number] = (line["count"], values)
        records[path] = branches
    if set(records) != set(expected):
        raise ValueError("expected production report completeness mismatch")
    return records


def _unit_counter_witness(step_result, entry):
    """Require the designated step to be the counter's last writer."""
    witnesses = step_result.get("unit_counters", {})
    witness = witnesses.get(entry["counters"]) if isinstance(witnesses, dict) else None
    if (
        not isinstance(witness, list)
        or len(witness) != 2
        or witness[0] == witness[1]
        or not isinstance(witness[1], list)
        or len(witness[1]) != 5
        # Full snapshot: a later identical-byte rewrite or copy changes
        # inode/mtime/ctime and must not pass as the designated write.
        or witness[1] != _counter_snapshot(entry["counters"])
    ):
        raise ValueError("unit-only counter lacks designated selected test update")


def _recheck_unit_witnesses(witnesses):
    """Hold the last-writer evidence across the copy that the seal describes.

    A counter replaced by identical bytes after finish() first checked it
    passes every digest check during materialization; only its witness
    (inode and times) shows the sealed copy may come from another writer.
    """
    for step_result, entry in witnesses:
        _unit_counter_witness(step_result, entry)


def checkpoint(directory, phase):
    directory, state = _state(directory)
    plan = state["plan"]
    profiles = [p for p in plan["profiles"] if p["id"] == phase]
    if len(profiles) != 1:
        raise ValueError("invalid capture phase")
    (profile,) = profiles
    expected_records = {}
    step_results = {}
    artifacts = _configured(directory, plan, phase)
    if (directory / "control-invalid.json").exists():
        raise ValueError("candidate action violated auxiliary control boundary")
    for step in profile["steps"]:
        path = directory / "records" / ("step-" + _key(step["id"]) + ".json")
        result = _json(path)
        if result["argv"] != step["argv"]:
            raise ValueError("selected test result mismatch")
        if result.get("control_violation"):
            raise ValueError("candidate action violated auxiliary control boundary")
        _successful(result)
        step_results[step["id"]] = result
        artifacts.extend(_evidence(path, result))
    for entry in profile.get("build_inputs", []):
        path, record = _build_input_record(directory, plan, entry)
        artifacts.extend(_evidence(path, record["result"]))
        artifacts.append(
            {
                "path": str(path.with_suffix(".lock")),
                "sha256": _hash(path.with_suffix(".lock")),
                "roles": ["generated"],
            }
        )
        artifacts.append(
            {
                "path": entry["output"],
                "sha256": record["output"],
                "roles": ["generated"],
            }
        )
        artifacts.extend(
            {"path": name, "sha256": digest, "roles": ["dependency"]}
            for name, digest in record["dependencies"][0].items()
        )
    for link in profile["links"]:
        path = directory / "records" / ("link-" + _key([phase, link]) + ".json")
        record = _json(path)
        _successful(record["result"])
        _successful(record["linker"], diagnostics=True)
        if (
            record["entry"] != link
            or record.get("build_inputs", {})
            != _link_build_inputs(directory, plan, profile, link)
            or record["output"] != _hash(link["output"])
            or record["inputs"] != {p: _hash(p) for p in link["inputs"]}
        ):
            raise ValueError("linked binary/input identity mismatch")
        artifacts.extend(_evidence(path, record["result"]))
        artifacts.extend(_evidence(path, record["linker"]))
        artifacts.append(
            {"path": link["output"], "sha256": record["output"], "roles": ["module"]}
        )
    for entry in profile["compiles"]:
        key = _key([phase, entry])
        path = directory / "records" / ("compile-" + key + ".json")
        record = _json(path)
        if (
            record["entry"] != entry
            or record["phase"] != phase
            or record["output"] != _hash(entry["output"])
            or record["notes"] != _hash(entry["notes"])
            or (
                "inactive_identity" in entry
                and (
                    record["result"]["argv"] != entry["arguments"]
                    or record["result"]["directory"] != entry["directory"]
                )
            )
        ):
            raise ValueError("expected compiled object identity mismatch")
        if entry["source"] not in record["dependencies"][0]:
            raise ValueError("compiled source omitted from dependency identity")
        _successful(record["result"])
        artifacts.extend(_evidence(path, record["result"]))
        for path, digest in record["dependencies"][0].items():
            if _hash(path) != digest:
                raise ValueError("compiled source dependency changed")
            artifacts.append({"path": path, "sha256": digest, "roles": ["dependency"]})
        inactive_version = None
        if "inactive_identity" in entry:
            if record["dependencies"][0] != entry["inactive_identity"]["dependencies"]:
                raise ValueError("inactive independently declared dependency mismatch")
            inactive_version = _inactive_verify(
                directory, plan, phase, entry, record["inactive"]
            )
            for field in ("macros", "preprocessed"):
                artifacts.extend(_evidence(
                    directory / "records" / ("compile-" + key + ".json"),
                    record["inactive"][field],
                ))
        for field, role in (
            ("output", "module"),
            ("notes", "gcno"),
            ("counters", "gcda"),
        ):
            if field == "counters" and inactive_version is not None:
                continue
            if (
                entry.get("report_scope", "production") == "unit-only"
                and field in ("notes", "counters")
                and not Path(entry[field]).stat().st_size
            ):
                raise ValueError("unit-only checkpoint lacks nonempty notes/counters")
            artifacts.append(
                {"path": entry[field], "sha256": _hash(entry[field]), "roles": [role]}
            )
        if entry.get("report_scope") == "unit-only":
            _unit_counter_witness(
                step_results[entry["unit_identity"]["test_step"]], entry
            )
        gcov = plan["tools"]["gcov"]
        if _tool_hash(gcov["path"]) != gcov["sha256"]:
            raise ValueError("gcov identity changed")
        # gcov --stdout JSON avoids filename collisions and leaves no producer
        # output in a source/build directory. Its raw evidence is retained.
        # _run() never overwrites logs: a retry after an incomplete checkpoint
        # gets a fresh key and the earlier attempt's evidence stays retained.
        log_key = "gcov-" + key
        attempt = 0
        while any(
            (directory / "logs" / (log_key + suffix)).exists()
            for suffix in (".out", ".err")
        ):
            attempt += 1
            log_key = "gcov-" + key + "-retry" + str(attempt)
        result = _run(
            directory,
            log_key,
            [
                gcov["path"],
                "--json-format",
                "--stdout",
                "--branch-counts",
                "--branch-probabilities",
                entry["counters"],
            ],
            entry["directory"],
            # The inactive-object check compares gcov's exact English text.
            {"LC_ALL": "C"},
        )
        if inactive_version is None:
            _successful(result, diagnostics=True)
        else:
            _inactive_gcov(result, entry, inactive_version)
        artifacts.extend(
            [
                {
                    "path": result[stream],
                    "sha256": result[stream + "_sha256"],
                    "roles": ["generated"],
                }
                for stream in ("stdout", "stderr")
            ]
        )
        if inactive_version is not None:
            continue
        if entry.get("report_scope", "production") == "unit-only":
            _unit_records(_json(result["stdout"]), plan["source_root"], entry)
            continue
        direct = _records(
            _json(result["stdout"]),
            entry["directory"],
            entry["report_sources"],
            plan["source_root"],
        )
        if (
            entry["report_sources"]
            and not any(v[1] for r in direct.values() for v in r.values())
            and (
                not entry["zero_branch_allowed"]
                or not any(v[0] > 0 for r in direct.values() for v in r.values())
            )
        ):
            raise ValueError(
                "zero branches lack explicit executed production justification"
            )
        for path, lines in direct.items():
            target = expected_records.setdefault(path, {})
            for number, (count, branches) in lines.items():
                if number in target:
                    old_count, old_branches = target[number]
                    if len(old_branches) != len(branches):
                        raise ValueError("incompatible emitted branch topology")
                    count += old_count
                    branches = [
                        a + b for a, b in zip(branches, old_branches, strict=True)
                    ]
                target[number] = (count, branches)
    report_receipt = directory / "records" / ("report-" + phase + ".json")
    report_record = _json(report_receipt)
    _report_successful(report_record["result"])
    artifacts.extend(_evidence(report_receipt, report_record["result"]))
    report_path = profile["report"]["path"]
    if report_record["sha256"] != _hash(report_path):
        raise ValueError("stale or mismatched profile report bytes")
    document = _json(report_path)
    if document.get("gcovr/format_version") != "0.6":
        raise ValueError("unsupported gcovr report version")
    if _records(document, plan["source_root"], expected_records) != expected_records:
        raise ValueError("gcov error loss or profile branch/count mismatch")
    artifacts.append(
        {"path": report_path, "sha256": _hash(report_path), "roles": ["combined_input"]}
    )
    _write(
        directory / "records" / (phase + ".json"),
        {"artifacts": artifacts, "records": expected_records},
    )


def finish(directory):
    """Freeze captured bytes; this is not independent acceptance of its own seal."""
    directory, state = _state(directory)
    plan = state["plan"]
    if _candidate(Path(plan["source_root"])) != state["before"]:
        raise ValueError("candidate source/index identity changed during capture")
    artifacts = list(plan["inputs"])
    version_path = directory / "records" / "versions.json"
    for result in _json(version_path).values():
        _successful(result, diagnostics=True)
        artifacts.extend(_evidence(version_path, result))
    merged = {}
    unit_witnesses = []
    for phase, expected_profile in zip(PROFILES, plan["profiles"], strict=True):
        _configured(directory, plan, phase)
        for entry in expected_profile["compiles"]:
            if "inactive_identity" in entry:
                record = _json(directory / "records" / ("compile-" + _key([phase, entry]) + ".json"))
                _inactive_verify(directory, plan, phase, entry, record["inactive"])
            if entry.get("report_scope") == "unit-only":
                # Bytes alone are rechecked at materialization; the checkpoint's
                # last-writer evidence must still hold when the bundle is sealed.
                step = entry["unit_identity"]["test_step"]
                result = _json(directory / "records" / ("step-" + _key(step) + ".json"))
                _unit_counter_witness(result, entry)
                unit_witnesses.append((result, entry))
        profile = _json(directory / "records" / (phase + ".json"))
        artifacts.extend(profile["artifacts"])
        for path, lines in profile["records"].items():
            target = merged.setdefault(path, {})
            for number, (count, branches) in lines.items():
                old_count, old_branches = target.get(number, (0, [0] * len(branches)))
                if len(branches) != len(old_branches):
                    raise ValueError("incompatible merged branch topology")
                target[number] = (
                    old_count + count,
                    [a + b for a, b in zip(branches, old_branches, strict=True)],
                )
    report_path = plan["merge"]["path"]
    report_record = _json(directory / "records" / "report-merge.json")
    _report_successful(report_record["result"])
    artifacts.extend(
        _evidence(directory / "records" / "report-merge.json", report_record["result"])
    )
    if report_record["sha256"] != _hash(report_path):
        raise ValueError("stale merged report bytes")
    # JSON receipt keys are strings; normalize the independently parsed report
    # through JSON too before comparing its line-number keys.
    observed = _records(_json(report_path), plan["source_root"], merged)
    if json.loads(json.dumps(observed)) != json.loads(json.dumps(merged)):
        raise ValueError("incomplete merged report")
    artifacts.append(
        {
            "path": report_path,
            "sha256": _hash(report_path),
            "roles": ["candidate_report"],
        }
    )
    for tool in plan["tools"].values():
        artifacts.append(
            {
                "path": str(Path(tool["path"]).resolve(strict=True)),
                "sha256": tool["sha256"],
                "roles": ["dependency"],
            }
        )
    records = sorted((directory / "records").glob("*.json"))
    receipt = {
        "schema_version": 1,
        "plan": plan,
        "before": state["before"],
        "records": {p.name: _json(p) for p in records},
        "acceptance": "independent expected identity and native admission required",
        "seal_status": (
            "sealed-unqualified-base-report"
            if any("base_report" in item["roles"] for item in plan["inputs"])
            else "pending-required-base-report"
        ),
        "baseline_comparability": "unqualified",
        "baseline_obligation": (
            "Comparable baseline and final coverage qualification remain separate and OPEN."
        ),
    }
    bundle = directory / "bundle"
    inventory_path = directory / "producer-inventory.json"
    seal_path = directory / "seal.json"
    pending = receipt["seal_status"] == "pending-required-base-report"
    # Inventory and seal are published atomically after the bundle, so a
    # complete capture is bundle + inventory (+ seal unless pending).
    if inventory_path.exists() and (pending or seal_path.exists()):
        raise ValueError("capture already finished; its bundle is never replaced")
    published = any(bundle.iterdir())
    if seal_path.exists() or (inventory_path.exists() and not published):
        raise ValueError("inconsistent capture finalization state")
    if published:
        # An earlier finish() published the bundle and stopped before its
        # inventory/seal: resume only from a bundle that is exactly what this
        # capture would publish, verified in place and never replaced, so the
        # retry needs no room for a second copy.
        files = _materialize(bundle, receipt, artifacts, published=True)
        _recheck_unit_witnesses(unit_witnesses)
    else:
        # Materialize into a private attempt directory and publish it as the
        # bundle only after every copy is rechecked, so a failed attempt
        # leaves nothing behind that blocks the operator's retry, including
        # a failed rename (ENOSPC): only a published bundle survives.
        attempt = 0
        while True:
            staging = directory / ("bundle.attempt-" + str(attempt))
            try:
                staging.mkdir()
                break
            except FileExistsError:
                attempt += 1
        try:
            files = _materialize(staging, receipt, artifacts)
            _recheck_unit_witnesses(unit_witnesses)
            staging.replace(bundle)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
    files["paths.json"] = {"path": "paths.json", "roles": ["generated"]}
    identity = copy.deepcopy(plan["identity"])
    identity.update(source_root=str(bundle), files=[files[k] for k in sorted(files)])
    inventory = _encode(
        {
            "schema_version": 1,
            "seal_status": receipt["seal_status"],
            "identity": _snapshot(bundle, identity),
        }
    )
    if not inventory_path.exists():
        _publish(inventory_path, inventory)
    elif inventory_path.read_bytes() != inventory:
        raise ValueError("producer inventory does not describe the published bundle")
    if pending:
        return None
    manifest = assemble_fixture_seal(
        bundle, json.dumps({"schema_version": 1, "identity": identity}).encode()
    )
    _publish(seal_path, manifest)
    # No expected.json is emitted. Hashing this same output again cannot create
    # the independent trusted expectations required by verify_seal().
    return manifest


def _encode(value):
    """The exact bytes _write() stores for value."""
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )


def _publish(path, data):
    """Expose path only with its complete, synced bytes; never replace it."""
    descriptor, temporary = tempfile.mkstemp(
        prefix="." + path.name + ".", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
    finally:
        os.unlink(temporary)


def _stream_hash(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _same_tree(root, expected):
    """Raise unless root holds exactly the expected regular files and digests.

    The path census is compared first, then each file is hashed in bounded
    chunks: resume never holds a second bundle on disk or in memory.
    """
    directories = {
        str(parent) for name in expected for parent in Path(name).parents
    } - {"."}
    seen_directories, seen_files = set(), set()
    for parent, names, files in os.walk(root):
        for name in names + files:
            path = Path(parent) / name
            relative = str(path.relative_to(root))
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                seen_directories.add(relative)
            elif stat.S_ISREG(mode):
                seen_files.add(relative)
            else:
                raise ValueError("published bundle holds a non-regular file")
    if seen_directories != directories or seen_files != set(expected):
        raise ValueError("published bundle differs from this capture")
    for name, digest in expected.items():
        if _stream_hash(Path(root) / name) != digest:
            raise ValueError("published bundle differs from this capture")


def _materialize(bundle, receipt, artifacts, published=False):
    """Copy every artifact into the attempt directory and recheck its bytes.

    With published=True, verify an already published bundle in place instead:
    the same census and digests, without writing or copying anything.
    """
    expected = {}
    if published:
        expected["producer-results.json"] = hashlib.sha256(_encode(receipt)).hexdigest()
    else:
        _write(bundle / "producer-results.json", receipt)
    files = {
        "producer-results.json": {
            "path": "producer-results.json",
            "roles": ["generated", "test_results"],
        }
    }
    mapping, inodes = {}, {}
    for item in artifacts:
        path = _path(item["path"])
        if _hash(path) != item["sha256"]:
            raise ValueError("capture artifact changed before materialization")
        info = path.stat()
        inode = (info.st_dev, info.st_ino)
        if inode in inodes and inodes[inode] != str(path):
            raise ValueError("duplicate filesystem identity in capture inputs")
        inodes[inode] = str(path)
        target = "inputs/" + _key(str(path))
        mapping[str(path)] = target
        if target not in files:
            if published:
                expected[target] = item["sha256"]
            else:
                destination = bundle / target
                destination.parent.mkdir(exist_ok=True)
                with destination.open("xb") as stream:
                    stream.write(path.read_bytes())
                if (
                    _hash(destination) != item["sha256"]
                    or _hash(path) != item["sha256"]
                ):
                    raise ValueError("materialization identity mismatch")
            files[target] = {"path": target, "roles": []}
        files[target]["roles"] = sorted(
            set(files[target]["roles"]) | set(item["roles"])
        )
    if published:
        expected["paths.json"] = hashlib.sha256(_encode(mapping)).hexdigest()
        _same_tree(bundle, expected)
    else:
        _write(bundle / "paths.json", mapping)
    return files


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=(
            "start",
            "execute",
            "configure",
            "compiler",
            "report",
            "checkpoint",
            "finish",
        ),
    )
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    options = parser.parse_args(argv)
    args = options.arguments
    try:
        if options.action == "start" and len(args) == 2:
            start(*args)
        elif options.action == "execute" and len(args) > 3 and args[2] == "--":
            execute(args[0], args[1], args[3:])
        elif options.action == "configure" and len(args) > 2 and args[1] == "--":
            configure(args[0], args[2:])
        elif options.action in ("compiler", "report") and len(args) > 1:
            if options.action == "compiler":
                return compiler(args[0], args[1:])
            report(args[0], args[1:])
        elif options.action == "checkpoint" and len(args) == 2:
            checkpoint(*args)
        elif options.action == "finish" and len(args) == 1:
            finish(args[0])
        else:
            raise ValueError("invalid capture command arguments")
        return 0
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        subprocess.SubprocessError,
    ) as exc:
        print(f"coverage capture unavailable: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
