"""Check that lint.yml selects and collects the coverage tests."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
FILES = ("parse", "evaluate", "consumer", "seal", "capture")
SELECTOR = "ci/tests/*.py"
NEUTRAL_OPTIONS = ("-q", "-qq", "-v", "-vv",
                   "-n4", "--dist=loadgroup", "--max-worker-restart=0")


def selected_nodes(root, paths):
    env = os.environ.copy()
    env.pop("OPENROUTER_API_KEY", None)
    env.pop("PYTEST_ADDOPTS", None)
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", *paths],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode in (0, 5), result.stdout + result.stderr
    return set(result.stdout.splitlines())


def require_nodes(nodes, expected):
    for node in expected:
        assert node in nodes, f"missing collected test: {node}"


def workflow_selector(text):
    """Return the path selector of the one uncommented pytest command.

    Options other than verbosity and "-p" may narrow selection (--deselect,
    --ignore, -k, -m), which a path-only selector would silently drop, so
    reject them instead.
    """
    commands = [
        line.split("#", 1)[0].strip()
        for line in text.splitlines()
        if not line.strip().startswith("#")
    ]
    commands = [command for command in commands if " -m pytest " in command]
    assert len(commands) == 1, commands
    tokens = commands[0].split(" -m pytest ", 1)[1].split()
    selectors, skip = [], False
    for token in tokens:
        if skip:
            skip = False
        elif token == "-p":
            skip = True
        elif not token.startswith("-"):
            selectors.append(token)
        elif token not in NEUTRAL_OPTIONS:
            raise AssertionError(f"unsupported pytest option in workflow: {token}")
    assert selectors, commands[0]
    return " ".join(selectors)


def selected_paths(root, selector=SELECTOR):
    result = subprocess.run(
        ["bash", "-c", "printf '%s\\n' " + selector],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.splitlines()


def test_workflow_selects_existing_coverage_tests():
    workflow = yaml.safe_load((ROOT / ".github/workflows/lint.yml").read_text())
    commands = "\n".join(step.get("run", "") for step in workflow["jobs"]["tooling-tests"]["steps"])
    selected = set(selected_paths(ROOT, workflow_selector(commands)))
    paths = [f"ci/tests/test_coverage_{name}.py" for name in FILES]
    assert set(paths) <= selected
    nodes = selected_nodes(ROOT, paths)
    for path in paths:
        assert any(node.startswith(path + "::") for node in nodes), path


def test_workflow_selector_ignores_commented_command():
    text = (
        "      run: |\n"
        "        # python3 -m pytest -q -p no:cacheprovider ci/tests/*.py\n"
        "        python3 -m pytest -q -p no:cacheprovider ci/tests/test_other.py\n"
    )
    assert workflow_selector(text) == "ci/tests/test_other.py"
    selected = set(selected_paths(ROOT, workflow_selector(text)))
    assert "ci/tests/test_coverage_parse.py" not in selected


@pytest.mark.parametrize(
    "option",
    ["--deselect=ci/tests/test_coverage_capture.py", "--ignore=ci/tests", "-k capture", "-m slow"],
)
def test_workflow_selector_rejects_selection_options(option):
    text = f"        python3 -m pytest -q -p no:cacheprovider {option} ci/tests/*.py\n"
    with pytest.raises(AssertionError, match="unsupported pytest option"):
        workflow_selector(text)


@pytest.fixture
def fixture_repo(tmp_path):
    directory = tmp_path / "ci/tests"
    directory.mkdir(parents=True)
    for name in FILES:
        (directory / f"test_coverage_{name}.py").write_text(
            f"def test_{name}_selected():\n    pass\n"
        )
    return tmp_path


def fixture_nodes(root):
    return selected_nodes(root, selected_paths(root))


def test_present_files_are_collected(fixture_repo):
    if os.environ.get("C324_REMOVE_TEST") == "1":
        (fixture_repo / "ci/tests/test_coverage_parse.py").write_text("# removed\n")
    expected = [f"ci/tests/test_coverage_{name}.py::test_{name}_selected" for name in FILES]
    require_nodes(fixture_nodes(fixture_repo), expected)


def test_missing_file_is_rejected(fixture_repo):
    (fixture_repo / "ci/tests/test_coverage_parse.py").unlink()
    with pytest.raises(AssertionError, match="missing collected test:.*test_coverage_parse"):
        require_nodes(fixture_nodes(fixture_repo), ["ci/tests/test_coverage_parse.py::test_parse_selected"])


def test_zero_collected_file_is_rejected(fixture_repo):
    (fixture_repo / "ci/tests/test_coverage_parse.py").write_text("# no tests\n")
    with pytest.raises(AssertionError, match="missing collected test:.*test_coverage_parse"):
        require_nodes(fixture_nodes(fixture_repo), ["ci/tests/test_coverage_parse.py::test_parse_selected"])


def test_child_collection_ignores_parent_filter(fixture_repo, monkeypatch):
    monkeypatch.setenv("PYTEST_ADDOPTS", "-k no_generated_test_matches")
    require_nodes(fixture_nodes(fixture_repo), ["ci/tests/test_coverage_parse.py::test_parse_selected"])


def test_capture_is_in_census():
    assert "capture" in FILES
