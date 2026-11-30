"""Check the static lane's coverage test selection and collection."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FILES = ("parse", "evaluate", "consumer", "seal", "capture")
SELECTOR = "ci/tests/*.py"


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


def selected_paths(root):
    result = subprocess.run(
        ["bash", "-c", "printf '%s\\n' " + SELECTOR],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.splitlines()


def test_static_workflow_selects_existing_coverage_tests():
    workflow = (ROOT / ".github/workflows/static.yml").read_text()
    assert ' -m pytest -q -p no:cacheprovider ci/tests/*.py' in workflow
    selected = set(selected_paths(ROOT))
    paths = [f"ci/tests/test_coverage_{name}.py" for name in FILES]
    assert set(paths) <= selected
    nodes = selected_nodes(ROOT, paths)
    for path in paths:
        assert any(node.startswith(path + "::") for node in nodes), path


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
