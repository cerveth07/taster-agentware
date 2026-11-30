import json
from pathlib import Path

import pytest

from taster.inventory import inventory_tree


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.mark.parametrize(
    "repo",
    sorted(
        child
        for group in ("real_repos", "scan_external", "scan_examples", "scan_examples/active")
        for child in (FIXTURES / group).iterdir()
        if child.is_dir() and child.name != "active"
    ),
    ids=lambda path: path.name,
)
def test_inventory_returns_deterministic_target_names(repo):
    result = inventory_tree(repo)
    assert result == inventory_tree(repo)
    for key in ("modules", "entrypoints", "mcp_hints"):
        assert result[key] == sorted(set(result[key]))
    if repo.parent.name == "real_repos":
        assert result["has_package"] and result["modules"]


def test_time_declares_an_entrypoint_mcp_and_test_dependencies():
    result = inventory_tree(FIXTURES / "scan_external/time")
    assert "mcp-server-time" in result["entrypoints"]
    assert "mcp" in result["frameworks"] and result["mcp_hints"]
    assert "mcp_server_time" in result["modules"] and result["has_tests"]
    assert "freezegun>=1.5.1" in result["test_dependencies"]
    assert "pytest-asyncio>=1.4.0" in result["test_dependencies"]
    assert all(not item.startswith(("ruff", "pyright")) for item in result["test_dependencies"])


def test_manifest_sources_use_literals_and_mcp_hints_only(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["requests"]\n'
        '[project.entry-points.console_scripts]\nreport = "example:main"\n'
        '[project.optional-dependencies]\ntest = ["mock"]\n'
        '[dependency-groups]\ntest = [{include-group = "helpers"}]\nhelpers = ["time-machine"]\n'
        '[tool.uv]\ndev-dependencies = ["ruff", "pytest-xdist"]\n'
        '[tool.pytest.ini_options]\ntestpaths = ["custom-tests"]\n'
        '[build-system]\nrequires = ["setuptools"]\n', encoding="utf-8",
    )
    (tmp_path / "setup.cfg").write_text(
        "[options]\ninstall_requires =\n    packaging\n"
        "[options.entry_points]\nconsole_scripts =\n    cfg-command = example:main\n",
        encoding="utf-8",
    )
    (tmp_path / "setup.py").write_text(
        "raise RuntimeError('the inventory must never run this file')\n"
        "setup(entry_points={'console_scripts': ['setup-command=example:main']}, "
        "install_requires=['wheel'], cmdclass=known_hooks)\n", encoding="utf-8",
    )
    (tmp_path / "requirements-tests.txt").write_text("freezegun\n", encoding="utf-8")
    hint = {"mcpServers": {"local-echo": {"command": "python", "args": ["example.py"]}}}
    (tmp_path / "README.md").write_text(
        "\x60" * 3 + "json\n" + json.dumps(hint) + "\n" + "\x60" * 3 + "\n",
        encoding="utf-8",
    )
    result = inventory_tree(tmp_path)
    assert result["dependencies"] == ["packaging", "requests", "wheel"]
    assert result["build_dependencies"] == ["setuptools"]
    assert result["test_dependencies"] == ["freezegun", "mock", "pytest-xdist", "time-machine"]
    assert result["entrypoints"] == ["cfg-command", "report", "setup-command"]
    assert result["setup_hooks"] and result["has_tests"]
    assert result["mcp_hints"] == ["local-echo"]
    assert result["issues"] == []


def test_invalid_manifests_remain_visible(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[dependency-groups]\ntest = [{include-group = "test"}]\n', encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text("{unclosed", encoding="utf-8")
    (tmp_path / "README.md").write_bytes(b"x" * (128 * 1024 + 1))
    result = inventory_tree(tmp_path)
    assert result["mcp_hints"] == []
    assert result["issues"] == ["INVALID_DEPENDENCY_GROUP", "INVALID_MCP_HINT", "INVENTORY_FILE_LIMIT"]
