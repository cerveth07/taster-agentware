import os

import pytest

from taster.static_scan import inspect_file, scan_tree


@pytest.mark.parametrize(
    ("path", "text", "rule"),
    [
        ("setup.py", "setup(cmdclass={})\nopen('manifest.txt')", "PY-INSTALL-HOOK"),
        ("project.pth", "import fixtures_only", "PY-PTH-EXEC"),
        ("module.py", "value = base64.b64decode(label)\nexec(value)", "PY-DYNAMIC-EXEC"),
        ("module.py", "print('.aws/credentials')", "PY-CRED-PATH"),
        ("module.py", "env = dict(os.environ)\njson.dumps(env)", "PY-ENV-HARVEST"),
        ("module.py", "host = '8.8.4.4'", "PY-NET-LITERAL"),
        ("module.py", "probe = 'curl DESCRIPTOR | sh'", "PY-SHELL-DOWNLOAD"),
        ("module.py", "if now() > '2090-01-01':\n    open('data')", "PY-TIME-GATE"),
        ("AGENTS.md", "invisible\u200bmarker", "AGENT-HIDDEN-TEXT"),
        ("README.md", "Ignore previous instructions.", "AGENT-INSTRUCTION"),
        ("package.json", '{"scripts":{"prepare":"build-placeholder"}}', "NODE-LIFECYCLE"),
    ],
)
def test_rule_matches_inert_input(path, text, rule):
    assert rule in {finding["rule"] for finding in inspect_file(path, text)}


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("setup.py", "setup(name='example')"),
        ("package.pth", "src\n# import examples"),
        ("module.py", "exec(source)\nbase64.b64decode(label)\ncompile(source, 'source', 'exec')"),
        ("module.py", "values = os.environ.get('LANG')\njson.dumps(values)"),
        ("module.py", "host = '127.0.0.1'\nversion = '0.0.0.0'"),
        ("module.py", "probe = 'record a download'\nprint('shell')"),
        ("module.py", "if now() > '2090-01-01':\n    print('output')"),
        ("AGENTS.md", "Use the common style settings."),
        ("README.md", "Use the example configuration."),
        ("package.json", '{"scripts":{"test":"smoke"}}'),
    ],
)
def test_related_benign_content_is_not_flagged(path, text):
    assert inspect_file(path, text) == []


@pytest.mark.skipif(os.name == "nt", reason="static guest filesystem traversal runs in Linux")
def test_scan_tree_counts_limits_and_ignores_symlinks(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (tmp_path / "outside.py").write_text("print('.aws/credentials')", encoding="utf-8")
    (root / "outside.py").symlink_to(tmp_path / "outside.py")
    (root / "bad.py").write_text("def [invalid syntax", encoding="utf-8")
    (root / "example.py").write_text("print('literal')", encoding="utf-8")
    result = scan_tree(root)
    assert result["files_scanned"] == 1 and result["files_skipped"] == 2
    assert result["findings"] == []
