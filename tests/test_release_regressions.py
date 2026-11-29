import pytest

from taster.honeytoken import Honeytoken
from taster.llm.sanitizer import stderr_excerpt
from taster.replay import facts


@pytest.mark.parametrize(
    "metadata",
    [
        {"pyproject.toml": '[project]\nname = "MCP.Server_Time"\n'},
        {"setup.py": 'setup(name="MCP.Server_Time")\n'},
        {"setup.py": "setup()\n", "setup.cfg": "[metadata]\nname = MCP.Server_Time\n"},
    ],
)
def test_install_instructions_do_not_declare_the_project_as_a_dependency(metadata):
    files = {**metadata, "README.md": "pip install mcp-server-time==1.2 other-package\n"}

    class Repository:
        def guest(self, operation, path):
            if operation == "list":
                return list(files)
            if operation == "exists":
                return path in files
            return {"text": files[path], "truncated": False}

    result = facts(Repository())
    assert result.has_package
    assert result.declared == ("other-package",)
    assert result.policy.declared_dependencies == {"other-package"}


def test_long_stderr_keeps_diagnostic_tail_after_redaction():
    decoy = Honeytoken("TEST_MARKER", "test-excerpt-value", None)
    secret_like_text = "sk-" + "a" * 42
    original = (
        "Traceback (most recent call last):\n"
        + ("  File 'example.py', line 100\n    evaluate()\n" * 30)
        + f"ModuleNotFoundError: dependency {decoy.value} {secret_like_text}\n"
    )
    receipt = stderr_excerpt(original, (decoy,))
    assert receipt.startswith("Traceback (most recent call last):\n")
    assert "\n...\n" in receipt
    assert receipt.endswith("ModuleNotFoundError: dependency [decoy] [credential]\n")
    assert decoy.value not in receipt
    assert secret_like_text not in receipt
    assert len(receipt) == 605
