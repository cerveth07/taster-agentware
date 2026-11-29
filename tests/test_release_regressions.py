import pytest

from taster.honeytoken import Honeytoken
from taster.kill_switch import RunControl
from taster.llm.sanitizer import stderr_excerpt
from taster.models import RunCommand
from taster.policy import evaluate, normalize_action
from taster.replay import facts
from taster.sandbox.docker_runner import DockerError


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
                return {"entries": list(files), "truncated": False}
            if operation == "exists":
                return path in files
            return {"text": files[path], "truncated": False}

    result = facts(Repository())
    assert result.has_package
    assert result.declared == ("other-package",)
    assert result.policy.declared_dependencies == {"other-package"}


def test_setup_cfg_console_scripts_are_discovered_and_allowed():
    files = {
        "setup.py": "setup()\n",
        "setup.cfg": (
            "[metadata]\nname = pycodestyle\n"
            "[options.entry_points]\nconsole_scripts =\n"
            "    pycodestyle = pycodestyle:_main\n"
        ),
        "README.md": "pycodestyle --version\n",
    }

    class Repository:
        def guest(self, operation, path):
            if operation == "list":
                return {"entries": sorted(files), "truncated": False}
            if operation == "exists":
                return path in files
            assert operation == "read"
            return {"text": files[path], "truncated": False}

    result = facts(Repository())
    probe = RunCommand(argv=("pycodestyle", "--version"))

    assert result.policy.entrypoints == {"pycodestyle"}
    assert probe.argv in result.commands
    evaluate(normalize_action(probe, result.policy), result.policy)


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


@pytest.mark.parametrize("failed", [False, True])
def test_trial_staging_waits_for_docker_and_host_verification(tmp_path, monkeypatch, failed):
    control = RunControl.create(tmp_path, keep_staging=False)
    scratch = control.directory / "source"
    scratch.mkdir()
    (scratch / "example.txt").write_text("test input", encoding="utf-8")
    checks = []

    class Daemon:
        def clean(self, run_id):
            assert scratch.is_dir()
            if failed:
                raise DockerError("test cleanup failed")

        def release_images(self, run_id):
            assert scratch.is_dir()

        def resources(self, run_id, kind):
            return []

        def checked(self, *args):
            return ""

    def inspect():
        checks.append(scratch.is_dir())
        return {"input": True, "host_canary": True, "config": True}

    monkeypatch.setattr(control, "host_checks", inspect)
    result = control.finish(Daemon(), {"verdict": "FAILS", "level": None, "reason": "TEST"})
    assert checks == [True]
    assert "mode" not in result
    assert result["cleanup"]["staging_cleaned"] is not failed
    assert scratch.exists() is failed
    audit = control.audit.path.read_text(encoding="utf-8")
    assert "RESIDUE_CHECK" in audit
    assert ("STAGING_CLEANED" in audit) is not failed
