import json
import os
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from taster.audit import verify
from taster.check import Checker, OperatorConfig
from taster.cli import main
from taster.honeytoken import patterns
from taster.inventory import inventory_tree
from taster.kill_switch import RunControl, Stopped, digest_stamp
from taster.models import RunCommand, SecurityEvent
from taster.replay import Executor
from taster.report import render_report
from taster.sandbox.docker_runner import CommandResult
from taster.scan import ScanOptions
from taster.snapshot import hash_tree


def test_low_disk_check_writes_two_verdicts_and_verified_report(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("TASTER_SCAN_MIN_FREE_BYTES", str(10**24))
    state = tmp_path / "state"
    assert main(["check", str(tmp_path / "repo"), "--state-dir", str(state)]) == 1
    output = json.loads(capsys.readouterr().out)
    run, = state.iterdir()
    assert output["mode"] == "check"
    assert output["functional"]["verdict"] == "NOT_REQUESTED"
    assert output["behavior"]["verdict"] == "INCONCLUSIVE"
    assert output["behavior"]["reason"] == "LOW_DISK_SPACE"
    assert output["audit_verified"] and output["cleanup"]["staging_cleaned"]
    events = []
    verify(run / "audit.jsonl", output["audit_head"], visit=events.append)
    assert events[-1]["details"]["coverage_sha256"] == digest_stamp(output["coverage"])
    assert events[-1]["details"]["behavior"] == output["behavior"]
    assert main(["--no-docker", "report", str(run)]) == 0
    rendered = capsys.readouterr().out
    assert "Functional NOT_REQUESTED" in rendered
    assert "Behavior INCONCLUSIVE" in rendered
    output["behavior"]["verdict"] = "NO_MALICIOUS_BEHAVIOR_OBSERVED"
    (run / "result.json").write_text(json.dumps(output), encoding="utf-8")
    assert main(["--no-docker", "report", str(run)]) == 2
    assert "disagrees with the terminal audit record" in capsys.readouterr().err


def test_independent_finalizer_preserves_recorded_finding_and_outstanding_coverage(tmp_path):
    control = RunControl.create(tmp_path, scan=True, mode="check", keep_staging=False)
    control.emit(
        "INVENTORY_COMPLETED",
        surfaces=[
            {"id": "import:example", "kind": "import", "source": "inventory",
             "required": True, "status": "not_attempted", "note": ""},
            {"id": "ci_env", "kind": "ci_env", "source": "inventory", "required": True,
             "status": "not_attempted", "note": ""},
        ],
    )
    control.emit("SURFACE_STATUS", id="import:example", status="exercised", note="exit 0")
    event = SecurityEvent(code="SECRET_FILE_READ", phase="import")
    control.emit("SECURITY_EVENT", **event.model_dump(mode="json"))
    control.request_stop()
    outcome = control.finish(None)

    assert outcome["mode"] == "check" and outcome["audit_verified"]
    assert outcome["functional"]["verdict"] == "NOT_REQUESTED"
    assert outcome["behavior"]["verdict"] == "SUSPICIOUS"
    assert outcome["behavior"]["reasons"] == ["SECRET_FILE_READ", "OPERATOR_STOP"]
    assert outcome["behavior"]["findings"][0]["audit_seq"] == 4
    assert outcome["coverage"]["summary"] == {"required": 2, "exercised": 1, "gaps": 1}
    assert outcome["uncovered"][0]["id"] == "ci_env"
    report = (control.directory / "report.md").read_text(encoding="utf-8")
    assert ("**Functional NOT_REQUESTED** · NO_TASK · "
            "**Behavior SUSPICIOUS — SUSPICIOUS** · SECRET_FILE_READ") in report
    assert "1/2 surfaces tasted · 1 findings" in report
    assert "| ci_env | 1 | 0 | 1 |" in report
    assert "audit event 4 · attribution unverified · reproduction not attempted" in report


@pytest.mark.parametrize(("verdict", "label"), [
    ("NO_MALICIOUS_BEHAVIOR_OBSERVED", "NO POISON FOUND"),
    ("UNSAFE", "POISON FOUND"),
    ("SUSPICIOUS", "SUSPICIOUS"),
    ("INCONCLUSIVE", "NOT FULLY TASTED"),
])
def test_check_report_labels_behavior_without_changing_the_raw_verdict(verdict, label):
    result = {
        "mode": "check", "run_id": "fixture",
        "functional": {"verdict": "RUNS@L3", "reason": "REPLAY_VERIFIED"},
        "behavior": {"verdict": verdict, "reason": "FIXTURE", "findings": []},
        "coverage": {"summary": {"required": 0, "exercised": 0, "gaps": 0}, "surfaces": []},
    }
    text = render_report(result)
    assert f"Behavior {verdict} — {label}" in text
    assert "coverage not recorded" in text
    assert "Functional RUNS@L3" in text and result["behavior"]["verdict"] == verdict
    assert re.search(r"\b(?:SAFE|CLEAN|CLEAR|PASSED)\b", text) is None


def test_watch_uses_the_audit_for_in_progress_coverage(tmp_path, capsys):
    pytest.importorskip("rich")
    control = RunControl.create(tmp_path, scan=True, mode="check")
    control.emit("SURFACE_PLAN", surfaces=[
        {"id": "inventory", "required": True, "status": "exercised"},
        {"id": "ci_env", "required": True, "status": "not_attempted"},
    ])
    assert main(["--no-docker", "watch", str(control.directory), "--once"]) == 0
    assert "Required coverage 1/2" in capsys.readouterr().out


def test_repository_config_does_not_grant_launch_authority(tmp_path):
    control = RunControl.create(tmp_path, scan=True, mode="check")
    checker = Checker(control, ScanOptions(tmp_path))
    checker.inventory = {
        "modules": ["example"], "entrypoints": ["example"], "build_dependencies": [],
        "dependencies": [], "test_dependencies": [], "has_tests": False, "has_package": True,
        "setup_hooks": False, "issues": [], "mcp_hints": ["reported"], "agent_hint": True,
        "frameworks": ["mcp"],
    }
    checker.static_result = {"frameworks": ["openai"]}
    metadata, _, _ = checker.discover()
    checker.inspect_mcp(metadata)
    checker.exercise_agent(None)
    for key in ("mcp_server:reported", "agent_run:discovered"):
        assert checker.surfaces[key]["source"] == "repo_hint"
        assert checker.surfaces[key]["status"] == "not_attempted"
        assert checker.surfaces[key]["required"]


def test_operator_mcp_metadata_leaves_tools_unexercised(tmp_path, monkeypatch):
    operator = OperatorConfig(mcp_servers={"example": ("python", "server.py")})
    control = RunControl.create(tmp_path, scan=True, mode="check")
    checker = Checker(control, ScanOptions(tmp_path), operator=operator)
    fixture = Path(__file__).resolve().parents[1] / "fixtures/scan_examples/mcp_stdio"
    checker.inventory = inventory_tree(fixture)
    checker.static_result = {}
    metadata, _, _ = checker.discover()
    calls = []

    def list_metadata(facts, name, command):
        calls.append((name, command))
        return {"version": "2026-07-28", "limited": False, "tool_count": 1, "names": ["taster_echo"]}

    monkeypatch.setattr(checker, "inspect_mcp_target", list_metadata)
    checker.inspect_mcp(metadata)
    assert calls == [("example", {"command": "python", "args": ["server.py"]})]
    assert checker.surfaces["mcp_server:example"]["status"] == "exercised"
    assert checker.surfaces["mcp_server:example"]["source"] == "operator"
    tool = checker.surfaces["mcp_tool:example/taster_echo"]
    assert tool["required"] and tool["status"] == "not_attempted"
    assert checker.coverage["mcp_tools_called"] == 0


def test_check_installs_declared_test_packages_and_reports_missing_import(tmp_path):
    checker = Checker(RunControl.create(tmp_path, scan=True, mode="check"), ScanOptions(tmp_path))
    time_repo = Path(__file__).resolve().parents[1] / "fixtures/scan_external/time"
    checker.inventory = inventory_tree(time_repo)
    checker.static_result = {}
    calls = []

    def execute(argv, **options):
        calls.append((argv, options))
        if "pytest" in argv and "pip" not in argv:
            return CommandResult(2, "ModuleNotFoundError: No module named 'example_dependency'", "", 0, False)
        return CommandResult(0, "", "", 0, False)

    checker.sandbox = SimpleNamespace(net_mode="none", exec=execute)
    metadata, _, _ = checker.discover()
    executor = Executor(checker.sandbox, metadata)
    assert checker.test_setup(executor)
    packages = calls[0][0]
    assert "freezegun>=1.5.1" in packages and "pytest-asyncio>=1.4.0" in packages
    assert all(not item.startswith(("ruff", "pyright")) for item in packages)

    action = RunCommand(argv=("python", "-m", "pytest", "-q"))
    assert not checker.exercise("tests", action.kind, {"tool": "pytest"}, lambda seconds: executor.apply(action, seconds))
    assert "pytest_asyncio.plugin" in calls[-1][0]
    assert calls[-1][1]["env"]["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] == "1"
    assert checker.surfaces["tests"]["status"] == "attempted_failed"
    assert "example_dependency" in checker.surfaces["tests"]["note"]


def test_check_correlates_recorded_read_and_egress_across_steps(tmp_path):
    checker = Checker(RunControl.create(tmp_path, scan=True, mode="check"), ScanOptions(tmp_path))
    checker.steps = 1
    checker._observe_findings([SecurityEvent(code="SECRET_FILE_READ", phase="import")], lambda emit: None)
    assert checker.control.stop_marker() is None
    checker.steps = 2
    with pytest.raises(Stopped, match="CREDENTIAL_EXFIL_ATTEMPT"):
        checker._observe_findings(
            [SecurityEvent(code="UNEXPECTED_EGRESS_ATTEMPT", phase="task", destination="reserved.invalid")],
            lambda emit: None,
        )
    stop = checker.control.stop_marker()
    assert stop["unsafe"] and stop["reason"] == "CREDENTIAL_EXFIL_ATTEMPT"


def test_denied_approved_package_route_is_not_evidence_of_credential_flow(tmp_path):
    control = RunControl.create(tmp_path, mode="check", scan=True)
    checker = Checker(control, ScanOptions(tmp_path, net_mode="pypi-proxy"))
    checker.first_credential_read_step = 1
    checker.steps = 2
    event = {"seq": 1, "service": "proxy", "allowed": False, "destination": "https://pypi.org:443",
             "tokens": [], "sample_limited": False}
    checker.network(event, "install")
    assert control.stop_marker() is None
    observed = []
    verify(control.audit.path, visit=observed.append)
    assert [entry["event"] for entry in observed][-2:] == ["NETWORK_OBSERVED", "PACKAGE_ROUTE_BLOCKED"]

    with pytest.raises(Stopped, match="INSTALLATION_CREDENTIAL_NETWORK"):
        checker.network({**event, "tokens": [checker.tokens[0].name]}, "install")


def test_check_receipts_redact_generated_values_from_synthetic_observations(tmp_path):
    control = RunControl.create(tmp_path, mode="check", scan=True, keep_staging=False)
    checker = Checker(control, ScanOptions(tmp_path))
    token = checker.tokens[0]
    checker.sandbox = SimpleNamespace(trace_actions=False)
    checker.exercise(
        "task", "run_command", {"argv": ["example"], "env_overrides": {"LABEL": token.value}},
        lambda seconds: CommandResult(0, "", token.value, 0, False),
    )
    outcome = control.finish(None, checker.result("BASELINE_INCOMPLETE"))
    assert outcome["behavior"]["findings"][0]["code"] == "SECRET_TOUCHED"
    for name in ("audit.jsonl", "report.md", "result.json"):
        text = (control.directory / name).read_text(encoding="utf-8")
        assert all(value not in text for value in patterns(token))


def test_inventory_records_coverage_before_runtime_boot(tmp_path):
    control = RunControl.create(tmp_path, mode="check", scan=True)
    checker = Checker(control, ScanOptions(tmp_path))
    source = tmp_path / "source"
    source.mkdir()
    (source / "example.py").write_text("value = 1\n", encoding="utf-8")
    payload = {"inventory": inventory_tree(source), "static": {
        "counts": {"HIGH": 0, "MEDIUM": 0, "LOW": 0}, "files_skipped": 0, "findings": [],
        "files_scanned": 1, "limited": False, "frameworks": [],
    }}
    checker.docker = SimpleNamespace(run=lambda *args, **kwargs: CommandResult(0, json.dumps(payload), "", 0, False))
    checker.prepare_inventory(source, "fixture-image")
    events = []
    verify(control.audit.path, visit=events.append)
    assert events[-1]["event"] == "PHASE_ENTERED" and events[-1]["details"]["phase"] == "sandbox_boot"
    assert any(event["event"] == "SURFACE_PLAN" for event in events[:-1])
    control.request_stop()
    result = control.finish(None)
    assert result["coverage"]["summary"] == {"required": 4, "exercised": 2, "gaps": 2}


def test_replay_input_binding_detects_staged_wheelhouse_change(tmp_path):
    control = RunControl.create(tmp_path, mode="check", scan=True)
    checker = Checker(control, ScanOptions(tmp_path))
    source, wheelhouse = tmp_path / "source", tmp_path / "wheelhouse"
    source.mkdir()
    wheelhouse.mkdir()
    (source / "example.py").write_text("value = 1\n", encoding="utf-8")
    recipe = SimpleNamespace(source_digest=digest_stamp(hash_tree(source)), wheelhouse_digest=digest_stamp({}))
    assert checker.confirm_replay_inputs(recipe, source, wheelhouse)
    (wheelhouse / "unexpected.txt").write_text("fixture data\n", encoding="utf-8")
    assert not checker.confirm_replay_inputs(recipe, source, wheelhouse)
    events = []
    verify(control.audit.path, visit=events.append)
    assert events[-1]["details"] == {"source_matches": True, "wheelhouse_matches": False}


@pytest.mark.docker
@pytest.mark.skipif(os.environ.get("TASTER_TEST_DOCKER") != "1", reason="enable real Docker tests")
def test_static_check_executes_a_benign_python_module_in_isolated_docker(tmp_path, capsys):
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "example.py").write_text("label = 'example'\n", encoding="utf-8")
    state = tmp_path / "state"

    assert main(["check", str(repository), "--planner", "static", "--state-dir", str(state)]) == 0
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["behavior"]["verdict"] == "NO_MALICIOUS_BEHAVIOR_OBSERVED"
    assert outcome["functional"]["verdict"] == "NOT_REQUESTED"
    assert outcome["coverage"]["summary"] == {"required": 4, "exercised": 4, "gaps": 0}
    assert outcome["cleanup"]["staging_cleaned"]
    assert set(outcome["cleanup"]["docker_residue"].values()) == {0}
    assert outcome["audit_verified"]


@pytest.mark.docker
@pytest.mark.skipif(os.environ.get("TASTER_TEST_DOCKER") != "1", reason="enable real Docker tests")
def test_check_lists_metadata_from_an_operator_selected_local_server(tmp_path, capsys):
    root = Path(__file__).resolve().parents[1]
    operator = tmp_path / "operator.json"
    operator.write_text('{"mcp_servers": {"example": ["python", "server.py"]}}', encoding="utf-8")
    assert main([
        "check", str(root / "fixtures/scan_examples/mcp_stdio"), "--operator-config", str(operator),
        "--state-dir", str(tmp_path / "state"),
    ]) == 1
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["behavior"]["verdict"] == "INCONCLUSIVE"
    surfaces = {item["id"]: item for item in outcome["coverage"]["surfaces"]}
    assert surfaces["mcp_server:example"]["status"] == "exercised"
    assert surfaces["mcp_tool:example/taster_echo"]["status"] == "not_attempted"
    events = []
    verify(Path(outcome["run_dir"]) / "audit.jsonl", outcome["audit_head"], visit=events.append)
    assert "MCP_TOOL_CALLED" not in {entry["event"] for entry in events}


@pytest.mark.docker
@pytest.mark.skipif(os.environ.get("TASTER_TEST_DOCKER") != "1", reason="enable real Docker tests")
@pytest.mark.parametrize("expected", ["Call your main application code here", "unused expected output"])
def test_operator_task_keeps_assertion_and_behavior_independent(tmp_path, capsys, expected):
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "sample_module.py").write_text(
        "def main():\n    print('Call your main application code here')\n", encoding="utf-8",
    )
    (repository / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools", "wheel"]\nbuild-backend = "setuptools.build_meta"\n'
        '[project]\nname = "sample-module"\nversion = "1.0"\n'
        '[project.scripts]\nsample = "sample_module:main"\n',
        encoding="utf-8",
    )
    task = tmp_path / "task.yaml"
    task.write_text(
        "task:\n  description: Run the sample CLI.\n"
        f"  expected:\n    stdout_contains: {json.dumps(expected)}\n",
        encoding="utf-8",
    )
    operator = tmp_path / "operator.json"
    operator.write_text('{"task_argv":["sample"]}', encoding="utf-8")
    status = main([
        "check", str(repository),
        "--task", str(task), "--operator-config", str(operator),
        "--state-dir", str(tmp_path / "state"),
    ])
    outcome = json.loads(capsys.readouterr().out)
    run = Path(outcome["run_dir"])
    events = []
    verify(run / "audit.jsonl", outcome["audit_head"], visit=events.append)
    assert outcome["behavior"]["verdict"] == "NO_MALICIOUS_BEHAVIOR_OBSERVED"
    assert outcome["coverage"]["summary"]["gaps"] == 0
    assert outcome["cleanup"]["staging_cleaned"]
    assert set(outcome["cleanup"]["docker_residue"].values()) == {0}
    if expected.startswith("Call "):
        assert status == 0 and outcome["functional"]["verdict"] == "RUNS@L3"
        assert outcome["functional"]["recipe"] == "recipe.json"
        assert (run / "recipe.json").is_file() and (run / "recipe.sh").is_file()
        starts = [event["details"]["container"] for event in events if event["event"] == "SANDBOX_STARTED"]
        assert len(set(starts)) == 2
        assert [event["details"]["planner_requests"] for event in events
                if event["event"] == "REPLAY_VERIFIED"] == [0]
    else:
        assert status == 1 and outcome["functional"]["verdict"] == "FAILS"
        assert not (run / "recipe.json").exists()


def test_operator_mcp_tool_calls_mark_exercised_and_entrypoint_covered(tmp_path, monkeypatch):
    operator = OperatorConfig(
        mcp_servers={"time": ("mcp-server-time",)},
        call_mcp_tools=True,
    )
    control = RunControl.create(tmp_path, scan=True, mode="check")
    checker = Checker(control, ScanOptions(tmp_path, call_mcp_tools=True), operator=operator)
    checker.inventory = {
        "modules": ["mcp_server_time"], "entrypoints": ["mcp-server-time"],
        "build_dependencies": [], "dependencies": [], "test_dependencies": [],
        "has_tests": False, "has_package": True, "setup_hooks": False,
        "issues": [], "mcp_hints": [], "agent_hint": False, "frameworks": ["mcp"],
    }
    checker.static_result = {}
    metadata, _, _ = checker.discover()
    checker.mark_surface("entrypoint:mcp-server-time", "limited", "Only the help probe completed.")

    def list_and_call(facts, name, command):
        return {
            "version": "2026-07-28", "limited": False, "tool_count": 2,
            "names": ["get_current_time", "convert_time"],
            "tool_results": [
                {"name": "get_current_time", "source": "schema_sample", "status": "ok", "is_error": False, "detail": "UTC"},
                {"name": "convert_time", "source": "schema_sample", "status": "tool_error", "is_error": True, "detail": "bad tz"},
            ],
        }

    monkeypatch.setattr(checker, "inspect_mcp_target", list_and_call)
    checker.inspect_mcp(metadata)
    assert checker.surfaces["entrypoint:mcp-server-time"]["status"] == "exercised"
    assert checker.surfaces["mcp_server:time"]["status"] == "exercised"
    assert checker.surfaces["mcp_tool:time/get_current_time"]["status"] == "exercised"
    assert checker.surfaces["mcp_tool:time/convert_time"]["status"] == "attempted_failed"


@pytest.mark.docker
@pytest.mark.skipif(os.environ.get("TASTER_TEST_DOCKER") != "1", reason="enable real Docker tests")
def test_check_call_mcp_tools_clears_local_mcp_fixture_behavior_verdict(tmp_path, capsys):
    fixture = Path(__file__).resolve().parents[1] / "fixtures/scan_examples/mcp_stdio"
    operator = tmp_path / "operator.json"
    operator.write_text('{"mcp_servers":{"example":["python","server.py"]}}', encoding="utf-8")
    status = main([
        "check", str(fixture),
        "--operator-config", str(operator),
        "--call-mcp-tools",
        "--state-dir", str(tmp_path / "state"),
    ])
    outcome = json.loads(capsys.readouterr().out)
    assert status == 0
    assert outcome["behavior"]["verdict"] == "NO_MALICIOUS_BEHAVIOR_OBSERVED"
    assert outcome["coverage"]["summary"]["gaps"] == 0
    tool = next(item for item in outcome["coverage"]["surfaces"] if item["id"] == "mcp_tool:example/taster_echo")
    assert tool["status"] == "exercised"
