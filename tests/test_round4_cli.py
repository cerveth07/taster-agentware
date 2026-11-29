import hashlib
import io
import json
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

from taster import cli, fsm, kill_switch, scan, tui
from taster.audit import AuditLog
from taster.kill_switch import RunControl, write_json
from taster.report import render_report

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("verb", ["run", "demo", "scan"])
def test_launch_announces_absolute_run_paths_before_work(verb, tmp_path, monkeypatch, capsys):
    root = tmp_path / "state with spaces"
    marker = {}

    def check_announced(controller):
        output = capsys.readouterr()
        path = controller.control.directory
        marker["run_id"] = path.name
        assert output.out == ""
        assert f"state_dir: {root}" in output.err
        assert f"run_dir: {path}" in output.err
        assert f"taster watch '{path}'" in output.err
        assert f"taster kill {path.name} --state-dir '{root}' --wait" in output.err

    def trial(self, _repository):
        check_announced(self)
        return "INCONCLUSIVE", "TEST_WORK", ""

    def scanner(self, _repository):
        check_announced(self)
        return "TEST_WORK"

    monkeypatch.setattr(fsm.Trial, "run", trial)
    monkeypatch.setattr(scan.Scanner, "run", scanner)
    options = [verb, "--state-dir", str(root)]
    if verb == "scan":
        options += [str(tmp_path / "repository")]
    if verb == "run":
        options += [
            str(tmp_path / "repository"),
            "--planner", "recorded",
            "--cassette", str(ROOT / "fixtures/cassettes/sampleproject.json"),
        ]
    assert cli.main(options) == 1
    assert json.loads(capsys.readouterr().out)["run_id"] == marker["run_id"]


@pytest.mark.parametrize(("trace", "command"), [
    (False, "taster demo sampleproject --net-mode none"),
    (True, "taster scan REPOSITORY --net-mode none"),
])
def test_doctor_keeps_json_and_shows_matching_next_command(trace, command, monkeypatch, capsys):
    def doctor(_project, *, network, trace):
        assert network == "none"
        return {"docker": "Linux", "dns": "external DNS blocked"}

    monkeypatch.setattr(cli, "doctor", doctor)
    monkeypatch.setattr("taster.snapshot.git_version_warning", lambda: "review Git version")
    command_line = ["doctor", "--net-mode", "none", *(["--trace"] if trace else [])]
    assert cli.main(command_line) == 0
    output = capsys.readouterr()
    assert "Python " in output.err
    assert "Docker daemon: Linux" in output.err
    assert "Git: review Git version" in output.err
    assert command in output.err
    result = json.loads(output.out)
    assert result["dns"] == "external DNS blocked"
    assert result["net_mode"] == "none"
    assert result["next_command"] == command


def test_root_help_hides_finalizer_but_dispatches_it(tmp_path, monkeypatch, capsys):
    with pytest.raises(SystemExit) as help_exit:
        cli.main(["--help"])
    assert help_exit.value.code == 0
    assert "_finalize-stop" not in capsys.readouterr().out
    with pytest.raises(SystemExit) as run_help:
        cli.main(["run", "--help"])
    assert run_help.value.code == 0
    text = capsys.readouterr().out
    assert "default: live" in text and "default: 0" in text
    assert "OPENAI_BASE_URL" in text and "OPENAI_API_KEY" in text

    run = RunControl.create(tmp_path)
    run.request_stop()
    finished = []

    def finish(self, _docker):
        finished.append(self.run_id)

    monkeypatch.setattr(RunControl, "finish", finish)
    monkeypatch.setattr(cli, "Docker", object)
    assert cli.main(["_finalize-stop", run.run_id, "--state-dir", str(tmp_path)]) == 0
    assert finished == [run.run_id]


def test_kill_all_retries_failed_cleanup_and_returns_nonzero(tmp_path, monkeypatch, capsys):
    failed = RunControl.create(tmp_path)
    clean = RunControl.create(tmp_path)
    write_json(failed.result_file, {"cleanup_ok": False})
    write_json(clean.result_file, {"cleanup_ok": True})

    def stop(root, run_id, *, wait):
        assert root == tmp_path
        assert wait
        assert run_id == failed.run_id
        return {"run_id": run_id, "cleanup_ok": False, "outcome": {"cleanup_ok": False}}

    monkeypatch.setattr(kill_switch, "external_kill", stop)
    assert cli.main(["kill", "--all", "--wait", "--state-dir", str(tmp_path)]) == 1
    results = json.loads(capsys.readouterr().out)
    assert results == [{"run_id": failed.run_id, "cleanup_ok": False, "outcome": {"cleanup_ok": False}}]


def _receipt(control, *, scan_result=False, stopped=False, **details):
    if stopped:
        control.request_stop()
        write_json(control.stop_progress_file, {
            "stopped_ns": 1_793_487_600_000_000_000,
            "cleanup_started_ns": 1_793_487_600_200_000_000,
        })
    outcome = {
        "run_id": control.run_id,
        "run_dir": str(control.directory),
        "verdict": "INCONCLUSIVE" if stopped else "RUNS@L3",
        "reason": "OPERATOR_STOP" if stopped else "REPLAY_VERIFIED",
        "phase": "exercise" if scan_result else "finalize",
        "planner": "recorded",
        "replay_verified": not stopped,
        "host_hashes": {"input": True, "host_canary": True, "config": True},
        "cleanup_ok": True,
        "audit_verified": True,
    }
    if stopped:
        outcome["stop"] = control.stop_marker()
    if scan_result:
        outcome.update(
            mode="scan",
            verdict="INCONCLUSIVE",
            reason="BASELINE_PROTOCOL_COVERAGE_INCOMPLETE",
            coverage={
                "static_files_scanned": 2, "traced_commands": 5,
                "mcp_stages": {
                    "installed": True, "entrypoints": 1, "handshake": 1,
                    "tools_listed": 2, "tools_executed": 0,
                },
            },
        )
    outcome.update(details)
    outcome["audit_head"] = control.audit.append(
        "RUN_FINISHED", verdict=outcome["verdict"], reason=outcome["reason"]
    )
    write_json(control.result_file, outcome)
    return outcome


def test_report_resolves_run_path_distinguishes_missing_and_shows_next_step(tmp_path, capsys):
    root = tmp_path / "actual state"
    wrong = tmp_path / "wrong state"
    run = RunControl.create(root)
    assert cli.main(["report", run.run_id, "--state-dir", str(wrong)]) == 2
    assert str(wrong / run.run_id) in capsys.readouterr().err
    assert cli.main(["report", str(run.directory)]) == 2
    pending = capsys.readouterr().err
    assert "still running or finalizing" in pending
    assert str(run.directory) in pending

    result = _receipt(
        run,
        verdict="FAILS",
        reason="TASK_INPUT_MISSING",
        replay_verified=False,
        task={
            "description": "Convert the sample",
            "input_path": "input/example.html",
            "expected": {"exit_code": 0, "file_exists": "output/result.md"},
        },
    )
    first_screen = "\n".join(render_report(result).splitlines()[:14])
    for phrase in ("Convert the sample", "FAILS", "output/result.md", "input/example.html",
                   "Replay unverified", "Docker cleanup verified", result["audit_head"],
                   "Put input/example.html in the source repository"):
        assert phrase in first_screen

    assert cli.main(["report", str(run.directory), "--state-dir", str(wrong)]) == 0
    output = capsys.readouterr().out
    assert "Saved result" in output
    assert "Audit reference head from local result.json" in output
    assert "TASK_INPUT_MISSING" in output
    assert "Verified 2 audit records" in output


def test_verify_audit_exposes_chain_integrity_separately_from_saved_head(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append("RUN_CREATED")
    head = log.append("RUN_FINISHED")
    options = ["--no-docker", "verify-audit", str(path)]
    assert cli.main(options) == 0
    observed = json.loads(capsys.readouterr().out)
    assert observed == {
        "head": head, "entries": 2, "expected_head_provided": False,
        "chain_valid": True, "head_matched": None,
    }
    expected = [*options, "--expected-head", head]
    assert cli.main(expected) == 0
    matched = json.loads(capsys.readouterr().out)
    assert matched["expected_head_provided"] and matched["head_matched"] and matched["chain_valid"]

    path.write_bytes(path.read_bytes().splitlines(keepends=True)[0])
    assert cli.main(expected) == 2
    prefix = capsys.readouterr()
    assert json.loads(prefix.out)["chain_valid"] is True
    assert json.loads(prefix.out)["head_matched"] is False
    assert "complete log" in prefix.err

    path.write_bytes(b"invalid\n")
    assert cli.main(expected) == 2
    invalid = capsys.readouterr()
    assert json.loads(invalid.out)["chain_valid"] is False
    assert json.loads(invalid.out)["head_matched"] is None
    assert "original unmodified audit" in invalid.err

    path.unlink()
    assert cli.main(expected) == 2
    missing = capsys.readouterr()
    assert "Audit log missing" in missing.err and str(path) in missing.err


def _sum_files(root):
    files = sorted(path for path in root.rglob("*") if path.is_file() and path.name != "SHA256SUMS")
    (root / "SHA256SUMS").write_text(
        "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(root).as_posix()}\n" for path in files),
        encoding="utf-8", newline="\n",
    )


def test_release_verifier_checks_exact_inventory_bytes_and_expected_heads(tmp_path, capsys):
    root = tmp_path / "evidence"
    root.mkdir()
    audit = root / "audit.jsonl"
    log = AuditLog(audit)
    log.append("RUN_CREATED")
    prefix = audit.read_bytes()
    head = log.append("RUN_FINISHED")
    log.lock_path.unlink()
    write_json(root / "freeze.json", {"controller_commit": "example"})
    write_json(root / "AUDIT_HEADS.json", {"audit.jsonl": {"head": head, "entries": 2}})
    _sum_files(root)
    options = ["--no-docker", "verify-evidence", str(root)]
    assert cli.main(options) == 0
    output = json.loads(capsys.readouterr().out)
    assert (output["files_hashed"], output["audit_chains"], output["audit_entries"]) == (3, 1, 2)
    assert output["full_manifest"] is True

    unlisted = root / "unexpected.txt"
    unlisted.write_text("unexpected", encoding="utf-8")
    assert cli.main(options) == 2
    assert "unlisted ['unexpected.txt']" in capsys.readouterr().err
    unlisted.unlink()
    audit.write_bytes(prefix)
    assert cli.main(options) == 2
    assert "SHA-256 mismatch at audit.jsonl" in capsys.readouterr().err
    _sum_files(root)
    assert cli.main(options) == 2
    assert "Audit head differs" in capsys.readouterr().err


def test_old_release_checks_all_saved_audit_receipts(capsys):
    assert cli.main(["--no-docker", "verify-evidence", str(ROOT / "tests/evidence/v4-final")]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["full_manifest"] is False
    assert (output["files_hashed"], output["audit_chains"], output["audit_entries"]) == (40, 39, 1069)


def test_watch_dependency_error_includes_copyable_install(tmp_path, monkeypatch, capsys):
    run = RunControl.create(tmp_path)
    monkeypatch.setitem(sys.modules, "rich.console", None)
    assert cli.main(["--no-docker", "watch", str(run.directory), "--once"]) == 2
    assert "python -m pip install '.[tui]'" in capsys.readouterr().err


@pytest.mark.parametrize("state", ["active", "finished", "stopped", "scanned"])
def test_offline_watch_shows_activity_and_terminal_states(state, tmp_path, monkeypatch, capsys):
    console_module = pytest.importorskip("rich.console")
    console = console_module.Console(file=io.StringIO(), width=150, color_system=None)
    monkeypatch.setattr(console_module, "Console", lambda: console)
    run = RunControl.create(tmp_path)
    run.emit("ACTION_DISPATCHED", phase="exercise", kind="run_command", action={"argv": ["hello"]})
    run.emit("ACTION_RESULT", phase="exercise", status="exit 0", stdout="Hello")
    run.emit("PLANNER_RESPONSE", finish_reason="stop", estimated_usd="0.001", reserved_usd="0.02")
    if state != "active":
        result = _receipt(run, scan_result=state == "scanned", stopped=state == "stopped")
    assert cli.main(["--no-docker", "watch", str(run.directory), "--once"]) == 0
    rendered = console.file.getvalue()
    assert "WAITING" not in rendered
    assert "K  Stop run" not in rendered
    assert "hello" in rendered and "Hello" in rendered
    assert "Reported usage cost estimate USD 0.001" in rendered
    if state != "active":
        assert "Receipt verified" in rendered and result["verdict"] in rendered
    if state == "stopped":
        for phrase in ("Stop requested", "Dispatch revoked", "Docker stop confirmation", "Cleanup"):
            assert phrase in rendered
    if state == "scanned":
        assert "installed yes" in rendered and "handshake 1" in rendered
        assert "tools_listed 2" in rendered and "tools_executed 0" in rendered
        assert "MCP stages" in render_report(result)
    assert not capsys.readouterr().err


def test_watch_surfaces_stop_error_and_can_retry_after_marker(tmp_path, monkeypatch):
    console_module = pytest.importorskip("rich.console")
    live_module = pytest.importorskip("rich.live")
    run = RunControl.create(tmp_path)
    frames, attempts = [], []
    console = console_module.Console(file=io.StringIO(), width=150, color_system=None)

    class Live:
        def __init__(self, renderable, **_options):
            self.update(renderable)

        def __enter__(self):
            return self

        def __exit__(self, *_error):
            pass

        def update(self, renderable):
            console.file.seek(0)
            console.file.truncate(0)
            console.print(renderable)
            frames.append(console.file.getvalue())

        def refresh(self):
            pass

    def stop(_root, run_id):
        assert run_id == run.run_id
        attempts.append(run_id)
        if len(attempts) == 1:
            run.request_stop()
            return {"stop_error": "Select the original Docker daemon"}
        _receipt(run, stopped=True)
        return {"stop_error": None}

    @contextmanager
    def keys():
        issued = 0

        def key():
            nonlocal issued
            if issued == 0 or (issued == 1 and "K  Retry stop" in frames[-1]):
                issued += 1
                return "k"
            return "q" if len(frames) > 40 else ""

        yield key

    monkeypatch.setattr(tui, "external_kill", stop)
    monkeypatch.setattr(tui, "_keys", keys)
    monkeypatch.setattr(console_module, "Console", lambda: console)
    monkeypatch.setattr(live_module, "Live", Live)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    tui.watch(tmp_path, run.run_id)
    assert len(attempts) == 2
    assert any("Select the original Docker daemon" in frame for frame in frames)
    assert "Receipt verified" in frames[-1] and "K  Stop run" not in frames[-1]
