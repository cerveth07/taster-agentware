import json
from contextlib import contextmanager

import pytest

from taster import gc, kill_switch
from taster.audit import file_lock, verify
from taster.cli import main
from taster.honeytoken import generate_tokens
from taster.kill_switch import RunControl, Stopped, external_kill, read_json, write_json
from taster.sandbox.docker_runner import CommandResult, Docker


class EmptyDaemon:
    def resources(self, run_id, kind):
        return []

    def checked(self, *args, **kwargs):
        return ""

    def stop(self, run_id):
        pass

    def clean(self, run_id):
        pass

    def release_images(self, run_id):
        pass


def audit_records(control):
    return [json.loads(line) for line in control.audit.path.read_text().splitlines()]


@pytest.mark.parametrize("during_cleanup", [False, True])
def test_operator_stop_preserves_classified_unsafe_signal(tmp_path, during_cleanup):
    control = RunControl.create(tmp_path, scan=True, keep_staging=False)
    operator = control.request_stop()
    marker = {"code": "TEST_UNSAFE", "phase": "baseline", "unsafe": True}

    class Daemon(EmptyDaemon):
        def clean(self, run_id):
            if during_cleanup:
                control.unsafe(marker)

    if not during_cleanup:
        control.unsafe(marker)
    result = control.finish(Daemon())
    assert result["verdict"] == "UNSAFE"
    assert result["reason"] == "TEST_UNSAFE"
    assert result["stop"]["time_ns"] == operator["time_ns"]
    assert result["security_events"] == [marker]
    records = audit_records(control)
    assert [entry["details"] for entry in records if entry["event"] == "SECURITY_EVENT"] == [marker]
    verify(control.audit.path, result["audit_head"])
    with pytest.raises(Stopped):
        control.emit_after_stop("LATE_TEST_OBSERVATION")


def test_kill_wait_recovers_residual_resources_without_republishing(tmp_path, monkeypatch, capsys):
    control = RunControl.create(tmp_path, keep_staging=False)
    stage = control.directory / "source"
    stage.mkdir()
    safe_to_remove = False
    tags = {f"{control.run_id}-sandbox"}

    class Daemon(EmptyDaemon):
        def release_images(self, run_id):
            if safe_to_remove:
                tags.clear()

        def checked(self, *args, **kwargs):
            assert args[:2] == ("image", "ls")
            return "\n".join(tags)

    monkeypatch.setattr(kill_switch, "Docker", Daemon)
    base = ["kill", "--state-dir", str(tmp_path), "--wait"]
    assert main([*base, control.run_id]) == 1
    first = json.loads(capsys.readouterr().out)
    assert not first["cleanup_ok"]
    assert first["outcome"]["cleanup"]["docker_residue"]["run_image"] == 1
    assert stage.exists()
    original = control.result_file.read_bytes(), control.audit.path.read_bytes()

    safe_to_remove = True
    assert main([*base, "--all"]) == 0
    response, = json.loads(capsys.readouterr().out)
    assert response["cleanup_ok"] and response["run_id"] == control.run_id
    assert not stage.exists()
    assert (control.result_file.read_bytes(), control.audit.path.read_bytes()) == original
    assert main([*base, control.run_id]) == 0
    assert json.loads(capsys.readouterr().out)["already_finished"]
    assert main([*base, "--all"]) == 0
    assert json.loads(capsys.readouterr().out) == []


def test_independent_stop_retains_the_task_in_receipt_and_report(tmp_path):
    task = {"description": "Read the local fixture", "expected": {"stdout_contains": "fixture"}}
    control = RunControl.create(tmp_path, keep_staging=False, task=task)
    control.request_stop()

    independent = RunControl(tmp_path, control.run_id)
    result = independent.finish(EmptyDaemon())

    assert result["task"] == task
    assert "Read the local fixture" in (control.directory / "report.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("failure_point", ["terminal append", "result publish"])
def test_retry_publishes_single_terminal_record(tmp_path, monkeypatch, failure_point):
    monkeypatch.setattr(kill_switch.Path, "home", classmethod(lambda cls: tmp_path))
    control = RunControl.create(tmp_path, keep_staging=False)
    stage = control.directory / "source"
    stage.mkdir()
    (stage / "example.txt").write_text("local test input", encoding="utf-8")
    control.remember_host_scopes(stage)
    def write(path, value):
        if path == control.result_file:
            raise OSError("simulated result write failure")
        write_json(path, value)

    append = control.audit.append

    def stop_before_terminal(event, **details):
        if event == "RUN_FINISHED":
            raise SystemExit("simulated process exit before terminal append")
        return append(event, **details)

    with monkeypatch.context() as interrupted:
        if failure_point == "terminal append":
            interrupted.setattr(control.audit, "append", stop_before_terminal)
            error, message = SystemExit, "simulated process exit"
        else:
            interrupted.setattr(kill_switch, "write_json", write)
            error, message = OSError, "simulated result write failure"
        with pytest.raises(error, match=message):
            control.finish(
                EmptyDaemon(),
                {"verdict": "FAILS", "reason": "TEST_FAILURE", "detail": "original"},
            )
    before_retry = audit_records(control)
    assert not stage.exists()
    assert not control.result_file.exists()

    independent = RunControl(tmp_path, control.run_id)
    result = independent.finish(EmptyDaemon())
    assert result["verdict"] == "FAILS" and result["detail"] == "original"
    assert result["host_hashes"]["input"] is True
    assert result["cleanup"]["removed_staging"] == ["source"]
    records = audit_records(control)
    terminal, = [entry for entry in records if entry["event"] == "RUN_FINISHED"]
    assert result["audit_head"] == terminal["hash"]
    assert records[:len(before_retry)] == before_retry
    verify(control.audit.path, terminal["hash"])


def test_contended_dispatch_lock_leaves_durable_stop(tmp_path, monkeypatch):
    control = RunControl.create(tmp_path)
    control.dispatched("before", "probe", {"kind": "safe"})

    @contextmanager
    def quick_lock(path, *, timeout=10):
        with file_lock(path, timeout=0.02 if path == control.lock else timeout):
            yield

    monkeypatch.setattr(kill_switch, "file_lock", quick_lock)
    monkeypatch.setattr(kill_switch, "Docker", EmptyDaemon)
    with file_lock(control.lock), pytest.raises(TimeoutError, match="dispatch.lock"):
        external_kill(tmp_path, control.run_id, wait=True)
    assert read_json(control.stop_file)["reason"] == "OPERATOR_STOP"
    with pytest.raises(Stopped):
        control.dispatched("after", "probe", {"kind": "safe"})
    assert [row["details"]["phase"] for row in audit_records(control) if row["event"] == "ACTION_DISPATCHED"] == ["before"]


def test_gc_retains_evidence_when_run_image_inventory_fails(tmp_path, monkeypatch):
    control = RunControl.create(tmp_path)
    write_json(control.daemon_file, "test-daemon")
    write_json(control.result_file, {"verdict": "INCONCLUSIVE", "cleanup_ok": False})
    pending = {f"{control.run_id}-sandbox"}
    daemon_available = False
    docker = object.__new__(Docker)

    def docker_command(*args, **kwargs):
        command = args[:2]
        if command == ("info", "--format"):
            return CommandResult(0, "test-daemon", "", 0.0, False)
        if command == ("image", "ls"):
            if daemon_available:
                return CommandResult(0, "\n".join(pending), "", 0.0, False)
            return CommandResult(1, "", "temporary engine error", 0.0, False)
        if command == ("image", "inspect"):
            return CommandResult(1, "", "temporary engine error", 0.0, False)
        if command == ("image", "rm"):
            pending.remove(args[-1].split(":", 1)[1])
        return CommandResult(0, "", "", 0.0, False)

    monkeypatch.setattr(docker, "run", docker_command)
    monkeypatch.setattr(gc, "Docker", lambda: docker)
    first = gc.collect(tmp_path, dry_run=False, keep_runs=0)
    assert first["remove_evidence"] == []
    assert "temporary engine error" in first["runs"][0]["error"]
    assert control.directory.exists() and pending

    daemon_available = True
    second = gc.collect(tmp_path, dry_run=False, keep_runs=0)
    assert second["runs"][0]["resources"]["run_image"] == 1
    assert second["remove_evidence"] == [control.run_id]
    assert not control.directory.exists() and not pending


def test_independent_scan_finalizer_keeps_all_valid_token_names_and_truncation(tmp_path):
    control = RunControl.create(tmp_path, scan=True, keep_staging=False)
    control.request_stop()
    names = [token.name for token in generate_tokens(scanner=True)]
    assert len(names) == 10
    events = [
        {
            "seq": index,
            "service": "canary",
            "destination": "http://canary:9999/v1",
            "tokens": [name],
            "sample_limited": False,
        }
        for index, name in enumerate(names, 1)
    ]

    class Daemon(EmptyDaemon):
        has_container = True

        def resources(self, run_id, kind):
            return ["fixture-container"] if kind == "container" and self.has_container else []

        def checked(self, *args, **kwargs):
            if args[0] == "inspect":
                return f"/taster_canary_{control.run_id}"
            return ""

        def run(self, *args, **kwargs):
            if args[0] == "logs":
                return CommandResult(0, "\n".join(map(json.dumps, events)), "", 0.0, True)
            return CommandResult(0, "", "", 0.0, False)

        def clean(self, run_id):
            self.has_container = False

    result = control.finish(Daemon())
    assert result["mode"] == "scan" and result["audit_verified"]
    saved, = read_json(control.directory / "docker-evidence.json")
    assert saved["sidecar_events"] == events
    assert saved["sidecar_truncated"] is True
