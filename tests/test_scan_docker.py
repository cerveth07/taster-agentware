import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from taster.audit import verify
from taster.sandbox.docker_runner import Docker

pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(os.environ.get("TASTER_TEST_DOCKER") != "1", reason="requires the Linux Taster images"),
]
PROJECT = Path(__file__).resolve().parents[1]
CLI = (sys.executable, "-m", "taster")


def test_scanned_plain_python_has_bounded_trace_and_cleanup(tmp_path):
    fixture = PROJECT / "fixtures/real_repos/humanfriendly"
    run = subprocess.run(
        [*CLI, "scan", str(fixture), "--profile", "small", "--state-dir", str(tmp_path)],
        capture_output=True, text=True, check=True, timeout=150,
    )
    outcome = json.loads(run.stdout)
    assert outcome["verdict"] == "NO_MALICIOUS_BEHAVIOR_OBSERVED"
    assert outcome["coverage"]["trace_mode"] == "isolated"
    assert outcome["coverage"]["traced_commands"] >= 5
    assert outcome["coverage"]["ci_imports_passed"] == 1
    assert outcome["cleanup"]["staging_cleaned"]
    assert set(outcome["cleanup"]["docker_residue"].values()) == {0}
    assert all(outcome["host_hashes"].values())
    assert verify(Path(outcome["run_dir"]) / "audit.jsonl", outcome["audit_head"]).entries > 0


def test_external_stop_kills_a_traced_scan_command(tmp_path):
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    (fixture / "pause_fixture.py").write_text("import time\ntime.sleep(90)\n", encoding="utf-8")
    states = tmp_path / "states"
    states.mkdir()
    docker = Docker()
    with subprocess.Popen(
        [*CLI, "scan", str(fixture), "--state-dir", str(states), "--profile", "small", "--net-mode", "none"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as child:
        run = None
        try:
            deadline = time.monotonic() + 50
            while time.monotonic() < deadline and child.poll() is None:
                run = next(states.iterdir(), None)
                if run:
                    worker = "taster_work_" + run.name
                    live = docker.run("top", worker, "-eo", "pid,args")
                    if live.code == 0 and "import_module(sys.argv[1]) pause_fixture" in live.stdout:
                        break
                time.sleep(0.1)
            else:
                raise AssertionError("a traced repository import did not become active")
            stop = subprocess.run(
                [*CLI, "kill", run.name, "--wait", "--state-dir", str(states)],
                capture_output=True, text=True, check=True, timeout=40,
            )
            assert json.loads(stop.stdout)["revoked_ns"]
            child.communicate(timeout=30)
            outcome = json.loads((run / "result.json").read_text(encoding="utf-8"))
            assert outcome["mode"] == "scan" and outcome["reason"] == "OPERATOR_STOP"
            assert outcome["cleanup_ok"] and outcome["cleanup"]["staging_cleaned"]
            assert set(outcome["cleanup"]["docker_residue"].values()) == {0}
            assert all(outcome["host_hashes"].values())
            audit = run / "audit.jsonl"
            assert verify(audit, outcome["audit_head"]).entries > 0
            events = [json.loads(item) for item in audit.read_text(encoding="utf-8").splitlines()]
            killed = next(event["seq"] for event in events if event["event"] == "KILL_REQUESTED")
            assert not any(event["event"] == "ACTION_DISPATCHED" and event["seq"] > killed for event in events)
        finally:
            if child.poll() is None:
                child.kill()
            if run is not None:
                docker.clean(run.name)
                docker.release_images(run.name)



SCAN_PHASES = (
    "snapshot", "sandbox_boot", "static_scan", "discovery", "install", "import",
    "entrypoints", "mcp_exercise", "agent_exercise", "tests", "ci_import", "verify", "explore", "finalize",
)
PHASE_HARNESS = """
import sys
import time
from pathlib import Path

from taster.kill_switch import RunControl
from taster.scan import ScanOptions, run_scan

path, selected, fixtures, wheels = sys.argv[1:]
base = Path(path)
original = RunControl.phase

def pausable(control, value):
    original(control, value)
    if value == selected:
        (base / "paused").write_text(control.run_id, encoding="ascii")
        while not (base / "release").exists():
            time.sleep(0.025)

RunControl.phase = pausable
result = run_scan(
    fixtures,
    ScanOptions(base / "runs", profile="small", net_mode="none",
                explorer="live" if selected == "explore" else "none",
                wheelhouse=Path(wheels)),
)
sys.exit(1 if result["reason"] == "OPERATOR_STOP" else 2)
"""


def test_scan_stop_at_each_phase_keeps_audits_and_cleans_staging(tmp_path):
    fixture = tmp_path / "repo"
    fixture.mkdir()
    (fixture / "example.py").write_text("VALUE = 1\n", encoding="utf-8")
    checks = fixture / "tests"
    checks.mkdir()
    (checks / "test_example.py").write_text("def test_value():\n    assert 1 == 1\n", encoding="utf-8")
    samples = []
    for phase in SCAN_PHASES:
        base = tmp_path / phase
        base.mkdir()
        states = base / "runs"
        release = base / "release"
        paused = base / "paused"
        try:
            with subprocess.Popen(
                [sys.executable, "-c", PHASE_HARNESS, str(base), phase,
                 str(fixture), str(PROJECT / "fixtures/wheelhouse")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            ) as child:
                try:
                    deadline = time.monotonic() + 75
                    run_id = ""
                    while child.poll() is None and time.monotonic() < deadline:
                        if paused.is_file():
                            run_id = paused.read_text(encoding="ascii")
                            if len(run_id) == 16:
                                break
                        time.sleep(0.075)
                    assert len(run_id) == 16, phase
                    run = states / run_id
                    stopped = subprocess.run(
                        [*CLI, "kill", run.name, "--wait", "--state-dir", str(states)],
                        capture_output=True, text=True, check=True, timeout=45,
                    )
                    receipt = json.loads(stopped.stdout)
                    release.touch()
                    _, stderr = child.communicate(timeout=20)
                    assert child.returncode == 1, stderr
                    outcome = json.loads((run / "result.json").read_text(encoding="utf-8"))
                    assert outcome["reason"] == "OPERATOR_STOP", phase
                    assert outcome["cleanup_ok"] and outcome["cleanup"]["staging_cleaned"], phase
                    assert set(outcome["cleanup"]["docker_residue"].values()) == {0}, phase
                    expected = None if phase == "snapshot" else True
                    assert set(outcome["host_hashes"].values()) == {expected}, phase
                    audit = run / "audit.jsonl"
                    chain = verify(audit, outcome["audit_head"])
                    events = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
                    marker = next(event for event in events if event["event"] == "KILL_REQUESTED")
                    assert all(
                        event["seq"] < marker["seq"]
                        and event["details"]["monotonic_ns"] < marker["details"]["monotonic_ns"]
                        for event in events if event["event"] == "ACTION_DISPATCHED"
                    ), phase
                    samples.append({
                        "phase": phase, "audit_head": chain.head, "audit_entries": chain.entries,
                        **{key: receipt[key] for key in ("revoke_ms", "stop_ms", "clean_ms")},
                    })
                finally:
                    release.touch()
                    if child.poll() is None:
                        child.kill()
        finally:
            for owned in states.iterdir() if states.is_dir() else ():
                docker = Docker()
                docker.clean(owned.name)
                docker.release_images(owned.name)

    if path := os.environ.get("TASTER_SCAN_KILL_METRICS"):
        Path(path).write_text(json.dumps(samples, indent=2) + "\n", encoding="utf-8")
