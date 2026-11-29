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
