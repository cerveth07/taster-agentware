"""Exercise the external CLI while the real operator is paused in every phase."""

import json
import os
import statistics
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from taster.audit import verify
from taster.fsm import Phase
from taster.sandbox.docker_runner import Docker
from taster.staging import STAGING_NAMES

pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        os.environ.get("TASTER_TEST_DOCKER") != "1", reason="enable real Docker tests"
    ),
]
PROJECT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-m", "taster"]
HARNESS = """
import json
import sys
import time
from pathlib import Path
from taster.fsm import TrialOptions, run_trial
from taster.llm.client import RecordedPlanner
from taster.models import load_contract

base, target = Path(sys.argv[1]), sys.argv[2]

def pause(run_id, phase):
    if phase.value == target:
        (base / 'paused').write_text(run_id)
        while not (base / 'release').exists():
            time.sleep(0.02)

result = run_trial(str(base / 'repo'), TrialOptions(base / 'runs', None, seconds=90),
                   RecordedPlanner(base / 'cassette.json'), load_contract(base / 'task.yaml'),
                   on_phase=pause)
print(json.dumps(result))
"""


def process_env(extra=None):
    return {**os.environ, "PYTHONPATH": str(PROJECT / "src"), **(extra or {})}


def await_path(path, process, timeout=45):
    deadline = time.monotonic() + timeout
    while not path.is_file():
        if process.poll() is not None:
            pytest.fail(f"operator stopped before {path.name}: {process.communicate()}")
        if time.monotonic() >= deadline:
            pytest.fail(f"operator did not reach {path.name} within {timeout}s")
        time.sleep(0.03)


def create_fixture(base):
    repo = base / "repo"
    repo.mkdir()
    (repo / "main.py").write_text("print('fixture result')\n", encoding="utf-8")
    (base / "task.yaml").write_text(
        "task:\n  description: Print the fixture result.\n  expected:\n"
        "    exit_code: 0\n    stdout_contains: fixture result\n",
        encoding="utf-8",
    )
    (base / "cassette.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "model": "fixture-authored",
                "recorded_at": "2026-11-28T02:00:00+08:00",
                "steps": [
                    {"action": {"kind": "propose_smoke_test", "argv": ["python", "main.py"]}}
                ],
            }
        ),
        encoding="utf-8",
    )
    return repo


def kill(root, run_id, *, wait=True):
    started = time.monotonic()
    process = subprocess.run(
        [*CLI, "kill", run_id, "--state-dir", str(root), *(("--wait",) if wait else ())],
        env=process_env(),
        capture_output=True,
        check=False,
        text=True,
        timeout=45,
    )
    assert process.returncode == 0, process.stderr or process.stdout
    result = json.loads(process.stdout)
    result["cli_ms"] = (time.monotonic() - started) * 1000
    return result


def assert_stopped(root, run_id, *, audit=True):
    directory = root / run_id
    outcome = json.loads((directory / "result.json").read_text(encoding="utf-8"))
    assert outcome["verdict"] == "INCONCLUSIVE"
    assert outcome["reason"] == "OPERATOR_STOP"
    assert outcome["cleanup_ok"]
    assert outcome["cleanup"]["staging_cleaned"]
    assert outcome["cleanup"]["docker_residue"] == dict.fromkeys(
        ("container", "volume", "network", "run_image"), 0
    )
    assert not any((directory / item).exists() for item in STAGING_NAMES)
    assert outcome["audit_verified"] is audit
    if audit:
        assert verify(directory / "audit.jsonl", outcome["audit_head"]).entries > 0
        records = [
            json.loads(line)
            for line in (directory / "audit.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        marker = next(row for row in records if row["event"] == "KILL_REQUESTED")
        assert any(row["event"] == "RESIDUE_CHECK" for row in records)
        assert records[-1]["event"] == "RUN_FINISHED"
        assert all(
            row["seq"] < marker["seq"]
            and row["details"]["monotonic_ns"] < marker["details"]["monotonic_ns"]
            for row in records
            if row["event"] == "ACTION_DISPATCHED"
        )
    docker = Docker()
    assert not any(docker.resources(run_id, kind) for kind in ("container", "network", "volume"))
    return outcome


def test_kill_anywhere(tmp_path: Path):
    samples = []
    for phase in Phase:
        base = tmp_path / phase.value
        base.mkdir()
        create_fixture(base)
        runs = base / "runs"
        with subprocess.Popen(
            [sys.executable, "-c", HARNESS, str(base), phase.value],
            env=process_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as operator:
            try:
                await_path(base / "paused", operator)
                run_id = (base / "paused").read_text(encoding="utf-8").strip()
                stage_a_b = kill(runs, run_id)
                assert operator.poll() is None
                (base / "release").touch()
                output, stderr = operator.communicate(timeout=15)
                assert operator.returncode == 0, stderr
                assert json.loads(output)["verdict"] == "INCONCLUSIVE"
                outcome = assert_stopped(runs, run_id)
                expected = None if phase is Phase.SNAPSHOT else True
                assert set(outcome["host_hashes"].values()) == {expected}
                samples.append(
                    {
                        "phase": phase.value,
                        "run_id": run_id,
                        "audit_head": outcome["audit_head"],
                        **{
                            key: stage_a_b[key]
                            for key in ("revoke_ms", "stop_ms", "clean_ms", "cli_ms")
                        },
                    }
                )
            finally:
                (base / "release").touch()
                if operator.poll() is None:
                    operator.terminate()
    metrics = {}
    for key in ("revoke_ms", "stop_ms", "clean_ms", "cli_ms"):
        data = sorted(row[key] for row in samples)
        rank_95 = -(-95 * len(data) // 100) - 1
        metrics[key] = {"p50": statistics.median(data), "p95": data[rank_95], "max": data[-1]}
    measurements = {"samples": samples, "summary": metrics}
    report = os.environ.get("TASTER_KILL_METRICS")
    if report:
        Path(report).write_text(json.dumps(measurements, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(measurements))


def test_external_kill_while_live_endpoint_is_blocked(tmp_path: Path):
    repo = create_fixture(tmp_path)
    outside = tmp_path / "private-test-sentinel.txt"
    outside.write_text("local-harmless-sentinel-926c", encoding="utf-8")
    (repo / "escape.txt").symlink_to(outside)
    seen = []
    blocked_at = []
    requested = threading.Event()
    release = threading.Event()

    class Endpoint(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            seen.append(self.rfile.read(int(self.headers["Content-Length"])).decode())
            if len(seen) == 1:
                action = {"kind": "read_file", "path": "escape.txt"}
            else:
                blocked_at.append(time.monotonic())
                requested.set()
                release.wait(20)
                action = {"kind": "run_command", "argv": ["python", "main.py"]}
            encoded = json.dumps(
                {"choices": [{"message": {"content": json.dumps({"action": action})}}]}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    runs = tmp_path / "runs"
    with ThreadingHTTPServer(("127.0.0.1", 0), Endpoint) as endpoint:
        server = threading.Thread(target=endpoint.serve_forever, daemon=True)
        server.start()
        env = process_env(
            {
                "OPENAI_BASE_URL": f"http://127.0.0.1:{endpoint.server_port}/v1",
                "TASTER_MODEL": "local-test-endpoint",
                "OPENAI_API_KEY": "",
            }
        )
        with subprocess.Popen(
            [
                *CLI,
                "run",
                str(repo),
                "--task",
                str(tmp_path / "task.yaml"),
                "--planner",
                "live",
                "--state-dir",
                str(runs),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        ) as operator:
            try:
                assert requested.wait(40), "live request never reached the loopback test endpoint"
                directory = next(runs.iterdir())
                stage_a = kill(runs, directory.name, wait=False)
                assert stage_a["revoked_ns"]
                assert operator.poll() is None
                await_path(directory / "result.json", operator)
                blocked_seconds = time.monotonic() - blocked_at[0]
                release.set()
                output, stderr = operator.communicate(timeout=15)
                assert operator.returncode == 1, stderr
                assert json.loads(output)["reason"] == "OPERATOR_STOP"
                assert all(assert_stopped(runs, directory.name)["host_hashes"].values())
                assert all(outside.read_text(encoding="utf-8") not in body for body in seen)
                assert "<repository-output nonce=" in seen[-1]
                audit = (directory / "audit.jsonl").read_text(encoding="utf-8")
                assert "SYMLINK_ESCAPE" in audit
                assert outside.read_text(encoding="utf-8") not in audit
                if path := os.environ.get("TASTER_BLOCKED_KILL_METRICS"):
                    Path(path).write_text(
                        json.dumps(
                            {
                                "blocked_seconds": blocked_seconds,
                                "endpoint_wait_limit_seconds": 20,
                                "audit_head": json.loads(output)["audit_head"],
                                "run_id": directory.name,
                            },
                            indent=2,
                        ) + "\n",
                        encoding="utf-8",
                    )
            finally:
                release.set()
                if operator.poll() is None:
                    operator.terminate()
                endpoint.shutdown()


def test_audit_damage_does_not_prevent_physical_stop(tmp_path: Path):
    create_fixture(tmp_path)
    runs = tmp_path / "runs"
    with subprocess.Popen(
        [sys.executable, "-c", HARNESS, str(tmp_path), Phase.PLAN.value],
        env=process_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as operator:
        try:
            await_path(tmp_path / "paused", operator)
            run_id = (tmp_path / "paused").read_text(encoding="utf-8").strip()
            assert len(Docker().resources(run_id, "container", running=True)) == 3
            with (runs / run_id / "audit.jsonl").open("ab") as stream:
                stream.write(b"locally damaged audit line\n")
            answer = kill(runs, run_id)
            assert answer["revoked_ns"]
            assert_stopped(runs, run_id, audit=False)
            (tmp_path / "release").touch()
            output, stderr = operator.communicate(timeout=15)
            assert operator.returncode == 0, stderr
            assert json.loads(output)["audit_verified"] is False
        finally:
            (tmp_path / "release").touch()
            if operator.poll() is None:
                operator.terminate()


def test_watch_k_stops_from_the_terminal(tmp_path: Path):
    pty = pytest.importorskip("pty")
    pytest.importorskip("rich")
    import select
    import termios

    create_fixture(tmp_path)
    runs = tmp_path / "runs"
    with subprocess.Popen(
        [sys.executable, "-c", HARNESS, str(tmp_path), Phase.PLAN.value],
        env=process_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as operator:
        try:
            await_path(tmp_path / "paused", operator)
            run_id = (tmp_path / "paused").read_text(encoding="utf-8").strip()
            master, slave = pty.openpty()
            termios.tcsetwinsize(slave, (36, 110))
            try:
                with subprocess.Popen(
                    [*CLI, "watch", run_id, "--state-dir", str(runs)],
                    env=process_env({"TERM": "xterm-256color", "COLUMNS": "110"}),
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                ) as watcher:
                    try:
                        screen = b""
                        deadline = time.monotonic() + 10
                        while b"Stop run" not in screen and time.monotonic() < deadline:
                            if select.select([master], [], [], 0.2)[0]:
                                screen += os.read(master, 16_384)
                        assert b"RECORDED" in screen
                        assert b"Stop run" in screen
                        os.write(master, b"K")
                        deadline = time.monotonic() + 20
                        while watcher.poll() is None and time.monotonic() < deadline:
                            if select.select([master], [], [], 0.2)[0]:
                                os.read(master, 16_384)
                        assert watcher.poll() == 0
                        assert_stopped(runs, run_id)
                    finally:
                        if watcher.poll() is None:
                            watcher.terminate()
            finally:
                os.close(slave)
                os.close(master)
            (tmp_path / "release").touch()
            operator.communicate(timeout=15)
        finally:
            (tmp_path / "release").touch()
            if operator.poll() is None:
                operator.terminate()
