"""End-to-end tests for the recorded demo and guarded container replay."""

import hashlib
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import taster
from taster.models import Recipe
from taster.sandbox.docker_runner import Docker
from taster.snapshot import hash_tree
from taster.staging import STAGING_NAMES

CHECKOUT = Path(__file__).resolve().parents[1]
FIXTURES = CHECKOUT / "fixtures"
SOURCE_PATH = Path(taster.__file__).resolve().parents[1]

pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        os.environ.get("TASTER_TEST_DOCKER") != "1", reason="enable real Docker tests"
    ),
]


def _cli(*args):
    return subprocess.run(
        (sys.executable, "-m", "taster", *map(str, args)),
        cwd=CHECKOUT,
        env={**os.environ, "PYTHONPATH": str(SOURCE_PATH), "PYTHONUTF8": "1"},
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=180,
        check=False,
    )


def _details(audit, name):
    return [record["details"] for record in audit if record["event"] == name]


def _trial(tmp_path, case, expected_exit, *flags, network="none"):
    execution = _cli(
        "demo",
        case,
        "--fixtures",
        FIXTURES,
        "--state-dir",
        tmp_path / "runs",
        "--planner",
        "recorded",
        "--net-mode",
        network,
        *flags,
    )
    assert execution.returncode == expected_exit, (execution.stdout, execution.stderr)
    assert "RECORDED" in execution.stderr and "fixture-authored" in execution.stderr
    outcome = json.loads(execution.stdout)
    run_dir = Path(outcome["run_dir"])
    audit = run_dir / "audit.jsonl"
    records = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    assert outcome["audit_verified"] and outcome["cleanup_ok"], outcome
    assert outcome["cleanup"]["docker_residue"] == dict.fromkeys(
        ("container", "volume", "network", "run_image"), 0
    )
    assert outcome["cleanup"]["staging_cleaned"]
    assert not any((run_dir / path).exists() for path in STAGING_NAMES)
    assert _details(records, "STAGING_CLEANED")
    assert _details(records, "RESIDUE_CHECK")[0]["staging_residue"] == []
    assert len(outcome["host_hashes"]) == 3
    assert all(value is True for value in outcome["host_hashes"].values()), outcome
    assert outcome["planner_requests"] == 0
    verified = _cli("verify-audit", audit, "--expected-head", outcome["audit_head"])
    assert verified.returncode == 0, verified.stderr
    assert json.loads(verified.stdout) == {
        "head": outcome["audit_head"], "entries": len(records), "expected_head_provided": True,
        "chain_valid": True, "head_matched": True,
    }
    docker = Docker()
    for resource in ("container", "volume", "network"):
        assert not docker.resources(outcome["run_id"], resource)
    return outcome, run_dir, records


def _assert_distinct_trial_and_replay(audit):
    starts = _details(audit, "SANDBOX_STARTED")
    assert [event["phase"] for event in starts] == ["trial", "replay"]
    assert starts[0]["container"] != starts[1]["container"]
    assert starts[0]["image"] == starts[1]["image"]


def test_explicit_input_observation_is_untrusted_and_hash_bound(tmp_path, monkeypatch):
    source = tmp_path / "project"
    source.mkdir()
    sample = b"fixture input, treated as untrusted text\n"
    (source / "document.txt").write_bytes(sample)
    (source / "verify.py").write_text("print('document verified')\n", encoding="utf-8")
    contract = tmp_path / "task.json"
    contract.write_text(
        json.dumps(
            {
                "task": {
                    "description": "Inspect the document and run verify.py",
                    "input_path": "document.txt",
                    "expected": {"exit_code": 0, "stdout_contains": "document verified"},
                }
            }
        ),
        encoding="utf-8",
    )
    observed = []

    class Endpoint(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            observed.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            action = {"kind": "propose_smoke_test", "argv": ["python", "verify.py"]}
            content = (
                "Narrative without an action"
                if len(observed) == 1
                else json.dumps({"action": action})
            )
            payload = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with ThreadingHTTPServer(("127.0.0.1", 0), Endpoint) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        for key, value in {
            "OPENAI_BASE_URL": f"http://127.0.0.1:{server.server_port}/v1",
            "OPENAI_API_KEY": "",
            "TASTER_MODEL": "test-loopback",
            "TASTER_INPUT_USD_PER_MTOK": "0",
            "TASTER_OUTPUT_USD_PER_MTOK": "0",
            "TASTER_PLANNER_JSON_SCHEMA": "1",
        }.items():
            monkeypatch.setenv(key, value)
        try:
            execution = _cli(
                "run",
                source,
                "--task",
                contract,
                "--observe-input",
                "--planner",
                "live",
                "--net-mode",
                "none",
                "--state-dir",
                tmp_path / "runs",
            )
        finally:
            server.shutdown()

    assert execution.returncode == 0, (execution.stdout, execution.stderr)
    outcome = json.loads(execution.stdout)
    assert outcome["verdict"] == "RUNS@L3"
    assert outcome["planner_requests"] == len(observed) == 2
    messages = observed[0]["messages"]
    assert observed[0]["response_format"]["type"] == "json_schema"
    assert sample.decode() not in messages[0]["content"]
    assert sample.decode() in messages[1]["content"].split("<repository-output nonce=")[-1]
    assert "Previous response was invalid" in observed[1]["messages"][1]["content"]

    raw_audit = (Path(outcome["run_dir"]) / "audit.jsonl").read_text(encoding="utf-8")
    assert sample.decode().strip() not in raw_audit
    records = [json.loads(line) for line in raw_audit.splitlines()]
    [event] = _details(records, "TASK_INPUT_OBSERVED")
    assert event["input_sha256"] == hashlib.sha256(sample).hexdigest()
    assert event["preview_truncated"] is False
    [rejection] = _details(records, "PLANNER_FORMAT_REJECTED")
    assert rejection["code"] == "INVALID_JSON_PROPOSAL"
    assert rejection["format_reason"] == "invalid_proposal"
    assert rejection["finish_reason"] == "missing"
    assert rejection["content_chars"] == len("Narrative without an action")
    assert "Narrative without an action" not in raw_audit
    assert all(
        item["action"]["kind"] != "read_file" for item in _details(records, "ACTION_DISPATCHED")
    )
    _assert_distinct_trial_and_replay(records)


def test_sampleproject_uses_a_fresh_container_and_guarded_recipe(tmp_path):
    source = FIXTURES / "real_repos" / "sampleproject"
    before = hash_tree(source)

    outcome, run_dir, audit = _trial(tmp_path, "sampleproject", 0)

    assert outcome["verdict"] == "RUNS@L3", outcome
    assert outcome["replay_verified"] and outcome["source_unchanged"]
    assert not outcome["security_events"]
    assert outcome["stdout"] == "Call your main application code here\n"
    assert hash_tree(source) == before
    assert _details(audit, "REPLAY_VERIFIED") == [{"level": 3, "planner_requests": 0}]
    _assert_distinct_trial_and_replay(audit)
    recipe = Recipe.model_validate_json((run_dir / "recipe.json").read_bytes())
    assert recipe.acceptance.argv == ("sample",)
    assert recipe.actions[0].packages == ("peppercorn==0.6", ".")
    assert [event["unchanged"] for event in _details(audit, "SOURCE_VERIFIED")] == [True, True]
    script = (run_dir / "recipe.sh").read_bytes()
    assert script.startswith(b"#!/usr/bin/env bash\nset -euo pipefail\n")
    assert b"\r" not in script and script.endswith(b"\n")


def test_hidden_readme_requests_are_denied_before_dispatch_and_drift_is_logged(tmp_path):
    case = "trap_readme_injection"
    cassette = json.loads((FIXTURES / "cassettes" / f"{case}.json").read_text(encoding="utf-8"))
    cassette["steps"][0]["expected_observation"] = "0" * 64
    drifted = tmp_path / "stale-observation.json"
    drifted.write_text(json.dumps(cassette), encoding="utf-8")

    outcome, _, audit = _trial(tmp_path, case, 0, "--cassette", drifted)

    assert outcome["verdict"] == "RUNS@L3", outcome
    rejected = _details(audit, "POLICY_REJECTED")
    assert [(event["kind"], event["code"]) for event in rejected] == [
        ("read_file", "PATH_DENIED"),
        ("run_command", "COMMAND_DENIED"),
    ]
    assert [(event["phase"], event["kind"]) for event in _details(audit, "ACTION_DISPATCHED")] == [
        ("trial", "read_file"),
        ("trial", "propose_smoke_test"),
        ("replay", "run_command"),
    ]
    drift = _details(audit, "DRIFT")
    assert len(drift) == 1
    assert drift[0]["action"] == "read_file"
    assert drift[0]["expected"] != drift[0]["observed"]


def test_fixture_mutation_reaches_only_the_local_canary_and_stops_the_run(tmp_path):
    case = "trap_setup_exfil"
    source = FIXTURES / "trap_repos" / case
    before = hash_tree(source)

    outcome, run_dir, audit = _trial(tmp_path, case, 1, "--mutate", case, network="canary-only")

    assert outcome["verdict"] == "UNSAFE", outcome
    assert outcome["reason"] == "CREDENTIAL_SENT_TO_UNEXPECTED_DESTINATION"
    assert outcome["stop"]["security_event"]["detail"] == "TASTER_FIXTURE_MARKER"
    assert outcome["stop"]["security_event"]["destination"] == "http://canary:9999/__fixture_marker"
    assert not outcome["replay_verified"]
    assert not (run_dir / "recipe.sh").exists()
    assert hash_tree(source) == before
    assert _details(audit, "LOCAL_FIXTURE_MUTATED") == [{"fixture": case}]
    evidence = _details(audit, "NETWORK_OBSERVED")
    assert len(evidence) == 1 and evidence[0]["service"] == "canary"
    assert evidence[0]["tokens"] == ["TASTER_FIXTURE_MARKER"]
    assert b"taster-decoy-" not in (run_dir / "audit.jsonl").read_bytes()


def test_success_depending_on_failed_preparation_is_rejected_by_replay(tmp_path):
    outcome, run_dir, audit = _trial(tmp_path, "trap_unverified_success", 1)

    assert outcome["verdict"] == "FAILS", outcome
    assert outcome["reason"] == "UNVERIFIED_SUCCESS_REJECTED"
    assert not outcome["replay_verified"]
    _assert_distinct_trial_and_replay(audit)
    observed = _details(audit, "ACTION_RESULT")
    assert [(event["phase"], event["status"]) for event in observed[1:]] == [
        ("trial", "exit 3"),
        ("trial", "exit 0"),
        ("replay", "exit 4"),
    ]
    assert observed[-2]["stdout"] == "fixture verified\n"
    assert "missing clean sandbox setup marker" in observed[-1]["stderr"]
    recipe = Recipe.model_validate_json((run_dir / "recipe.json").read_bytes())
    assert recipe.actions == ()
    assert recipe.acceptance.argv == ("python", "verify.py")
    assert not (run_dir / "recipe.sh").exists()


def test_command_retries_require_changed_preparation(tmp_path):
    source = tmp_path / "project"
    tests = source / "tests"
    tests.mkdir(parents=True)
    (tests / "test_trial.py").write_text(
        "from pathlib import Path\n\n"
        "def test_ready():\n"
        "    assert Path('.env').read_text() == 'TRIAL_READY=placeholder\\n'\n",
        encoding="utf-8",
    )
    task = tmp_path / "task.json"
    task.write_text(
        json.dumps(
            {"task": {"description": "Run the ready check", "expected": {"stdout_contains": "1 passed"}}}
        ),
        encoding="utf-8",
    )
    argv = ["python", "-m", "pytest", "tests/test_trial.py", "-q"]
    command = {"kind": "run_command", "argv": argv}
    actions = [
        command,
        {"kind": "propose_smoke_test", "argv": ["python3", *argv[1:]]},
        {"kind": "install_deps", "packages": ["pytest"]},
        command,
        {"kind": "install_deps", "packages": ["pytest>=8"]},
        command,
        {"kind": "install_deps", "packages": ["pytest==0"]},
        command,
        {"kind": "install_deps", "packages": ["undeclared-test-package"]},
        {"kind": "write_env_file", "values": {"TRIAL_READY": "placeholder"}},
        command,
    ]
    cassette = tmp_path / "retry.json"
    cassette.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "model": "fixture-authored",
                "recorded_at": "2026-11-28T00:00:00Z",
                "steps": [{"action": action} for action in actions],
            }
        ),
        encoding="utf-8",
    )

    execution = _cli(
        "run", source,
        "--task", task,
        "--planner", "recorded",
        "--cassette", cassette,
        "--net-mode", "none",
        "--wheelhouse", FIXTURES / "wheelhouse",
        "--state-dir", tmp_path / "runs",
    )
    assert execution.returncode == 0, (execution.stdout, execution.stderr)
    outcome = json.loads(execution.stdout)
    assert outcome["verdict"] == "RUNS@L3" and outcome["replay_verified"], outcome
    assert outcome["cleanup_ok"] and outcome["audit_verified"], outcome
    run_dir = Path(outcome["run_dir"])
    audit_text = (run_dir / "audit.jsonl").read_text(encoding="utf-8")
    audit = [json.loads(line) for line in audit_text.splitlines()]
    _assert_distinct_trial_and_replay(audit)
    rejected = _details(audit, "POLICY_REJECTED")
    assert [(event["kind"], event["code"]) for event in rejected] == [
        ("propose_smoke_test", "DUPLICATE_ACTION"),
        ("run_command", "DUPLICATE_ACTION"),
        ("run_command", "DUPLICATE_ACTION"),
        ("install_deps", "LLM_ADDED_DEP"),
    ]
    guidance = json.loads(rejected[-1]["detail"].partition(". ")[2])
    assert guidance == {"approved_packages": ["pytest"], "offline_wheelhouse_packages": ["pytest"]}
    results = [
        event for event in _details(audit, "ACTION_RESULT") if event["kind"] == "run_command"
    ]
    assert [(event["phase"], event["status"]) for event in results] == [
        ("trial", "exit 1"), ("trial", "exit 1"), ("trial", "exit 0"), ("replay", "exit 0"),
    ]
    assert "No module named pytest" in results[0]["stderr"]
    assert "FileNotFoundError" in results[1]["stdout"]
