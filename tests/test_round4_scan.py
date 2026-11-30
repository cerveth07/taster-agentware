import json
from types import SimpleNamespace

import pytest

import taster.scan as scanning
from taster.kill_switch import RunControl, Stopped
from taster.models import SecurityEvent
from taster.sandbox.docker_runner import CommandResult


@pytest.fixture
def scanner(tmp_path):
    return scanning.Scanner(RunControl.create(tmp_path, scan=True), scanning.ScanOptions(tmp_path))


def test_high_severity_observation_is_admitted_when_regular_evidence_is_full(scanner):
    scanner.events.extend(SecurityEvent(code=f"TEST_{index}", phase="import") for index in range(128))
    with pytest.raises(scanning.ScanIncomplete, match="TRACE_EVIDENCE_LIMIT"):
        scanner.record(SecurityEvent(code="ANOTHER_TEST", phase="import"))
    with pytest.raises(Stopped, match="TEST_HIGH"):
        scanner.record(SecurityEvent(code="TEST_HIGH", phase="import", unsafe=True))
    assert scanner.control.stop_marker()["reason"] == "TEST_HIGH"
    assert scanner.result("TRACE_EVIDENCE_LIMIT")["verdict"] == "UNSAFE"


def test_egress_evidence_is_bounded_per_phase_without_lowering_verdict(scanner):
    for index in range(1, 130):
        scanner.record(SecurityEvent(
            code="UNEXPECTED_EGRESS_ATTEMPT", phase="import", destination=f"192.0.2.{index}",
        ))
    scanner.record(SecurityEvent(
        code="UNEXPECTED_EGRESS_ATTEMPT", phase="tests", destination="192.0.2.1",
    ))
    result = scanner.result("TRACE_EVIDENCE_LIMIT")
    assert result["verdict"] == "SUSPICIOUS"
    assert result["reasons"] == ("UNEXPECTED_EGRESS_ATTEMPT", "TRACE_EVIDENCE_LIMIT")
    assert len(result["security_events"]) == 2
    assert result["coverage"]["egress_samples"] == {
        "import": [f"192.0.2.{index}" for index in range(1, 17)], "tests": ["192.0.2.1"],
    }
    with pytest.raises(Stopped, match="SECRET_IN_LLM_PROMPT"):
        scanner.record(SecurityEvent(code="SECRET_IN_LLM_PROMPT", phase="tests", unsafe=True))
    assert scanner.result("TRACE_EVIDENCE_LIMIT")["verdict"] == "UNSAFE"


def test_network_classification_survives_failure_to_append_observation(scanner, monkeypatch):
    original = scanner.control.audit.append

    def append(event, **details):
        if event == "NETWORK_OBSERVED":
            raise OSError("simulated full audit disk")
        return original(event, **details)

    monkeypatch.setattr(scanner.control.audit, "append", append)
    with pytest.raises(OSError, match="simulated full audit disk"):
        scanner.network({
            "seq": 1, "service": "canary", "destination": None, "tokens": ["TASTER_FIXTURE_MARKER"],
            "request_format": "chat", "tool_count": 0, "status": 400, "tool_selected": False,
            "auth_tokens": [], "body_tokens": ["TASTER_FIXTURE_MARKER"], "non_auth_tokens": [],
            "sample_limited": False,
        }, "import")
    assert scanner.control.stop_marker()["reason"] == "SECRET_IN_LLM_PROMPT"
    assert scanner.result("ENVIRONMENT_ERROR")["verdict"] == "UNSAFE"


def test_first_proxy_overflow_classification_precedes_coverage_gap(scanner):
    with pytest.raises(Stopped):
        scanner.network({
            "seq": 1, "service": "proxy", "destination": None, "tokens": ["TASTER_FIXTURE_MARKER"],
            "sample_limited": True, "allowed": False,
        }, "install")
    assert scanner.control.stop_marker()["reason"] == "INSTALLATION_CREDENTIAL_NETWORK"


TRACE_START = 'strace: Process 21 attached\nexecve("/usr/bin/true", ["true"], 0x1) = 0\n'
RECORD_ONLY_INPUT = 'openat(AT_FDCWD, "/tmp/test-inert-proof", O_RDONLY) = 3\n'
FAKE_CONNECT = 'connect(3, {sa_family=AF_INET, sin_addr=inet_addr("192.0.2.25")}, 16) = -1\n'


def test_interrupted_tracer_keeps_valid_prefix_and_indicates_gap(scanner):
    scanner.credential_paths = ["/tmp/test-inert-proof"]
    with pytest.raises(scanning.ScanIncomplete, match="TRACE_UNAVAILABLE"):
        scanner.observe_trace(CommandResult(124, "", TRACE_START + RECORD_ONLY_INPUT, 0, False), "import")
    assert scanner.coverage["trace_interrupted"]
    assert [event.code for event in scanner.events] == ["SECRET_FILE_READ", "TRACE_INTERRUPTED"]
    records = [json.loads(line) for line in (scanner.control.directory / "audit.jsonl").read_bytes().splitlines()]
    assert any(item["event"] == "TRACE_SUMMARY" and item["details"]["trace_limited"] for item in records)


def test_trace_does_not_join_two_commands_that_share_the_same_phase(scanner):
    scanner.credential_paths = ["/tmp/test-inert-proof"]
    for trace in (RECORD_ONLY_INPUT, FAKE_CONNECT):
        scanner.observe_trace(CommandResult(0, "", TRACE_START + trace, 0, False), "import")
    assert [event.code for event in scanner.events] == ["SECRET_FILE_READ", "UNEXPECTED_EGRESS_ATTEMPT"]
    assert scanner.control.stop_marker() is None


@pytest.mark.parametrize(("pytest_exit", "inventory_truncated", "reason"), [
    (2, False, "BASELINE_INCOMPLETE"), (5, False, "BASELINE_INCOMPLETE"),
    (0, True, "BASELINE_INCOMPLETE"), (0, False, None), (1, False, None),
])
def test_scan_baseline_requires_test_execution_and_complete_inventory(
    scanner, monkeypatch, pytest_exit, inventory_truncated, reason,
):
    metadata = SimpleNamespace(
        has_tests=True, inventory_truncated=False, has_src_layout=False, import_root="module",
        policy=SimpleNamespace(entrypoints=()), declared=(), has_package=False,
    )

    class Sandbox:
        def guest(self, verb, *args):
            if verb == "list":
                return {"entries": ["module.py"], "truncated": inventory_truncated}
            if verb == "fingerprint":
                return {"files": {}} if args else {}
            return False

        def exec(self, *args, **options):
            return CommandResult(0, "", "", 0, False)

    class Executor:
        def __init__(self, sandbox, metadata):
            pass

        def bootstrap(self):
            pass

        def apply(self, action, seconds):
            return CommandResult(pytest_exit if action.kind == "run_command" else 0, "", "", 0, False)

    monkeypatch.setattr(scanning, "_repository_facts", lambda sandbox: metadata)
    monkeypatch.setattr(scanning, "Executor", Executor)
    scanner.sandbox = Sandbox()
    assert scanner.baseline() == reason
    assert scanner.coverage["tests_run"]
    assert scanner.coverage["tests_completed"] == (pytest_exit in {0, 1})
    assert scanner.coverage["inventory_truncated"] == inventory_truncated
    assert (scanner.result(reason)["reason"] == "BASELINE_COMPLETE") == (reason is None)


def test_mcp_partial_handshake_has_separate_scan_stage_count(scanner, monkeypatch):
    remote = {"mcpServers": {"plain": {"command": "python", "args": ["-m", "fixture"]}}}

    class Sandbox:
        def guest(self, verb, path):
            return path == "mcp.json" if verb == "exists" else {"text": json.dumps(remote), "truncated": False}

        def exec(self, *args, **options):
            return CommandResult(1, json.dumps({"progress": {"version": "2025-11-25", "tool_count": 1}}), "", 0, False)

    scanner.sandbox = Sandbox()
    monkeypatch.setattr(scanning, "evaluate", lambda *_: None)
    scanner.inspect_mcp(SimpleNamespace(policy=None))
    coverage = scanner.result("BASELINE_PROTOCOL_COVERAGE_INCOMPLETE")["coverage"]
    assert coverage["mcp_servers_started"] == 0 and coverage["mcp_tools_listed"] == 0
    assert coverage["mcp_stages"] == {
        "installed": False, "entrypoints": 0, "handshake": 1, "tools_listed": 1, "tools_executed": 0,
    }
