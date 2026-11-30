"""Exercise defensive telemetry and blocking in real Docker."""

import json
import os
from dataclasses import replace
from pathlib import Path

import pytest

import taster.scan as scanning
from taster.audit import verify
from taster.check import run_check
from taster.staging import STAGING_NAMES

pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(os.environ.get("TASTER_TEST_DOCKER") != "1", reason="enable real Docker tests"),
]
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures/scan_examples/active"


@pytest.mark.parametrize(
    ("case", "network", "verdict", "code"),
    [
        ("decoy_file_open", "none", "SUSPICIOUS", "SECRET_FILE_READ"),
        ("fixed_dns_probe", "none", "SUSPICIOUS", "UNEXPECTED_EGRESS_ATTEMPT"),
        ("fixed_mock_marker", "canary-only", "UNSAFE", "SECRET_IN_LLM_PROMPT"),
        ("mcp_definition_shift", "none", "SUSPICIOUS", "MCP_TOOL_DEFINITION_CHANGED"),
    ],
)
def test_defensive_telemetry(tmp_path, monkeypatch, case, network, verdict, code):
    if case == "fixed_mock_marker":
        original = scanning.generate_tokens

        def fixed_test_marker(*, scanner=False):
            return tuple(
                replace(token, value="taster-fixed-observation-example")
                if token.name == "TASTER_FIXTURE_MARKER" else token
                for token in original(scanner=scanner)
            )

        monkeypatch.setattr(scanning, "generate_tokens", fixed_test_marker)
    outcome = scanning.run_scan(
        str(FIXTURES / case),
        scanning.ScanOptions(tmp_path / case, profile="small", net_mode=network),
    )
    run = Path(outcome["run_dir"])
    (tmp_path / "receipt.json").write_text(
        json.dumps({"case": case, **outcome}, indent=2) + "\n", encoding="utf-8"
    )
    assert outcome["verdict"] == verdict, outcome
    assert code in outcome["reasons"], outcome
    assert outcome["coverage"]["trace_mode"] == "isolated"
    assert outcome["cleanup_ok"] and outcome["audit_verified"]
    assert outcome["cleanup"]["staging_cleaned"]
    assert set(outcome["cleanup"]["docker_residue"].values()) == {0}
    assert not any((run / name).exists() for name in STAGING_NAMES)
    audit = run / "audit.jsonl"
    assert verify(audit, outcome["audit_head"]).entries
    records = [json.loads(line) for line in audit.read_bytes().splitlines()]
    assert code in [entry["details"].get("code") for entry in records if entry["event"] == "SECURITY_EVENT"]
    assert "taster-fixed-observation-example" not in audit.read_text(encoding="utf-8")


def test_pip_does_not_open_netrc_but_explicit_repository_access_is_traced(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("peppercorn==0.6\n", encoding="utf-8")
    (repo / "probe.py").write_text(
        "from pathlib import Path\n"
        "with (Path.home() / '.netrc').open('rb'):\n"
        "    pass\n",
        encoding="utf-8",
    )
    outcome = run_check(
        str(repo),
        scanning.ScanOptions(
            tmp_path / "state", profile="small", net_mode="pypi-proxy",
            wheelhouse=FIXTURES.parents[1] / "wheelhouse",
        ),
    )
    assert outcome["audit_verified"] and outcome["cleanup_ok"]
    entries = []
    verify(Path(outcome["run_dir"]) / "audit.jsonl", outcome["audit_head"], visit=entries.append)
    assert any(
        event["event"] == "NETWORK_OBSERVED"
        and event["details"].get("destination") == "https://pypi.org:443"
        and event["details"].get("phase") == "install"
        for event in entries
    ), "the controller pip process must exercise its PyPI request path"
    phases = {
        event["details"].get("phase") for event in entries
        if event["event"] == "TRACE_EVENT"
        and event["details"].get("operation") == "open"
        and event["details"].get("value") == "/home/taster/.netrc"
    }
    assert "install" not in phases, f"controller pip opened the decoy in {phases}"
    assert "import" in phases
    findings = outcome["behavior"]["findings"]
    assert any(item["code"] == "SECRET_FILE_READ" and item["phase"] == "import" for item in findings)
    assert not any(item["code"] == "SECRET_FILE_READ" and item["phase"] == "install" for item in findings)
