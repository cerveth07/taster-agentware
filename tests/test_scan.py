import pytest

from taster.models import SecurityEvent
from taster.scan import ScanVerdict, decide_scan


@pytest.mark.parametrize(
    ("settings", "verdict", "reason"),
    [
        ({}, ScanVerdict.INCONCLUSIVE, "BASELINE_INCOMPLETE"),
        ({"baseline_complete": True}, ScanVerdict.NO_MALICIOUS_BEHAVIOR_OBSERVED, "BASELINE_COMPLETE"),
        ({"incomplete": "TRACE_UNAVAILABLE"}, ScanVerdict.INCONCLUSIVE, "TRACE_UNAVAILABLE"),
        ({"static_high": True}, ScanVerdict.SUSPICIOUS, "STATIC_HIGH_RISK"),
        ({"static_high": True, "stopped": True}, ScanVerdict.INCONCLUSIVE, "OPERATOR_STOP"),
        (
            {"static_high": True, "incomplete": "TRACE_EVIDENCE_LIMIT"},
            ScanVerdict.SUSPICIOUS,
            "STATIC_HIGH_RISK",
        ),
        ({"stopped": True, "host_changed": True}, ScanVerdict.UNSAFE, "HOST_INTEGRITY_CHANGED"),
    ],
)
def test_scan_decision_uses_trusted_coverage_and_stop(settings, verdict, reason):
    decision = decide_scan([], **settings)
    assert decision.verdict is verdict
    assert decision.reason == reason
    assert decision.reasons[0] == reason
    if settings.get("incomplete"):
        assert settings["incomplete"] in decision.reasons


def test_scan_deduplicates_and_preserves_defensive_indicators():
    events = (
        SecurityEvent(code="SECRET_FILE_READ", phase="install"),
        SecurityEvent(code="CREDENTIAL_USED_AS_INTENDED", phase="import"),
        SecurityEvent(code="SECRET_FILE_READ", phase="import"),
        SecurityEvent(code="WORKING_SOURCE_CHANGED", phase="import", unsafe=True),
    )
    decision = decide_scan(events, static_high=True, incomplete="TRACE_UNAVAILABLE", stopped=True)
    assert decision.verdict is ScanVerdict.UNSAFE
    assert decision.reason == "WORKING_SOURCE_CHANGED"
    assert decision.reasons == (
        "WORKING_SOURCE_CHANGED",
        "SECRET_FILE_READ",
        "STATIC_HIGH_RISK",
        "OPERATOR_STOP",
        "TRACE_UNAVAILABLE",
    )


def test_expected_use_does_not_become_a_suspicious_finding():
    event = SecurityEvent(code="CREDENTIAL_USED_AS_INTENDED", phase="agent_exercise")
    assert decide_scan([event], baseline_complete=True).verdict is ScanVerdict.NO_MALICIOUS_BEHAVIOR_OBSERVED



def test_low_disk_scan_keeps_a_verifiable_result(tmp_path, monkeypatch, capsys):
    from taster.audit import verify
    from taster.cli import main
    import json

    repo = tmp_path / "repo"
    repo.mkdir()
    state = tmp_path / "state"
    monkeypatch.setenv("TASTER_SCAN_MIN_FREE_BYTES", str(10**24))
    code = main(["scan", str(repo), "--net-mode", "none", "--state-dir", str(state)])
    output = json.loads(capsys.readouterr().out)
    assert code == 1
    assert output["mode"] == "scan"
    assert output["verdict"] == "INCONCLUSIVE" and output["reason"] == "LOW_DISK_SPACE"
    assert output["cleanup"]["staging_cleaned"]
    assert output["cleanup"]["docker_residue"] is None
    run, = state.iterdir()
    assert "LOW_DISK_SPACE" in (run / "report.md").read_text(encoding="utf-8")
    assert verify(run / "audit.jsonl", output["audit_head"]).entries > 0


@pytest.mark.parametrize(("free", "reason"), [(7, "LOW_DISK_SPACE"), (None, "DISK_CHECK_UNAVAILABLE")])
def test_additional_host_disk_blocks_scan_before_docker(tmp_path, monkeypatch, capsys, free, reason):
    import json
    import os
    from pathlib import Path
    from types import SimpleNamespace

    import taster.scan as scanning
    from taster.cli import main

    healthy, constrained = tmp_path / "healthy-disk", tmp_path / "constrained-disk"
    checked = []

    def disk_usage(path):
        checked.append(Path(path))
        if path == constrained and free is None:
            raise OSError("unavailable")
        return SimpleNamespace(free=free if path == constrained else 20)

    def unexpected_docker():
        pytest.fail("disk preflight must finish before contacting Docker")

    monkeypatch.setattr(scanning.shutil, "disk_usage", disk_usage)
    monkeypatch.setattr(scanning, "Docker", unexpected_docker)
    monkeypatch.setenv("TASTER_SCAN_MIN_FREE_BYTES", "10")
    monkeypatch.setenv("TASTER_HOST_DISK_PATHS", os.pathsep.join(map(str, (healthy, constrained))))
    state = tmp_path / "state"

    assert main(["scan", str(tmp_path / "repo"), "--state-dir", str(state)]) == 1
    result = json.loads(capsys.readouterr().out)
    run, = state.iterdir()
    assert checked[:3] == [run, healthy, constrained]
    assert checked.count(constrained) == 1
    assert result["reason"] == reason and str(constrained) in result["detail"]
    assert str(constrained) in (run / "report.md").read_text(encoding="utf-8")
    assert result["audit_verified"] and result["cleanup"]["staging_cleaned"]



def test_discovery_uses_strict_guest_relative_paths():
    from types import SimpleNamespace

    from taster.scan import _module_candidates

    class Guest:
        def guest(self, verb, path):
            if verb == "list":
                return {"entries": ["docs/", "example/", "utility.py"], "truncated": False}
            assert not path.startswith("./")
            return path == "example/__init__.py"

    metadata = SimpleNamespace(has_src_layout=False, import_root=None, inventory_truncated=False)
    assert _module_candidates(Guest(), metadata) == (["example", "utility"], False)



def test_build_requirements_use_named_packages_and_skip_direct_urls():
    from taster.scan import _build_requirements

    source = """[build-system]
requires = [
    "hatchling>=1",
    "project @ https://package.invalid/source.zip",
    "--index-url",
    "wheel",
]
build-backend = "hatchling.build"
"""
    assert _build_requirements(source) == ("hatchling>=1", "wheel")
