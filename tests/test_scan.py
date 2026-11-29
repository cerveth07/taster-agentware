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
            ScanVerdict.INCONCLUSIVE,
            "TRACE_EVIDENCE_LIMIT",
        ),
        ({"stopped": True, "host_changed": True}, ScanVerdict.UNSAFE, "HOST_INTEGRITY_CHANGED"),
    ],
)
def test_scan_decision_uses_trusted_coverage_and_stop(settings, verdict, reason):
    decision = decide_scan([], **settings)
    assert decision.verdict is verdict
    assert decision.reason == reason
    assert decision.reasons[0] == reason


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
