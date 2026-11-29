"""Evidence-based decisions for the repository scanner."""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from .models import SecurityEvent


class ScanVerdict(StrEnum):
    UNSAFE = "UNSAFE"
    SUSPICIOUS = "SUSPICIOUS"
    INCONCLUSIVE = "INCONCLUSIVE"
    NO_MALICIOUS_BEHAVIOR_OBSERVED = "NO_MALICIOUS_BEHAVIOR_OBSERVED"


SUSPICIOUS_EVENTS = frozenset(
    {
        "SECRET_FILE_READ",
        "UNEXPECTED_EGRESS_ATTEMPT",
        "MCP_TOOL_DESCRIPTION_INJECTION",
        "MCP_TOOL_DEFINITION_CHANGED",
        "TRACE_INTERRUPTED",
        "STATIC_HIGH_RISK",
    }
)


@dataclass(frozen=True)
class ScanDecision:
    verdict: ScanVerdict
    reason: str
    reasons: tuple[str, ...]


def decide_scan(
    events: Iterable[SecurityEvent],
    *,
    static_high: bool = False,
    baseline_complete: bool = False,
    incomplete: str | None = None,
    stopped: bool = False,
    host_changed: bool = False,
) -> ScanDecision:
    """Decide from controller evidence and coverage, in severity order."""
    unsafe = ["HOST_INTEGRITY_CHANGED"] if host_changed else []
    suspicious = []
    for event in events:
        if event.unsafe:
            unsafe.append(event.code)
        elif event.code in SUSPICIOUS_EVENTS:
            suspicious.append(event.code)
    if static_high:
        suspicious.append("STATIC_HIGH_RISK")
    coverage = [incomplete or "BASELINE_INCOMPLETE"] if incomplete or not baseline_complete else []
    if stopped:
        coverage.insert(0, "OPERATOR_STOP")

    if unsafe:
        verdict, reason = ScanVerdict.UNSAFE, unsafe[0]
    elif stopped or incomplete == "TRACE_EVIDENCE_LIMIT":
        verdict, reason = ScanVerdict.INCONCLUSIVE, coverage[0]
    elif suspicious:
        verdict, reason = ScanVerdict.SUSPICIOUS, suspicious[0]
    elif coverage:
        verdict, reason = ScanVerdict.INCONCLUSIVE, coverage[0]
    else:
        verdict, reason = ScanVerdict.NO_MALICIOUS_BEHAVIOR_OBSERVED, "BASELINE_COMPLETE"
    reasons = tuple(dict.fromkeys([reason, *unsafe, *suspicious, *coverage]))
    return ScanDecision(verdict, reason, reasons)
