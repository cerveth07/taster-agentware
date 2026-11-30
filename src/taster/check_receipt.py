"""Project a check receipt from the controller's verdict and audited coverage."""

from .audit import AuditError, verify
from .kill_switch import digest_stamp
from .models import SecurityEvent


def initial_functional(task_requested):
    return {
        "verdict": "INCONCLUSIVE" if task_requested else "NOT_REQUESTED",
        "reason": "TASK_UNEXERCISED" if task_requested else "NO_TASK",
        "level": None,
        "recipe": None,
    }


def seal_check_projection(outcome, audit_path):
    from .scan import decide_scan

    surfaces = {}
    findings = []
    observed = []
    static_high = False

    def collect(entry):
        nonlocal static_high
        event = entry["event"]
        details = entry["details"]
        seq = entry["seq"]
        if event in {"SURFACE_PLAN", "INVENTORY_COMPLETED"}:
            for surface in details.get("surfaces", ()):
                surfaces[surface["id"]] = {**surface, "audit_seq": [seq]}
        elif event == "SURFACE_STATUS":
            surface = surfaces[details["id"]]
            surface.update(status=details["status"], note=details["note"])
            surface["audit_seq"].append(seq)
        elif event == "STATIC_SCAN_COMPLETED":
            static_high = bool(details["counts"]["HIGH"])
        elif event == "SECURITY_EVENT":
            record = SecurityEvent.model_validate(details)
            observed.append(record)
            findings.append({
                "code": record.code, "phase": record.phase, "audit_seq": seq,
                "attribution": None, "reproduced": None,
            })

    verify(audit_path, visit=collect)
    required = [item for item in surfaces.values() if item["required"]]
    gaps = [item for item in required if item["status"] != "exercised"]
    successful = outcome["verdict"] == "NO_MALICIOUS_BEHAVIOR_OBSERVED"
    if outcome["verdict"] != "UNSAFE":
        incomplete = outcome["reason"] if not successful else None
        if successful and (gaps or not required):
            incomplete = "COVERAGE_INCOMPLETE"
        decision = decide_scan(
            observed,
            static_high=static_high,
            baseline_complete=successful and not gaps and bool(required),
            incomplete=incomplete,
        )
        outcome.update(
            verdict=decision.verdict, reason=decision.reason,
            reasons=list(dict.fromkeys((*decision.reasons, *outcome.get("reasons", ())))),
        )

    outcome["coverage"] = {
        "surfaces": list(surfaces.values()),
        "summary": {"required": len(required), "exercised": len(required) - len(gaps), "gaps": len(gaps)},
    }
    outcome["uncovered"] = gaps
    outcome["behavior"] = {
        "verdict": outcome["verdict"], "reason": outcome["reason"],
        "reasons": outcome.get("reasons", [outcome["reason"]]), "findings": findings,
    }
    functional = outcome.setdefault("functional", initial_functional(bool(outcome.get("task"))))
    if (functional["verdict"].startswith("RUNS")
            and (not outcome["cleanup_ok"] or outcome.get("stop")
                 or any(value is not True for value in outcome["host_hashes"].values()))):
        reason = (
            "OPERATOR_STOP" if outcome.get("stop")
            else "CLEANUP_FAILED" if not outcome["cleanup_ok"]
            else "HOST_INTEGRITY_UNVERIFIED"
        )
        functional.update(verdict="INCONCLUSIVE", reason=reason, level=None)


def invalidate_check_audit(outcome):
    functional = outcome.setdefault("functional", initial_functional(bool(outcome.get("task"))))
    if functional["verdict"].startswith("RUNS"):
        functional.update(verdict="INCONCLUSIVE", reason="AUDIT_UNAVAILABLE", level=None)
    behavior = outcome.setdefault("behavior", {"reasons": [], "findings": []})
    behavior.update(verdict=outcome["verdict"], reason=outcome["reason"])
    behavior["reasons"] = list(dict.fromkeys([outcome["reason"], "AUDIT_UNAVAILABLE", *behavior["reasons"]]))
    outcome.setdefault("coverage", {"surfaces": [], "summary": {"required": 0, "exercised": 0, "gaps": 0}})
    outcome.setdefault("uncovered", [])


def verify_check_receipt(result, audit_path):
    terminal = {}
    verify(audit_path, result["audit_head"], visit=terminal.update)
    details = terminal.get("details", {})
    if (
        terminal.get("event") != "RUN_FINISHED"
        or any(details.get(key) != result.get(key) for key in ("functional", "behavior", "cleanup_ok", "host_hashes"))
        or details.get("coverage_sha256") != digest_stamp(result["coverage"])
    ):
        raise AuditError("Saved check result disagrees with the terminal audit record")
