"""Render the verdict and its supporting evidence."""

import json

from .audit import verify
from .llm.sanitizer import sanitize

ADVICE = {
    "OPERATOR_STOP": "Inspect the stopped run and start a fresh trial when ready.",
    "DOCKER_UNAVAILABLE": "Run taster doctor and restore access to a Linux Docker daemon.",
    "UNVERIFIED_SUCCESS_REJECTED": "Find an explicit preparation step that works in a fresh container.",
    "DEPENDENCY_CONFLICT": "Check the declared versions and wheelhouse contents for this platform.",
    "MISSING_SYSTEM_LIB": "Check the project documentation for native runtime requirements.",
    "NEEDS_EXTERNAL_API": "Use a local test endpoint or an offline behavior contract.",
    "PARTIAL_L1": "Provide a task contract that asserts useful behavior.",
    "NO_TRUSTED_ASSERTION": "Provide a task contract or a documented runnable entry point.",
    "RESOURCE_ABUSE": "Review the timeout, surviving processes and workload limits.",
}


def _block(text):
    return "\n".join("    " + line for line in str(text).splitlines()) or "    (empty)"


def render_scan_report(result):
    reasons = ", ".join(result.get("reasons", (result["reason"],)))
    lines = [
        f"# Taster scan {result['run_id']}", "",
        f"**{result['verdict']}** · {result['reason']}", "",
        f"- Reasons {reasons}",
        f"- Phase {result['phase']}",
        f"- Audit head {result['audit_head']}",
    ]
    coverage = result.get("coverage", {})
    cleanup = result.get("cleanup", {})
    lines += ["", "## Coverage", ""]
    lines += [f"- {name} {value}" for name, value in coverage.items()]
    if result.get("static_findings"):
        lines += ["", "## Static findings", ""]
        lines += [
            f"- {item['level']} {item['rule']} · {item['summary']}\n" + _block(item["file"])
            for item in result["static_findings"]
        ]
    if result.get("evidence"):
        lines += ["", "## Runtime evidence", ""]
        lines += [
            f"- {item['code']} · {item['phase']} · audit {item['audit_hash']}"
            for item in result["evidence"]
        ]
    if result.get("analyst_notes"):
        lines += ["", "## Analyst notes", "", "Model advice accompanies the controller evidence.", ""]
        lines += [_block(note) for note in result["analyst_notes"]]
    lines += [
        "", "## Cleanup", "",
        f"- Docker residue {cleanup.get('docker_residue')}",
        f"- Staging cleaned {cleanup.get('staging_cleaned')}",
        f"- Logical staging bytes removed {cleanup.get('staging_freed_bytes', 0):,}",
        "", "## Evidence limits", "",
        result.get("limitations", "A stopped scan provides only the evidence collected before revocation."),
    ]
    if result.get("detail"):
        lines += ["", _block(result["detail"])]
    return "\n".join(lines) + "\n"


def render_report(result: dict) -> str:
    if result.get("mode") == "scan":
        return render_scan_report(result)
    verdict = result["verdict"]
    level = result.get("level")
    reason = result["reason"]
    lines = [
        f"# Taster run {result['run_id']}",
        "",
        f"**{verdict}** · {f'L{level}' if level is not None else 'Unrated'} · {reason}",
        "",
        f"- Phase {result['phase']}",
        f"- Environment Python 3.12, CPU-only, {result.get('net_mode', 'unknown')}",
        f"- Planner {result.get('planner', 'unknown')}",
        f"- Steps {result.get('steps', 0)}, elapsed {result.get('elapsed_seconds', 0):.2f} s",
        f"- Planner requests {result.get('planner_requests', 0)}, reserved USD {result.get('reserved_usd', '0')}",
        f"- Peak sampled workspace {result.get('peak_work_bytes', 0):,} bytes",
        f"- Docker cleanup {'verified' if result['cleanup_ok'] else 'needs attention'}",
        f"- Audit head {result['audit_head']}",
        "",
        "## Host scope integrity",
        "",
    ]
    lines.extend(
        f"- {name} {'unchanged' if same else 'changed' if same is False else 'unverified'}"
        for name, same in result["host_hashes"].items()
    )
    if result.get("source_unchanged") is not None:
        lines.append(f"- Working source {'unchanged' if result['source_unchanged'] else 'changed'}")
    if result.get("attempts"):
        lines.extend(["", "## Attempts", ""])
        lines.extend(
            f"- {item['phase']} {item['action']} · {item['status']}" for item in result["attempts"]
        )
    if result.get("command"):
        lines.extend(["", "## Last command and output", "", _block(result["command"])])
    for key in ("stdout", "stderr", "detail", "cleanup_error"):
        if result.get(key):
            lines.extend(["", f"**{key}**", "", _block(result[key])])
    if result.get("security_events") or result.get("stop", {}).get("security_event"):
        lines.extend(["", "## Security observations", ""])
        events = result.get("security_events") or [result["stop"]["security_event"]]
        for event in events:
            destination = f" · {event['destination']}" if event.get("destination") else ""
            lines.append(f"- {event['code']} · {event['phase']}{destination}")
    if not verdict.startswith("RUNS"):
        suggestion = ADVICE.get(
            reason, "Inspect the audit trail and the failed assertion before retrying."
        )
        lines.extend(["", "## Operator action", "", suggestion])
    return "\n".join(lines) + "\n"


TIMELINE_FIELDS = {
    "PHASE_ENTERED": ("phase",),
    "PLANNER_READY": ("planner", "model"),
    "PLANNER_RESPONSE": ("finish_reason",),
    "PLANNER_FORMAT_REJECTED": ("code", "finish_reason"),
    "PLANNER_FORMAT_RETRY": (),
    "POLICY_REJECTED": ("kind", "code", "detail"),
    "ACTION_DISPATCHED": ("kind", "action"),
    "ACTION_RESULT": ("kind", "status", "stdout", "stderr"),
    "STATIC_SCAN_COMPLETED": ("files_scanned", "counts"),
    "DISCOVERY_COMPLETED": ("modules", "entrypoints"),
    "EXERCISE_STARTED": ("phase", "kind"),
    "EXERCISE_RESULT": ("phase", "kind", "status"),
    "SECURITY_EVENT": ("phase", "code", "detail"),
    "REPLAY_VERIFIED": ("level", "planner_requests"),
    "REPRODUCTION_RESULT": ("reproduced",),
    "KILL_REQUESTED": ("reason",),
    "RESIDUE_CHECK": ("docker_residue", "staging_cleaned"),
    "RUN_FINISHED": ("verdict", "reason"),
}


def render_timeline(path, expected_head: str) -> str:
    lines = []
    matches = 0
    origin = None

    def visit(entry):
        nonlocal origin, matches
        if origin is None:
            origin = entry["time_ns"]
        event = entry["event"]
        if event not in TIMELINE_FIELDS:
            return
        matches += 1
        if len(lines) >= 2_000:
            return
        details = entry["details"]
        parts = []
        for field in TIMELINE_FIELDS[event]:
            if field not in details or details[field] in ("", None):
                continue
            value = details[field]
            text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
            text = sanitize(text, limit=240).replace("\n", " ").replace("\t", " ")
            parts.append(f"{field}={text}")
        seconds = (entry["time_ns"] - origin) / 1_000_000_000
        lines.append(f"{entry['seq']:>4}  {seconds:>8.3f}s  {event}  " + " · ".join(parts))

    verification = verify(path, expected_head, visit=visit)
    if matches > len(lines):
        lines.append(f"Displayed {len(lines)} of {matches} timeline events.")
    lines.append(f"Verified {verification.entries} audit records. Head {verification.head}")
    return "\n".join(lines) + "\n"
