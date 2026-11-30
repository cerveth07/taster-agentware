"""Render the verdict and its supporting evidence."""

import json

from .audit import verify
from .llm.sanitizer import sanitize

BEHAVIOR_LABELS = {
    "NO_MALICIOUS_BEHAVIOR_OBSERVED": "NO POISON FOUND",
    "UNSAFE": "POISON FOUND",
    "SUSPICIOUS": "SUSPICIOUS",
    "INCONCLUSIVE": "NOT FULLY TASTED",
}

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


def _one_line(value, limit=320):
    return " ".join(sanitize(str(value), limit=limit).split())


def mcp_stage_summary(coverage):
    stages = coverage.get("mcp_stages") or {
        "installed": coverage.get("install_completed"),
        "entrypoints": coverage.get("entrypoints_exercised"),
        "handshake": coverage.get("mcp_servers_started"),
        "tools_listed": coverage.get("mcp_tools_listed"),
        "tools_executed": coverage.get("mcp_tools_called"),
    }
    if not any(value is not None for value in stages.values()):
        return None
    return " · ".join(
        f"{name} {'yes' if value is True else 'no' if value is False else value}"
        for name, value in stages.items()
        if value is not None
    )


def _behavior_verdict(verdict):
    label = BEHAVIOR_LABELS.get(verdict)
    return f"Behavior {verdict} — {label}" if label else f"Behavior {verdict}"


def _behavior_coverage(coverage, findings):
    if coverage.get("required"):
        return f"{coverage['exercised']}/{coverage['required']} surfaces tasted · {len(findings)} findings"
    return "coverage not recorded"


def render_summary(result):
    if result.get("mode") == "check":
        functional, behavior = result["functional"], result["behavior"]
        coverage = result["coverage"]["summary"]
        return (
            f"**Functional {functional['verdict']}** · {functional['reason']} · "
            f"**{_behavior_verdict(behavior['verdict'])}** · {behavior['reason']}\n\n"
            f"- {_behavior_coverage(coverage, behavior['findings'])}\n"
            f"- Audit head {result.get('audit_head') or 'unavailable'}\n"
        )
    verdict = result["verdict"]
    reason = result.get("reason", "unknown")
    level = result.get("level")
    scan = result.get("mode") == "scan"
    coverage = result.get("coverage", {})
    cleanup = result.get("cleanup", {})
    task = result.get("task") or {}
    display_verdict = _behavior_verdict(verdict) if scan else verdict
    lines = [
        f"**{display_verdict}** · {reason}" + (f" · L{level}" if level is not None else ""),
        "",
    ]
    if scan:
        lines.append(f"- {_behavior_coverage(coverage.get('summary', {}), result.get('evidence', ()))}")
        lines.append("- Task Inspect the repository in an isolated scan")
        if stages := mcp_stage_summary(coverage):
            lines.append(f"- MCP stages {stages}")
    else:
        lines.append(f"- Task {_one_line(task.get('description') or 'Verify runnable repository behavior')}")
        assertion = task.get("expected") or {}
        if assertion:
            checks = [f"exit {assertion.get('exit_code', 0)}"]
            if output := assertion.get("stdout_contains"):
                checks.append(f"stdout contains {_one_line(output, 96)!r}")
            if artifact := assertion.get("file_exists"):
                checks.append(f"creates {_one_line(artifact)}")
            lines.append(f"- Assertion {', '.join(checks)}")
        if task.get("input_path"):
            lines.append(f"- Task input {_one_line(task['input_path'])}")
        replay = result.get("replay_verified")
        if replay is not None:
            requests = result.get("replay_planner_requests", 0 if replay else None)
            status = "verified" if replay else "unverified"
            suffix = f", {requests} model requests" if requests is not None else ""
            lines.append(f"- Replay {status}{suffix}")
    if directory := result.get("run_dir"):
        lines.append(f"- Run artifacts {_one_line(directory, 500)}")
    if stop := result.get("stop"):
        lines.append(f"- Stop recorded · {stop.get('reason', reason)}")
    cleanup_ok = result.get("cleanup_ok")
    if cleanup_ok:
        lines.append("- Docker cleanup verified")
    elif cleanup_ok is False:
        lines.append("- Docker cleanup needs attention")
    if counts := cleanup.get("docker_residue"):
        summary = ", ".join(f"{kind} {count}" for kind, count in counts.items())
        lines.append(f"- Docker residue {summary}")
    elif "docker_residue" in cleanup:
        lines.append("- Docker residue counts unavailable")
    if cleanup.get("staging_cleaned"):
        lines.append("- Staging cleaned")
    elif cleanup.get("staging_residue"):
        label = "retained" if cleanup.get("kept_staging") else "remaining"
        paths = ", ".join(_one_line(path) for path in cleanup["staging_residue"])
        lines.append(f"- Staging {label} {paths}")
    lines.append(f"- Audit head {result.get('audit_head') or 'unavailable'}")
    if reason == "TASK_INPUT_MISSING":
        path = task.get("input_path")
        suggestion = (
            f"Put {_one_line(path)} in the source repository, then rerun the task."
            if path else "Check the task contract’s input_path in the source repository."
        )
    elif cleanup_ok is False and result.get("run_id"):
        suggestion = (
            "Select the original Linux Docker daemon and rerun "
            f"taster kill {result['run_id']} --wait against this state directory."
        )
    elif verdict != "NO_MALICIOUS_BEHAVIOR_OBSERVED" and not verdict.startswith("RUNS"):
        suggestion = ADVICE.get(reason, "Inspect the audit trail and the failed stage before retrying.")
    else:
        suggestion = None
    if suggestion:
        lines.append(f"- Next step {suggestion}")
    return "\n".join(lines) + "\n"


def render_scan_report(result):
    reasons = ", ".join(result.get("reasons", (result["reason"],)))
    lines = [
        f"# Taster scan {result['run_id']}", "",
        render_summary(result).rstrip(), "",
        f"- Reasons {reasons}",
        f"- Phase {result['phase']}",
    ]
    coverage = result.get("coverage", {})
    cleanup = result.get("cleanup", {})
    lines += ["", "## Coverage", ""]
    lines += [f"- {name} {value}" for name, value in coverage.items() if name != "mcp_stages"]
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
        "",
        f"- Logical staging bytes removed {cleanup.get('staging_freed_bytes', 0):,}",
        "", "## Evidence limits", "",
        result.get("limitations", "A stopped scan provides only the evidence collected before revocation."),
    ]
    if result.get("detail"):
        lines += ["", _block(result["detail"])]
    return "\n".join(lines) + "\n"


def render_check_report(result):
    lines = [f"# Taster check {result['run_id']}", "", render_summary(result).rstrip()]
    counts = {}
    for item in result["coverage"]["surfaces"]:
        if not item["required"]:
            continue
        count = counts.setdefault(item["kind"], [0, 0])
        count[0] += 1
        count[1] += int(item["status"] == "exercised")
    lines += ["", "## Required coverage", "", "| Kind | Required | Exercised | Gaps |", "| --- | ---: | ---: | ---: |"]
    lines.extend(f"| {kind} | {total} | {done} | {total - done} |" for kind, (total, done) in sorted(counts.items()))
    uncovered = [
        item for item in result["coverage"]["surfaces"]
        if item["required"] and item["status"] != "exercised"
    ]
    if uncovered:
        lines += ["", "## Coverage gaps", ""]
        for item in uncovered:
            note = _one_line(item["note"])
            lines.append(f"- {item['id']} · {item['status']}" + (f" · {note}" if note else ""))
    if findings := result["behavior"]["findings"]:
        lines += ["", "## Observed findings", ""]
        for item in findings:
            attribution = _one_line(item.get("attribution") or "unverified")
            reproduction = {True: "reproduced", False: "did not recur"}.get(item["reproduced"], "not attempted")
            lines.append(f"- {item['code']} · {item['phase']} · audit event {item['audit_seq']}"
                         f" · attribution {attribution} · reproduction {reproduction}")
    cleanup = result.get("cleanup", {})
    planner = result.get("planner", {})
    lines += [
        "", "## Cleanup and model use", "",
        f"- Docker cleanup {'verified' if result.get('cleanup_ok') else 'unverified'}",
        f"- Staging residue {', '.join(cleanup.get('staging_residue', [])) or 'none'}",
        f"- Logical staging bytes removed {cleanup.get('staging_freed_bytes', 0):,}",
        f"- Model requests {planner.get('requests', 0)}, reserved USD {planner.get('reserved_usd', '0')}",
    ]
    if detail := result.get("detail"):
        lines += ["", _block(detail)]
    if limits := result.get("limitations"):
        lines += ["", limits]
    return "\n".join(lines) + "\n"


def render_report(result: dict) -> str:
    if result.get("mode") == "check":
        return render_check_report(result)
    if result.get("mode") == "scan":
        return render_scan_report(result)
    lines = [
        f"# Taster run {result['run_id']}",
        "",
        render_summary(result).rstrip(),
        "",
        f"- Phase {result['phase']}",
        f"- Environment Python 3.12, CPU-only, {result.get('net_mode', 'unknown')}",
        f"- Planner {result.get('planner', 'unknown')}",
        f"- Steps {result.get('steps', 0)}, elapsed {result.get('elapsed_seconds', 0):.2f} s",
        f"- Planner requests {result.get('planner_requests', 0)}, reserved USD {result.get('reserved_usd', '0')}",
        f"- Peak sampled workspace {result.get('peak_work_bytes', 0):,} bytes",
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
    return "\n".join(lines) + "\n"


TIMELINE_FIELDS = {
    "PHASE_ENTERED": ("phase",),
    "PLANNER_READY": ("planner", "model"),
    "PLANNER_RESPONSE": ("finish_reason", "estimated_usd", "reserved_usd"),
    "PLANNER_FORMAT_REJECTED": ("code", "finish_reason"),
    "PLANNER_FORMAT_RETRY": (),
    "POLICY_REJECTED": ("kind", "code", "detail"),
    "ACTION_DISPATCHED": ("kind", "action"),
    "ACTION_RESULT": ("kind", "status", "stdout", "stderr"),
    "STATIC_SCAN_COMPLETED": ("files_scanned", "counts"),
    "DISCOVERY_COMPLETED": ("modules", "entrypoints"),
    "INVENTORY_COMPLETED": ("targets",),
    "SURFACE_STATUS": ("id", "status", "note"),
    "OPERATOR_TASK_COMMAND": ("source", "argv"),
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
