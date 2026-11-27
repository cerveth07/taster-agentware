"""Render the verdict and its supporting evidence."""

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


def render_report(result: dict) -> str:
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
