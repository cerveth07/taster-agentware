"""Read the run's existing audit. K calls the independent operator stop."""

import json
import os
import sys
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

from .audit import verify
from .kill_switch import RunControl, external_kill, read_json
from .llm.sanitizer import sanitize
from .report import mcp_stage_summary


@contextmanager
def _keys():
    if os.name == "nt":
        import msvcrt

        yield lambda: msvcrt.getwch() if msvcrt.kbhit() else ""
    else:
        import select
        import termios
        import tty

        fd = sys.stdin.fileno()
        original = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd)
            yield (
                lambda: (
                    os.read(fd, 1).decode("ascii", "ignore")
                    if select.select([fd], [], [], 0)[0]
                    else ""
                )
            )
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, original)


ACTIVITY_EVENTS = {
    "ACTION_DISPATCHED", "ACTION_RESULT", "POLICY_REJECTED", "DRIFT", "KILL_REQUESTED",
    "PLANNER_RESPONSE", "STATIC_SCAN_COMPLETED", "DISCOVERY_COMPLETED", "EXERCISE_RESULT",
    "REPLAY_VERIFIED", "SECURITY_EVENT", "RUN_FINISHED", "INVENTORY_COMPLETED", "SURFACE_STATUS",
}


def _audit_view(path):
    summary = {"source": {}, "phase": "starting", "drift": 0, "cost": {}, "finished_ns": None}
    latest = deque(maxlen=10)
    required = {}
    with path.open("rb") as stream:
        for raw in stream:
            if not raw.endswith(b"\n"):
                break
            try:
                line = json.loads(raw)
                sequence, event, details = line["seq"], line["event"], line["details"]
                if not isinstance(event, str) or not isinstance(details, dict):
                    raise ValueError
            except (KeyError, TypeError, ValueError):
                summary["audit_warning"] = "Audit activity could only be read up to an invalid record."
                break
            if event == "PLANNER_READY":
                summary["source"] = details
            elif event == "PHASE_ENTERED":
                summary["phase"] = details.get("phase", summary["phase"])
            elif event == "DRIFT":
                summary["drift"] += 1
            elif event == "PLANNER_RESPONSE":
                summary["cost"].update(
                    (key, details[key]) for key in ("estimated_usd", "reserved_usd") if key in details
                )
            elif event == "RESIDUE_CHECK":
                summary["cleanup_checked_ns"] = line.get("time_ns")
            elif event == "RUN_FINISHED":
                summary["finished_ns"] = line.get("time_ns")
            elif event in {"SURFACE_PLAN", "INVENTORY_COMPLETED"}:
                for item in details.get("surfaces", ()):
                    if item.get("required"):
                        required[item["id"]] = item["status"]
            elif event == "SURFACE_STATUS" and details.get("id") in required:
                required[details["id"]] = details["status"]
            if event in ACTIVITY_EVENTS:
                detail = " · ".join(
                    str(details[key])
                    for key in (
                        "phase", "kind", "action", "id", "status", "code", "verdict", "reason",
                        "files_scanned", "finish_reason", "stdout", "stderr", "detail",
                    )
                    if details.get(key) not in ("", None)
                )
                latest.append((sequence, event, sanitize(detail, limit=280)))
    if required:
        summary["required_coverage"] = (sum(value == "exercised" for value in required.values()), len(required))
    return summary, latest


def _record(path):
    return read_json(path) if path.is_file() else {}


def _clock(value):
    if type(value) is not int:
        return None
    seconds, ns = divmod(value, 1_000_000_000)
    return time.strftime("%H:%M:%S", time.localtime(seconds)) + f".{ns // 1_000_000:03d}"


def _receipt(control, result, finished_ns):
    if not result.get("audit_verified") or not result.get("audit_head"):
        return "Receipt needs audit verification"
    try:
        verify(control.audit.path, result["audit_head"])
    except (OSError, ValueError) as error:
        return f"Receipt audit check failed · {error}"
    clock = _clock(finished_ns)
    suffix = f" at {clock}" if clock else ""
    return f"Receipt verified{suffix} · {result['audit_head']}"


def _stop_steps(marker, progress, submitted_ns, result, checked_ns, receipt):
    pending = "time unrecorded" if result else "pending"
    request_time = marker.get("requested_ns") or progress.get("requested_ns")
    cleanup_start = _clock(progress.get("cleanup_started_ns"))
    cleanup_check = _clock(checked_ns)
    cleanup = cleanup_start or pending
    if result:
        cleanup = "verified" if result.get("cleanup_ok") else "needs attention"
        if cleanup_check:
            cleanup += f" at {cleanup_check}"
        if cleanup_start:
            cleanup += f" · started {cleanup_start}"
    return [
        f"Stop requested  {_clock(request_time or marker.get('time_ns') or submitted_ns) or pending}",
        f"Dispatch revoked  {_clock(marker.get('time_ns')) or pending}",
        f"Docker stop confirmation  {_clock(progress.get('stopped_ns')) or pending}",
        f"Cleanup  {cleanup}",
        receipt or "Receipt pending",
    ]


def _request_stop(root, run_id):
    try:
        return external_kill(root, run_id)
    except (RuntimeError, OSError, ValueError) as error:
        return {"stop_error": str(error)}


def watch(root, run_id, *, once=False):
    try:
        from rich.console import Console, Group
        from rich.live import Live
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text
    except ImportError:
        raise ValueError("install the watch dependency with python -m pip install '.[tui]'") from None

    control = RunControl(root, run_id)
    if not control.audit.path.is_file():
        raise ValueError(f"run {run_id} is starting. Audit pending at {control.audit.path}")
    console = Console()

    def view(response, submitted_ns):
        audit, rows = _audit_view(control.audit.path)
        source, phase = audit["source"], audit["phase"]
        result = _record(control.result_file)
        marker = control.stop_marker() or result.get("stop") or {}
        progress = _record(control.stop_progress_file)
        error = response.get("stop_error") or response.get("revoke_error") or progress.get("stop_error")
        settled = bool(result)
        pending = submitted_ns is not None
        may_stop = not (once or settled or pending) and (not marker or bool(error))

        mode = source.get("planner") or result.get("planner")
        if settled and result.get("mode") == "check":
            phase = result.get("phase", phase)
            origin = f"Functional {result['functional']['verdict']}\nBehavior {result['behavior']['verdict']}"
        elif settled:
            verdict = result.get("verdict", "Finished")
            phase = result.get("phase", phase)
            origin = (
                f"{verdict} · {result.get('reason', 'saved result')}"
                if verdict != "Finished"
                else "Finished · saved result"
            )
        elif mode == "recorded":
            origin = (
                f"RECORDED ↺  {source.get('model', 'unknown')}"
                f"  ·  {source.get('recorded_at', 'unknown')}\n"
                f"SHA-256 {source.get('cassette_sha256', 'unknown')}"
            )
        elif mode:
            origin = f"{mode.upper()}  {source.get('model', '')}"
        else:
            origin = "Scan activity" if control.scan_config.is_file() else "Current activity"

        cost = audit["cost"]
        if "estimated_usd" in cost:
            origin += f"\nReported usage cost estimate USD {cost['estimated_usd']}"
        if reserved := cost.get("reserved_usd", result.get("reserved_usd")):
            origin += f"\nReserved model budget USD {reserved}"
        if audit["drift"]:
            origin += f"\nDRIFT  {audit['drift']} observation mismatch(es)"
        if warning := audit.get("audit_warning"):
            origin += f"\n{warning}"
        if coverage := result.get("coverage", {}).get("summary"):
            origin += f"\nRequired coverage {coverage['exercised']}/{coverage['required']}"
        elif coverage := audit.get("required_coverage"):
            origin += f"\nRequired coverage {coverage[0]}/{coverage[1]}"
        elif coverage := result.get("coverage"):
            origin += (
                f"\nCoverage {coverage.get('static_files_scanned', 0)} files, "
                f"{coverage.get('traced_commands', 0)} traced commands"
            )
            if stages := mcp_stage_summary(coverage):
                origin += f"\nMCP stages {stages}"

        banner = f"Taster  {run_id}  ·  {phase}"
        panels = [Panel(Text(sanitize(origin, limit=650)), title=banner, border_style="bright_cyan")]
        receipt = _receipt(control, result, audit["finished_ns"]) if settled else None
        if marker or progress or pending or error:
            lines = _stop_steps(
                marker, progress, submitted_ns, result, audit.get("cleanup_checked_ns"), receipt
            )
            if retry := _record(control.cleanup_retry_file):
                if retry.get("cleanup_ok"):
                    lines.append("Cleanup retry verified")
                elif retry.get("cleanup_error"):
                    lines.append(f"Cleanup retry needs attention · {retry['cleanup_error']}")
            if error:
                lines.append(f"Stop error · {error}")
            panels.append(Panel(Text(sanitize("\n".join(lines), limit=850)), title="Emergency stop"))
        elif receipt:
            panels.append(Text(sanitize(receipt, limit=240)))

        feed = Table(expand=True)
        feed.add_column("Seq", width=5, justify="right")
        feed.add_column("Event", width=22)
        feed.add_column("Detail", overflow="fold")
        for seq, event, details in rows:
            color = (
                "bright_red"
                if event in {"SECURITY_EVENT", "KILL_REQUESTED"}
                else ("yellow" if event in {"DRIFT", "POLICY_REJECTED"} else "cyan")
            )
            feed.add_row(str(seq), Text(event, style=color), Text(details))
        panels.append(feed)
        if not once and not settled:
            action = "K  Retry stop" if error else "K  Stop run"
            panels.append(Text(f"{action}     Q  Close view" if may_stop else "Q  Close view", style="dim"))
        return Group(*panels), may_stop, settled

    initial, _, settled = view({}, None)
    if once or settled:
        console.print(initial)
        return
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("interactive watch needs a terminal or --once")
    response = {}
    submitted_ns = None
    submitted = None
    with ThreadPoolExecutor(max_workers=1) as worker:
        with _keys() as key, Live(initial, console=console, refresh_per_second=4) as live:
            while True:
                if submitted is not None and submitted.done():
                    response = submitted.result()
                    submitted = submitted_ns = None
                current, may_stop, settled = view(response, submitted_ns)
                live.update(current)
                if settled:
                    live.refresh()
                    return
                char = key().lower()
                if char == "q":
                    return
                if char == "k" and may_stop:
                    submitted_ns = time.time_ns()
                    submitted = worker.submit(_request_stop, root, run_id)
                    response = {}
                time.sleep(0.2)
