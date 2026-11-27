"""Read the run's existing audit. K calls the independent operator stop."""

import json
import os
import sys
import time
from collections import deque
from contextlib import contextmanager

from .kill_switch import RunControl, external_kill
from .llm.sanitizer import sanitize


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


def _audit_view(path):
    source = {}
    phase = "starting"
    latest = deque(maxlen=10)
    drift = 0
    with path.open("rb") as stream:
        for raw in stream:
            if not raw.endswith(b"\n"):
                break
            line = json.loads(raw)
            event, details = line["event"], line["details"]
            if event == "PLANNER_READY":
                source = details
            elif event == "PHASE_ENTERED":
                phase = details["phase"]
            elif event == "DRIFT":
                drift += 1
            if event in {
                "ACTION_DISPATCHED",
                "ACTION_RESULT",
                "POLICY_REJECTED",
                "DRIFT",
                "KILL_REQUESTED",
                "REPLAY_VERIFIED",
                "SECURITY_EVENT",
                "RUN_FINISHED",
            }:
                detail = " · ".join(
                    str(details[key])
                    for key in (
                        "phase",
                        "kind",
                        "status",
                        "code",
                        "verdict",
                        "reason",
                    )
                    if key in details
                )
                latest.append((line["seq"], event, sanitize(detail, limit=160)))
    return source, phase, drift, latest


def watch(root, run_id, *, once=False):
    try:
        from rich.console import Console, Group
        from rich.live import Live
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text
    except ImportError:
        raise ValueError("install Taster with the tui extra") from None

    control = RunControl(root, run_id)
    if not control.audit.path.is_file():
        raise ValueError(f"no audit for run {run_id}")
    console = Console()

    def view():
        source, phase, drift, rows = _audit_view(control.audit.path)
        mode = source.get("planner", "waiting")
        banner = "Taster  " + run_id + "  ·  " + phase
        if mode == "recorded":
            origin = (
                "RECORDED ↺  "
                + str(source.get("model", "unknown"))
                + "  ·  "
                + str(source.get("recorded_at", "unknown"))
                + "\n"
                + "SHA-256 "
                + str(source.get("cassette_sha256", "unknown"))
            )
        else:
            origin = str(mode).upper() + "  " + str(source.get("model", ""))
        if drift:
            origin += f"\nDRIFT  {drift} observation mismatch(es)"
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
        return Group(
            Panel(Text(sanitize(origin, limit=500)), title=banner, border_style="bright_cyan"),
            feed,
            Text("K  Stop run     Q  Close view", style="dim"),
        )

    if once:
        console.print(view())
        return
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("interactive watch needs a terminal or --once")
    with _keys() as key, Live(view(), console=console, refresh_per_second=4) as live:
        while not control.result_file.is_file():
            char = key().lower()
            if char == "q":
                return
            if char == "k" and not control.stop_file.is_file():
                external_kill(root, run_id)
            live.update(view())
            time.sleep(0.2)
        live.update(view(), refresh=True)
