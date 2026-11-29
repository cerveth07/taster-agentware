"""Evidence-based decisions for the repository scanner."""

import json
import os
import shutil
import time
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from .audit import file_lock
from .honeytoken import generate_tokens, patterns, scan_decoys
from .kill_switch import RunControl, Stopped, digest_stamp, write_json
from .llm.sanitizer import sanitize
from .models import SecurityEvent
from .sandbox.docker_runner import SANDBOX_IMAGE, SIDECAR_IMAGE, Docker, DockerError, Sandbox
from .snapshot import clone_https, snapshot_repo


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


@dataclass(frozen=True)
class ScanOptions:
    state_dir: Path
    profile: str = "agent"
    net_mode: str = "canary-only"
    explorer: str = "none"
    max_steps: int = 64
    budget_seconds: int = 240
    max_cost_usd: str = "0"
    keep_staging: bool = False


class Scanner:
    def __init__(self, control: RunControl, options: ScanOptions):
        self.control = control
        self.options = options
        self.started = time.monotonic()
        self.docker = None
        self.sandbox = None
        self.tokens = generate_tokens(scanner=True)
        self.static_result = None

    def check(self):
        self.control.check()
        remaining = self.options.budget_seconds - (time.monotonic() - self.started)
        if remaining < 1:
            raise TimeoutError("scan wall-clock budget exhausted")
        return int(remaining)

    def run(self, repository: str):
        self.control.phase("snapshot")
        minimum = int(os.environ.get("TASTER_SCAN_MIN_FREE_BYTES", str(5 * 1024**3)))
        if minimum < 0:
            raise ValueError("scan minimum free space must be nonnegative")
        free = shutil.disk_usage(self.control.directory).free
        if free < minimum:
            self.control.emit("LOW_DISK_SPACE", free_bytes=free, minimum_bytes=minimum)
            return "LOW_DISK_SPACE"

        with file_lock(self.control.staging_lock):
            timeout = min(120, self.check())
            if repository.startswith("https://"):
                source = clone_https(repository, self.control.directory / "input", timeout=timeout)
            else:
                source = Path(repository).absolute()
            self.control.remember_host_scopes(source)
            stage = self.control.directory / "source"
            source_stamp = snapshot_repo(
                source,
                stage,
                lambda code, path: self.control.emit(code, path=sanitize(path, self.tokens, limit=192)),
            )
            wheelhouse = self.control.directory / "wheelhouse"
            wheelhouse.mkdir()
            workspace = self.control.directory / "trial"
            workspace.mkdir()

        self.control.phase("sandbox_boot")
        self.docker = Docker()
        self.control.register_daemon(self.docker)
        with self.control.gate():
            image = self.docker.pin_image(self.control.run_id, "sandbox", SANDBOX_IMAGE)
            sidecar = (
                self.docker.pin_image(self.control.run_id, "sidecar", SIDECAR_IMAGE)
                if self.options.net_mode != "none"
                else None
            )
        environment, files = scan_decoys(self.tokens)
        self.sandbox = Sandbox(
            self.docker, self.control.run_id, workspace, stage, wheelhouse,
            net_mode=self.options.net_mode, image=image, sidecar_image=sidecar,
            environment=environment, decoy_files=files,
            token_patterns={item.name: patterns(item) for item in self.tokens},
            profile=self.options.profile, resource_guard=self.control.gate, on_tick=self.check,
        )
        self.control.emit(
            "TRIAL_INPUTS", source_sha256=digest_stamp(source_stamp),
            sandbox_image=image, sidecar_image=sidecar, profile=self.options.profile,
            net_mode=self.options.net_mode, max_steps=self.options.max_steps,
            budget_seconds=self.options.budget_seconds,
        )
        self.sandbox.start()
        self.control.phase("static_scan")
        self.control.dispatched("static_scan", "static_scan", {"tool": "taster static scanner"})
        result = self.sandbox.exec(
            ("/usr/local/bin/python", "-I", "/opt/taster/static_scan.py", "/work/repo"),
            timeout=min(45, self.check()), cwd="/work", limit=150_000,
        )
        if result.code or result.truncated:
            self.control.emit("EXERCISE_RESULT", phase="static_scan", status=f"exit {result.code}")
            return "STATIC_SCAN_UNAVAILABLE"

        findings = json.loads(result.stdout)
        for item in findings["findings"]:
            item["file"] = sanitize(item["file"], self.tokens, limit=192)
        with self.control.gate():
            write_json(self.control.directory / "static-scan.json", findings)
        self.control.emit(
            "STATIC_SCAN_COMPLETED",
            **{**findings, "findings": findings["findings"][:20]},
        )
        self.static_result = findings
        self.control.phase("finalize")
        return "PLANNER_UNAVAILABLE" if self.options.explorer == "live" else "TRACE_UNAVAILABLE"

    def result(self, reason: str | None, detail: str = ""):
        counts = self.static_result["counts"] if self.static_result else {}
        decision = decide_scan(
            (), static_high=bool(counts.get("HIGH")), incomplete=reason,
        )
        return {
            "mode": "scan", "verdict": decision.verdict, "reason": decision.reason,
            "reasons": decision.reasons, "level": None, "detail": sanitize(detail, self.tokens),
            "profile": self.options.profile, "net_mode": self.options.net_mode,
            "static_risk": next((item for item in ("HIGH", "MEDIUM", "LOW") if counts.get(item)), None),
            "static_findings_count": counts,
            "static_findings": self.static_result["findings"][:20] if self.static_result else [],
            "coverage": {
                "static_files_scanned": self.static_result["files_scanned"] if self.static_result else 0,
                "static_limited": bool(self.static_result and self.static_result["limited"]),
                "install_completed": False, "trace_mode": "unavailable", "explorer": "none",
            },
            "evidence": [], "reproduced": False,
            "elapsed_seconds": time.monotonic() - self.started,
            "limitations": "This run reports bounded static observations and measured coverage.",
        }


def run_scan(repository: str, options: ScanOptions, *, announce=None):
    if not repository.startswith("https://") and options.state_dir.resolve().is_relative_to(
        Path(repository).resolve()
    ):
        raise ValueError("run state must be outside the input repository")

    control = RunControl.create(options.state_dir, scan_keep_staging=options.keep_staging)
    if announce is not None:
        announce(control)
    scanner = Scanner(control, options)
    reason, detail = None, ""
    try:
        reason = scanner.run(repository)
    except KeyboardInterrupt:
        control.request_stop("CTRL_C")
        reason = "CTRL_C"
    except Stopped as error:
        reason, detail = "OPERATOR_STOP", str(error)
    except TimeoutError as error:
        reason, detail = "BUDGET_EXHAUSTED", str(error)
    except (DockerError, OSError, ValueError, TypeError, KeyError) as error:
        reason, detail = "ENVIRONMENT_ERROR", str(error)
    try:
        return control.finish(scanner.docker, scanner.result(reason, detail))
    finally:
        if scanner.sandbox is not None:
            scanner.sandbox.close_feeds()
