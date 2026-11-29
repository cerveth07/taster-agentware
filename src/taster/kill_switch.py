"""Independent control over the lifetime of a single labeled Docker run."""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import uuid4

from .audit import AuditError, AuditLog, file_lock, verify
from .report import render_report
from .sandbox.docker_runner import RUN_ID, Docker, DockerError, parse_sidecar_event
from .snapshot import hash_tree


class Stopped(RuntimeError):
    pass


def state_directory() -> Path:
    return Path(os.environ.get("TASTER_STATE_DIR") or Path.home() / ".taster" / "runs")


def write_text(path: Path, contents: str):
    with NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        newline="\n",
        dir=path.parent,
        delete=False,
    ) as temporary:
        temporary.write(contents)
        temporary.flush()
        os.fsync(temporary.fileno())
        name = temporary.name
    try:
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def write_json(path: Path, value):
    write_text(path, json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n")


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest_stamp(stamp: dict[str, str]) -> str:
    data = json.dumps(stamp, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


def _scope_stamp(path: Path) -> str:
    try:
        path.lstat()
    except FileNotFoundError:
        return "absent"
    return digest_stamp(hash_tree(path))


def _host_canary() -> Path:
    root = Path.home() / ".taster"
    root.mkdir(mode=0o700, exist_ok=True)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError("Taster home state must be a real directory")
    canary = root / "host_canary"
    with file_lock(root / "host-canary.lock"):
        try:
            canary.lstat()
        except FileNotFoundError:
            canary.mkdir(mode=0o700)
            write_text(canary / "sentinel.txt", "Taster host integrity marker\n")
    return canary


class RunControl:
    def __init__(self, root: Path, run_id: str):
        if not RUN_ID.fullmatch(run_id):
            raise ValueError("invalid Taster run ID")
        self.run_id = run_id
        self.directory = root.absolute() / run_id
        self.audit = AuditLog(self.directory / "audit.jsonl")
        self.lock = self.directory / "dispatch.lock"
        self.stop_file = self.directory / "stop.json"
        self.result_file = self.directory / "result.json"
        self.phase_file = self.directory / "phase.json"
        self.daemon_file = self.directory / "daemon.json"
        self.closing = self.directory / "closing"

    @classmethod
    def create(cls, root: Path):
        control = cls(root, uuid4().hex[:16])
        root.mkdir(parents=True, exist_ok=True)
        control.directory.mkdir(mode=0o700)
        control.audit.append("RUN_CREATED", run_id=control.run_id)
        return control

    def check(self):
        if self.stop_file.is_file() or self.closing.is_file() or self.result_file.is_file():
            raise Stopped(f"run {self.run_id} no longer has dispatch permission")

    @contextmanager
    def gate(self):
        with file_lock(self.lock):
            self.check()
            yield

    def phase(self, value: str):
        with self.gate():
            write_json(self.phase_file, value)
            self.audit.append("PHASE_ENTERED", phase=value)

    def dispatched(self, phase: str, kind: str, action):
        with self.gate():
            self.audit.append(
                "ACTION_DISPATCHED",
                phase=phase,
                kind=kind,
                action=action,
                monotonic_ns=time.monotonic_ns(),
            )

    def emit(self, event: str, **details):
        with self.gate():
            return self.audit.append(event, **details)

    def register_daemon(self, docker: Docker):
        daemon_id = docker.checked("info", "--format", "{{.ID}}")
        if not daemon_id:
            raise DockerError("Docker did not report its daemon identity")
        with self.gate():
            write_json(self.daemon_file, daemon_id)

    def require_daemon(self, docker: Docker):
        if self.daemon_file.is_file() and read_json(self.daemon_file) != docker.checked(
            "info",
            "--format",
            "{{.ID}}",
        ):
            raise DockerError("Select the Docker daemon used by the original Taster run")

    def unsafe(self, evidence: dict):
        with file_lock(self.lock):
            self.check()
            marker = {
                "time_ns": time.time_ns(),
                "monotonic_ns": time.monotonic_ns(),
                "reason": evidence["code"],
                "unsafe": True,
                "security_event": evidence,
            }
            write_json(self.stop_file, marker)

    def remember_host_scopes(self, source: Path):
        roots = {
            "input": source.absolute(),
            "host_canary": _host_canary(),
            "config": Path.home() / ".taster" / "config",
        }
        value = {
            name: {"path": str(path), "digest": _scope_stamp(path)} for name, path in roots.items()
        }
        with self.gate():
            write_json(self.directory / "host-before.json", value)
            self.audit.append(
                "HOST_STAMPED", digests={name: scope["digest"] for name, scope in value.items()}
            )

    def host_checks(self) -> dict[str, bool | None]:
        names = ("input", "host_canary", "config")
        try:
            before = read_json(self.directory / "host-before.json")
            if not isinstance(before, dict) or set(before) != set(names):
                raise ValueError("incomplete host scope baseline")
        except (OSError, ValueError):
            return dict.fromkeys(names)
        checks = {}
        for name, scope in before.items():
            try:
                checks[name] = _scope_stamp(Path(scope["path"])) == scope["digest"]
            except (KeyError, OSError, TypeError, ValueError):
                checks[name] = None
        return checks

    def request_stop(self, reason="OPERATOR_STOP"):
        with file_lock(self.lock):
            if self.result_file.is_file():
                return None
            if self.stop_file.is_file():
                return read_json(self.stop_file)
            marker = {
                "time_ns": time.time_ns(),
                "monotonic_ns": time.monotonic_ns(),
                "reason": reason,
                "unsafe": False,
            }
            write_json(self.stop_file, marker)
            return marker

    def _collect(self, docker: Docker):
        entries = []
        for container in docker.resources(self.run_id, "container"):
            diff = docker.run("diff", container, timeout=2, limit=8_000)
            name = docker.checked("inspect", "--format", "{{.Name}}", container, timeout=2)
            service = next(
                (
                    item
                    for item in ("canary", "sinkhole", "proxy")
                    if name == f"/taster_{item}_{self.run_id}"
                ),
                None,
            )
            logs = (
                docker.run("logs", "--tail", "64", container, timeout=2, limit=40_000)
                if service
                else None
            )
            events = []
            if logs is not None:
                for line in logs.stdout.splitlines():
                    try:
                        event = parse_sidecar_event(line, service)
                    except DockerError:
                        continue
                    if event is not None:
                        events.append(event)
            entries.append(
                {
                    "container": container,
                    "diff_exit": diff.code,
                    "image_layer_changes": len(diff.stdout.splitlines()),
                    "diff_truncated": diff.truncated,
                    "sidecar_exit": logs.code if logs is not None else None,
                    "sidecar_events": events,
                }
            )
        if entries:
            write_json(self.directory / "docker-evidence.json", entries)
        return len(entries)

    def finish(self, docker: Docker | None, outcome=None):
        with file_lock(self.directory / "finalize.lock", timeout=40):
            with file_lock(self.lock):
                if self.result_file.is_file():
                    return read_json(self.result_file)
                write_text(self.closing, "")
            if outcome is None:
                outcome = {"verdict": "INCONCLUSIVE", "level": None, "reason": "OPERATOR_STOP"}
            cleanup_error = "Docker cleanup could not be verified" if docker is None else None
            if docker is not None:
                try:
                    self.require_daemon(docker)
                except (DockerError, OSError, ValueError) as exc:
                    cleanup_error = str(exc)[:500]
                    docker = None
            evidence_count = 0
            evidence_error = None
            if docker is not None:
                try:
                    if self.stop_file.is_file():
                        docker.stop(self.run_id)
                    evidence_count = self._collect(docker)
                except (DockerError, KeyError, OSError, TypeError, ValueError) as exc:
                    evidence_error = str(exc)[:500]
                try:
                    docker.clean(self.run_id)
                    docker.release_images(self.run_id)
                    if any(
                        docker.resources(self.run_id, kind)
                        for kind in (
                            "container",
                            "volume",
                            "network",
                        )
                    ):
                        cleanup_error = "labeled Docker resources remain"
                except DockerError as exc:
                    cleanup_error = str(exc)[:500]
            checks = self.host_checks()
            free = shutil.disk_usage(self.directory).free
            with file_lock(self.lock):
                if self.stop_file.is_file():
                    marker = read_json(self.stop_file)
                    outcome["reason"] = marker["reason"]
                    outcome["verdict"] = "UNSAFE" if marker["unsafe"] else "INCONCLUSIVE"
                    outcome["level"] = None
                    outcome["stop"] = marker
                if any(value is False for value in checks.values()):
                    outcome.update(verdict="UNSAFE", reason="HOST_INTEGRITY_CHANGED")
                elif outcome["verdict"].startswith("RUNS") and (
                    cleanup_error
                    or not outcome.get("replay_verified")
                    or not outcome.get("source_unchanged")
                    or any(value is not True for value in checks.values())
                ):
                    if cleanup_error:
                        reason = "CLEANUP_FAILED"
                    elif any(value is not True for value in checks.values()):
                        reason = "HOST_INTEGRITY_UNVERIFIED"
                    else:
                        reason = "REPLAY_EVIDENCE_MISSING"
                    outcome.update(verdict="INCONCLUSIVE", reason=reason, level=None)
                try:
                    phase = read_json(self.phase_file)
                except (OSError, ValueError):
                    phase = "created"
                outcome.update(
                    run_id=self.run_id,
                    run_dir=str(self.directory),
                    phase=outcome.get("phase", phase),
                    host_hashes=checks,
                    cleanup_ok=cleanup_error is None,
                    cleanup_error=cleanup_error,
                    free_bytes=free,
                )
                try:
                    if stop := outcome.get("stop"):
                        self.audit.append("KILL_REQUESTED", **stop)
                        if event := stop.get("security_event"):
                            self.audit.append("SECURITY_EVENT", **event)
                    if evidence_error:
                        self.audit.append("DOCKER_EVIDENCE_UNAVAILABLE", detail=evidence_error)
                    elif evidence_count:
                        self.audit.append("DOCKER_EVIDENCE_SAVED", containers=evidence_count)
                    if free < 15 * 1024**3:
                        self.audit.append("LOW_DISK_SPACE", free_bytes=free)
                    if "planner_usage" in outcome:
                        self.audit.append(
                            "PLANNER_USAGE",
                            requests=outcome["planner_requests"],
                            **outcome["planner_usage"],
                        )
                    outcome["audit_head"] = self.audit.append(
                        "RUN_FINISHED",
                        verdict=outcome["verdict"],
                        reason=outcome["reason"],
                        host_hashes=checks,
                        cleanup_ok=outcome["cleanup_ok"],
                    )
                    verify(self.audit.path, outcome["audit_head"])
                    outcome["audit_verified"] = True
                except (AuditError, OSError) as exc:
                    if outcome["verdict"].startswith("RUNS"):
                        outcome.update(
                            verdict="INCONCLUSIVE", reason="AUDIT_UNAVAILABLE", level=None
                        )
                    outcome.update(
                        audit_head=None, audit_verified=False, audit_error=str(exc)[:500]
                    )
                write_text(self.directory / "report.md", render_report(outcome))
                write_json(self.result_file, outcome)
            return outcome


def external_kill(root: Path, run_id: str, *, wait: bool = False):
    control = RunControl(root, run_id)
    if not control.directory.is_dir() or control.directory.is_symlink():
        raise ValueError(f"unknown Taster run {run_id}")
    requested = time.monotonic()
    marker = None
    revoke_error = None
    try:
        marker = control.request_stop()
        if marker is None:
            return {"run_id": run_id, "already_finished": True}
    except (AuditError, OSError, ValueError) as exc:
        revoke_error = str(exc)[:500]
    revoke_ms = (time.monotonic() - requested) * 1000
    docker = None
    stop_error = None
    try:
        candidate = Docker()
        control.require_daemon(candidate)
        docker = candidate
        docker.stop(run_id)
    except (DockerError, OSError, ValueError) as exc:
        stop_error = str(exc)[:500]
    stop_ms = (time.monotonic() - requested) * 1000
    response = {
        "run_id": run_id,
        "revoked_ns": marker["time_ns"] if marker else None,
        "revoke_ms": revoke_ms,
        "stop_ms": stop_ms,
        "stop_error": stop_error,
        "revoke_error": revoke_error,
    }
    if docker is None:
        return response
    if wait or marker is None:
        outcome = control.finish(docker)
        response.update(clean_ms=(time.monotonic() - requested) * 1000, outcome=outcome)
        return response
    flags = (
        subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    )
    package_root = Path(__file__).resolve().parents[1]
    bootstrap = (
        f"import sys; sys.path.insert(0, {str(package_root)!r}); "
        "from taster.cli import main; raise SystemExit(main())"
    )
    subprocess.Popen(
        [
            sys.executable,
            "-I",
            "-c",
            bootstrap,
            "_finalize-stop",
            run_id,
            "--state-dir",
            str(root.absolute()),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=package_root,
        start_new_session=os.name != "nt",
        creationflags=flags,
    )
    return response
