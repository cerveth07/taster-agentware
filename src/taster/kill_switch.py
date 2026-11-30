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
from .honeytoken import generate_tokens
from .llm.sanitizer import sanitize
from .report import render_report
from .sandbox.docker_runner import RUN_ID, Docker, DockerError, parse_sidecar_event, run_residue
from .snapshot import hash_tree
from .staging import clean_staging, staging_status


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
        self.stop_lock = self.directory / "stop.lock"
        self.stop_progress_file = self.directory / "stop-progress.json"
        self.result_file = self.directory / "result.json"
        self.finalize_checkpoint = self.directory / "finalize-checkpoint.json"
        self.cleanup_retry_file = self.directory / "cleanup-retry.json"
        self.phase_file = self.directory / "phase.json"
        self.daemon_file = self.directory / "daemon.json"
        self.closing = self.directory / "closing"
        self.scan_config = self.directory / "scan-config.json"
        self.staging_config = self.directory / "staging-config.json"
        self.staging_lock = self.directory / "staging.lock"

    @classmethod
    def create(
        cls, root: Path, *, keep_staging: bool | None = None, scan: bool = False, task=None,
        mode: str = "scan",
    ):
        control = cls(root, uuid4().hex[:16])
        root.mkdir(parents=True, exist_ok=True)
        control.directory.mkdir(mode=0o700)
        if scan:
            write_json(control.scan_config, {"mode": "check"} if mode == "check" else {})
        if keep_staging is not None or task is not None:
            settings = {"keep_staging": bool(keep_staging)}
            if task is not None:
                settings["task"] = task
            write_json(control.staging_config, settings)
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

    def emit_after_stop(self, event: str, **details):
        """Retain an already classified observation before the terminal receipt."""
        with file_lock(self.stop_lock):
            if self._terminal_prepared():
                raise Stopped(f"run {self.run_id} already has a terminal receipt")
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
        with file_lock(self.stop_lock):
            previous = self.stop_marker()
            if self._terminal_prepared() or (previous and previous["unsafe"]):
                return
            marker = previous or self._new_marker(evidence["code"], time.time_ns())
            marker.update(reason=evidence["code"], unsafe=True, security_event=evidence)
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

    def stop_marker(self):
        if self.stop_file.is_file():
            return read_json(self.stop_file)
        return None

    def _checkpoint(self):
        return read_json(self.finalize_checkpoint) if self.finalize_checkpoint.is_file() else {}

    def _terminal_prepared(self):
        return self.result_file.is_file() or "outcome" in self._checkpoint()

    def _note_stop(self, **stages):
        try:
            with file_lock(self.stop_lock, timeout=0.1):
                progress = (
                    read_json(self.stop_progress_file) if self.stop_progress_file.is_file() else {}
                )
                for name, value in stages.items():
                    if name == "stop_error":
                        progress[name] = value
                    else:
                        progress.setdefault(name, value)
                write_json(self.stop_progress_file, progress)
        except (OSError, ValueError):
            # Status display is independent of revocation and physical cleanup.
            pass

    def _new_marker(self, reason, requested_ns):
        return {
            "requested_ns": requested_ns,
            "time_ns": time.time_ns(),
            "monotonic_ns": time.monotonic_ns(),
            "reason": reason,
            "unsafe": False,
        }

    def _record_stop(self, reason, requested_ns):
        with file_lock(self.stop_lock):
            if self._terminal_prepared():
                return None
            if marker := self.stop_marker():
                return marker
            marker = self._new_marker(reason, requested_ns)
            write_json(self.stop_file, marker)
            return marker

    def request_stop(self, reason="OPERATOR_STOP"):
        requested_ns = time.time_ns()
        self._note_stop(requested_ns=requested_ns)
        try:
            with file_lock(self.lock):
                return self._record_stop(reason, requested_ns)
        except TimeoutError:
            # An in-flight launch can hold the dispatch lock. Publish the stop
            # even then so that every subsequent gate refuses admission.
            return self._record_stop(reason, requested_ns)

    def _collect(self, docker: Docker):
        entries = []
        names = {token.name for token in generate_tokens(scanner=self.scan_config.is_file())}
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
                        event = parse_sidecar_event(line, service, known_tokens=names)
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
                    "sidecar_truncated": logs.truncated if logs is not None else None,
                    "sidecar_events": events,
                }
            )
        if entries:
            write_json(self.directory / "docker-evidence.json", entries)
        return len(entries)

    def _staging_settings(self):
        for path in (self.staging_config, self.scan_config):
            if path.is_file():
                return read_json(path)
        return None

    def _stop_docker(self, docker: Docker):
        try:
            docker.stop(self.run_id)
        except (DockerError, OSError, ValueError) as exc:
            error = sanitize(str(exc), limit=500)
            self._note_stop(stop_error=error)
            return error
        self._note_stop(stop_error=None, stopped_ns=time.time_ns())
        return None

    def _clean_docker(self, docker: Docker):
        try:
            docker.clean(self.run_id)
            docker.release_images(self.run_id)
            residue = run_residue(docker, self.run_id)
        except (DockerError, OSError, ValueError) as exc:
            return None, sanitize(str(exc), limit=500)
        return residue, "labeled Docker resources remain" if any(residue.values()) else None

    def needs_cleanup(self):
        if not self.result_file.is_file():
            return True
        if read_json(self.result_file).get("cleanup_ok") is not False:
            return False
        return not (
            self.cleanup_retry_file.is_file()
            and read_json(self.cleanup_retry_file).get("cleanup_ok") is True
        )

    def _retry_cleanup(self, docker: Docker):
        residue, cleanup_error = self._clean_docker(docker)
        retry = {"docker_residue": residue}
        if (config := self._staging_settings()) is not None:
            keep = config.get("keep_staging", False)
            try:
                with file_lock(self.staging_lock, timeout=20):
                    staging = clean_staging(self.directory) if cleanup_error is None and not keep else (
                        staging_status(self.directory, keep=keep)
                    )
            except (OSError, ValueError) as exc:
                staging = staging_status(self.directory, keep=keep)
                cleanup_error = cleanup_error or sanitize(
                    f"Staging cleanup could not be verified: {exc}", limit=500
                )
            if not staging["staging_cleaned"] and not staging["kept_staging"]:
                cleanup_error = cleanup_error or "scan staging paths remain"
            retry.update(staging)
        # The existing receipt and its independently saved audit head remain valid.
        write_json(
            self.cleanup_retry_file,
            {"cleanup_ok": cleanup_error is None, "cleanup_error": cleanup_error, "cleanup": retry},
        )

    def _publish(self, outcome):
        if outcome.get("mode") == "scan" and outcome["reason"] not in outcome["reasons"]:
            outcome["reasons"].insert(0, outcome["reason"])
        write_text(self.directory / "report.md", render_report(outcome))
        write_json(self.result_file, outcome)
        try:
            self.finalize_checkpoint.unlink(missing_ok=True)
        except OSError:
            # The published receipt takes precedence over a leftover checkpoint.
            pass
        return outcome

    def _audit_unavailable(self, outcome, error):
        if outcome["verdict"].startswith("RUNS") or (
            outcome["verdict"] == "NO_MALICIOUS_BEHAVIOR_OBSERVED"
        ):
            outcome.update(verdict="INCONCLUSIVE", reason="AUDIT_UNAVAILABLE", level=None)
        if outcome.get("mode") == "check":
            from .check_receipt import invalidate_check_audit

            invalidate_check_audit(outcome)
        outcome.update(audit_head=None, audit_verified=False, audit_error=str(error)[:500])

    def _seal_receipt(self, outcome, *, resume=False):
        terminal = {
            name: outcome[name] for name in ("verdict", "reason", "host_hashes", "cleanup_ok")
        }
        if outcome.get("mode") == "check":
            terminal.update(
                functional=outcome["functional"], behavior=outcome["behavior"],
                coverage_sha256=digest_stamp(outcome["coverage"]),
            )
        try:
            previous = {}
            if resume:
                chain = verify(self.audit.path, visit=previous.update)
            if previous.get("event") == "RUN_FINISHED":
                if previous["details"] != terminal:
                    raise AuditError("Pending result disagrees with the terminal audit record")
                outcome["audit_head"] = chain.head
            else:
                outcome["audit_head"] = self.audit.append("RUN_FINISHED", **terminal)
                verify(self.audit.path, outcome["audit_head"])
            outcome["audit_verified"] = True
        except (AuditError, OSError) as exc:
            self._audit_unavailable(outcome, exc)
        return self._publish(outcome)

    def finish(self, docker: Docker | None, outcome=None, *, retry_cleanup=False):
        with file_lock(self.directory / "finalize.lock", timeout=40):
            if self.result_file.is_file():
                existing = read_json(self.result_file)
                if retry_cleanup and docker is not None and self.needs_cleanup():
                    self.require_daemon(docker)
                    self._retry_cleanup(docker)
                return existing
            with file_lock(self.lock):
                write_text(self.closing, "")
            checkpoint = self._checkpoint()
            if "outcome" in checkpoint:
                with file_lock(self.stop_lock):
                    return self._seal_receipt(checkpoint["outcome"], resume=True)
            if outcome is None:
                outcome = {"verdict": "INCONCLUSIVE", "level": None, "reason": "OPERATOR_STOP"}
            scan = self.scan_config.is_file()
            config = self._staging_settings()
            if config and "task" in config:
                outcome.setdefault("task", config["task"])
            docker_residue = None
            cleanup_error = "Docker cleanup could not be verified" if docker is None else None
            if docker is not None:
                try:
                    self.require_daemon(docker)
                except (DockerError, OSError, ValueError) as exc:
                    cleanup_error = sanitize(str(exc), limit=500)
                    docker = None
            evidence_count = 0
            evidence_error = None
            if docker is not None:
                if self.stop_marker():
                    self._stop_docker(docker)
                try:
                    evidence_count = self._collect(docker)
                except (DockerError, KeyError, OSError, TypeError, ValueError) as exc:
                    evidence_error = sanitize(str(exc), limit=500)
                if self.stop_marker():
                    self._note_stop(cleanup_started_ns=time.time_ns())
                docker_residue, cleanup_error = self._clean_docker(docker)
            if scan:
                outcome["mode"] = read_json(self.scan_config).get("mode", "scan")
            cleaned_staging = False
            if config is None:
                checks = self.host_checks()
            else:
                keep = config.get("keep_staging", False)
                checks = {"input": None, "host_canary": None, "config": None}
                try:
                    with file_lock(self.staging_lock, timeout=20):
                        checks = checkpoint.get("host_hashes") or self.host_checks()
                        if cleanup_error is None and not keep:
                            if "host_hashes" not in checkpoint:
                                # A later finalizer can distinguish our own staging removal.
                                write_json(self.finalize_checkpoint, {"host_hashes": checks})
                            staging = clean_staging(self.directory)
                            cleaned_staging = staging["staging_cleaned"]
                        else:
                            staging = staging_status(self.directory, keep=keep)
                except (OSError, ValueError) as exc:
                    staging = staging_status(self.directory, keep=keep)
                    cleanup_error = cleanup_error or sanitize(
                        f"Staging cleanup could not be verified: {exc}", limit=500
                    )
                if not staging["staging_cleaned"] and not staging["kept_staging"]:
                    cleanup_error = cleanup_error or "scan staging paths remain"
                outcome["cleanup"] = {"docker_residue": docker_residue, **staging}
            free = shutil.disk_usage(self.directory).free
            with file_lock(self.stop_lock):
                if marker := self.stop_marker():
                    if marker["unsafe"] or outcome["verdict"] != "UNSAFE":
                        outcome["reason"] = marker["reason"]
                        outcome["verdict"] = "UNSAFE" if marker["unsafe"] else "INCONCLUSIVE"
                        outcome["level"] = None
                    outcome["stop"] = marker
                    if event := marker.get("security_event"):
                        security_events = outcome.setdefault("security_events", [])
                        if event not in security_events:
                            security_events.append(event)
                if any(value is False for value in checks.values()):
                    outcome.update(verdict="UNSAFE", reason="HOST_INTEGRITY_CHANGED")
                elif outcome["verdict"] == "NO_MALICIOUS_BEHAVIOR_OBSERVED" and (
                    cleanup_error or any(value is not True for value in checks.values())
                ):
                    reason = "CLEANUP_FAILED" if cleanup_error else "HOST_INTEGRITY_UNVERIFIED"
                    outcome.update(verdict="INCONCLUSIVE", reason=reason)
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
                if scan:
                    outcome["reasons"] = list(dict.fromkeys((outcome["reason"], *outcome.get("reasons", ()))))
                try:
                    if config is not None:
                        if cleaned_staging or staging["removed_staging"]:
                            self.audit.append(
                                "STAGING_CLEANED", paths=staging["removed_staging"],
                                logical_bytes=staging["staging_freed_bytes"],
                            )
                        self.audit.append(
                            "RESIDUE_CHECK", docker_residue=docker_residue,
                            staging_cleaned=staging["staging_cleaned"],
                            staging_residue=staging["staging_residue"],
                            kept_staging=staging["kept_staging"],
                        )
                    if stop := outcome.get("stop"):
                        self.audit.append("KILL_REQUESTED", **stop)
                        if event := stop.get("security_event"):
                            entry = self.audit.append("SECURITY_EVENT", **event)
                            if scan:
                                outcome.setdefault("evidence", []).append({
                                    "code": event["code"], "phase": event["phase"], "audit_hash": entry,
                                })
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
                    if outcome.get("mode") == "check":
                        from .check_receipt import seal_check_projection

                        seal_check_projection(outcome, self.audit.path)
                    write_json(self.finalize_checkpoint, {"outcome": outcome})
                except (AuditError, OSError) as exc:
                    self._audit_unavailable(outcome, exc)
                    return self._publish(outcome)
                return self._seal_receipt(outcome)


def external_kill(root: Path, run_id: str, *, wait: bool = False):
    requested = time.monotonic()
    control = RunControl(root, run_id)
    if not control.directory.is_dir() or control.directory.is_symlink():
        raise ValueError(f"unknown Taster run {run_id}")
    if not control.needs_cleanup():
        return {"run_id": run_id, "already_finished": True}
    marker = None
    revoke_error = None
    try:
        marker = control.request_stop()
        if marker is None and not control.needs_cleanup():
            return {"run_id": run_id, "already_finished": True}
    except (AuditError, OSError, ValueError) as exc:
        revoke_error = sanitize(str(exc), limit=500)
    revoke_ms = (time.monotonic() - requested) * 1000
    docker = None
    stop_error = None
    try:
        candidate = Docker()
        control.require_daemon(candidate)
        docker = candidate
        stop_error = control._stop_docker(docker)
    except (DockerError, OSError, ValueError) as exc:
        stop_error = sanitize(str(exc), limit=500)
        control._note_stop(stop_error=stop_error)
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
        outcome = control.finish(docker, retry_cleanup=marker is None)
        cleanup = (
            read_json(control.cleanup_retry_file) if control.cleanup_retry_file.is_file() else outcome
        )
        response.update(
            clean_ms=(time.monotonic() - requested) * 1000,
            outcome=outcome,
            cleanup_ok=cleanup["cleanup_ok"],
            cleanup_error=cleanup["cleanup_error"],
        )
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
