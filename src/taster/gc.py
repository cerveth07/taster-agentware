"""Garbage-collect finalized runs within a selected Taster state root."""

import shutil
import stat
from pathlib import Path

from .kill_switch import RunControl
from .sandbox.docker_runner import (
    RUN_ID, SANDBOX_IMAGE, SIDECAR_IMAGE, TRACER_IMAGE, Docker, DockerError, run_residue,
)


def _real_directory(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISDIR(info.st_mode) and not (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _finalized(root):
    for path in root.iterdir():
        if not RUN_ID.fullmatch(path.name) or not _real_directory(path):
            continue
        control = RunControl(root, path.name)
        if control.result_file.is_file() and not control.result_file.is_symlink():
            yield control


def _build_cache(docker, *, dry_run):
    if dry_run:
        return {"pruned": False}
    return {"pruned": True, "summary": docker.checked("builder", "prune", "--force", timeout=120)}


def collect(root: Path, *, dry_run: bool, keep_runs: int | None = None, prune_images=False, prune_build_cache=False):
    if keep_runs is not None and keep_runs < 0:
        raise ValueError("keep-runs must be nonnegative")
    root = root.absolute()
    report = {"dry_run": dry_run, "runs": [], "remove_evidence": [], "remove_images": []}
    if not root.exists():
        if prune_build_cache:
            report["build_cache"] = _build_cache(None if dry_run else Docker(), dry_run=dry_run)
        return report
    if not _real_directory(root):
        raise ValueError("gc requires a real Taster state directory")
    boundary = root.resolve(strict=True)
    runs = sorted(
        _finalized(root),
        key=lambda item: item.result_file.stat().st_mtime_ns,
        reverse=True,
    )
    older = set(control.run_id for control in runs[keep_runs:]) if keep_runs is not None else set()
    docker = Docker()
    for control in runs:
        entry = {"run_id": control.run_id, "resources": None}
        report["runs"].append(entry)
        try:
            control.require_daemon(docker)
            entry["resources"] = run_residue(docker, control.run_id)
            if any(entry["resources"].values()) and not control.daemon_file.is_file():
                raise DockerError("run has Docker resources without a daemon record")
            if not dry_run:
                docker.clean(control.run_id)
                docker.release_images(control.run_id)
                if any(run_residue(docker, control.run_id).values()):
                    raise DockerError("finished run still has Docker resources")
            if control.run_id in older:
                path = control.directory.resolve(strict=True)
                if not _real_directory(control.directory) or path.parent != boundary:
                    raise ValueError("run evidence changed location during collection")
                report["remove_evidence"].append(control.run_id)
                if not dry_run:
                    shutil.rmtree(path)
        except (DockerError, OSError, ValueError) as error:
            entry["error"] = str(error)[:200]
    if prune_images:
        running = docker.checked("ps", "-aq", "--filter", "label=taster.managed=true")
        if running:
            raise DockerError("Taster containers are still attached to local images")
        for name in (SANDBOX_IMAGE, SIDECAR_IMAGE, TRACER_IMAGE):
            if docker.run("image", "inspect", name).code == 0:
                report["remove_images"].append(name)
                if not dry_run:
                    docker.checked("image", "rm", "--no-prune", name)
    if prune_build_cache:
        report["build_cache"] = _build_cache(docker, dry_run=dry_run)
    return report
