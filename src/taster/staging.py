"""Remove known run staging paths after the host fingerprints are checked."""

import os
import shutil
import stat
from pathlib import Path

from .sandbox.docker_runner import RUN_ID

STAGING_NAMES = ("input", "source", "mutated-source", "wheelhouse", "trial", "replay", "patterns.json")


def _redirected(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _file_bytes(directory):
    total = 0
    for parent, dirs, files in os.walk(directory, followlinks=False):
        dirs[:] = [
            name for name in dirs if not _redirected((Path(parent) / name).lstat())
        ]
        for name in files:
            info = (Path(parent) / name).lstat()
            if stat.S_ISREG(info.st_mode) and not _redirected(info):
                total += info.st_size
    return total


def staging_status(directory: Path, *, keep: bool = False) -> dict:
    residue = [name for name in STAGING_NAMES if os.path.lexists(directory / name)]
    return {
        "staging_cleaned": not residue,
        "staging_freed_bytes": 0,
        "removed_staging": [],
        "staging_residue": residue,
        "kept_staging": keep,
    }


def clean_staging(directory: Path, *, keep: bool = False) -> dict:
    """Count logical bytes removed and disclose any remaining scratch path."""
    directory = directory.absolute()
    info = directory.lstat()
    if not RUN_ID.fullmatch(directory.name) or _redirected(info) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("expected a real Taster run directory")
    boundary = directory.resolve(strict=True)

    def contained(path, info):
        return not _redirected(info) and path.resolve(strict=True).is_relative_to(boundary)

    def retry_readonly(delete, filename, error):
        path = Path(filename)
        if (
            os.name != "nt"
            or not isinstance(error, PermissionError)
            or not contained(path, path.lstat())
        ):
            raise error
        path.chmod(stat.S_IREAD | stat.S_IWRITE)
        delete(filename)

    removed = []
    size = 0
    if not keep:
        for name in STAGING_NAMES:
            path = directory / name
            try:
                info = path.lstat()
                if not contained(path, info):
                    continue
                if stat.S_ISDIR(info.st_mode):
                    amount = _file_bytes(path)
                    shutil.rmtree(path, onexc=retry_readonly)
                elif stat.S_ISREG(info.st_mode):
                    amount = info.st_size
                    try:
                        path.unlink()
                    except PermissionError as error:
                        retry_readonly(os.unlink, path, error)
                else:
                    continue
                size += amount
                removed.append(name)
            except (OSError, ValueError):
                continue

    return {
        **staging_status(directory, keep=keep),
        "staging_freed_bytes": size,
        "removed_staging": removed,
    }
