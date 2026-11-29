"""Offline integrity checks for a repository release evidence directory."""

import hashlib
import json
import re
from pathlib import Path

from .audit import verify

HASH = re.compile(r"[0-9a-f]{64}")
SUMS = "SHA256SUMS"
HEADS = "AUDIT_HEADS.json"


def _raise_walk_error(error):
    raise error


def _files(directory):
    if not directory.is_dir() or directory.is_symlink() or directory.is_junction():
        raise ValueError(f"expected a real evidence directory at {directory}")
    files = {}
    for root, dirs, names in directory.walk(on_error=_raise_walk_error):
        for name in (*dirs, *names):
            path = root / name
            if path.is_symlink() or path.is_junction():
                raise ValueError(f"evidence contains a linked path at {path.relative_to(directory)}")
        for name in names:
            path = root / name
            if not path.is_file():
                raise ValueError(f"expected a regular evidence file at {path.relative_to(directory)}")
            files[path.relative_to(directory).as_posix()] = path
    return files


def _object(path):
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected a JSON object in {path.name}")
    return value


def _manifest(path):
    hashes = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        digest, separator, name = line.partition("  ")
        if not (separator and name and HASH.fullmatch(digest)) or name in hashes:
            raise ValueError(f"invalid {SUMS} record at line {number}")
        hashes[name] = digest
    return hashes


def _same_paths(expected, actual, label):
    missing = sorted(expected - actual)
    unlisted = sorted(actual - expected)
    if missing or unlisted:
        raise ValueError(f"{label} inventory differs (missing {missing}, unlisted {unlisted})")


def _check_hashes(hashes, files):
    for name, expected in hashes.items():
        if name not in files:
            raise ValueError(f"evidence file missing at {name}")
        with files[name].open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                raise ValueError(f"SHA-256 mismatch at {name}")


def _records(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _records(child)
    elif isinstance(value, list):
        for child in value:
            yield from _records(child)


def _legacy_v4_receipts(files):
    """The original release records per-artifact digests in its summary JSON."""
    hashes = {}
    heads = {}
    for name, path in files.items():
        if "/" in name or not name.endswith(".json"):
            continue
        for record in _records(_object(path)):
            for field in ("audit", "stdout"):
                digest = record.get(f"{field}_sha256")
                relative = record.get(field)
                if isinstance(relative, str) and isinstance(digest, str) and HASH.fullmatch(digest):
                    if hashes.setdefault(relative, digest) != digest:
                        raise ValueError(f"conflicting SHA-256 values for {relative}")
            if "audit_sha256" in record and isinstance(record.get("audit"), str):
                relative = record["audit"]
                head = {"head": record.get("audit_head"), "entries": record.get("audit_entries")}
                if heads.setdefault(relative, head) != head:
                    raise ValueError(f"conflicting audit receipts for {relative}")
    return hashes, heads


def verify_evidence(directory: Path) -> dict:
    directory = directory.absolute()
    files = _files(directory)
    if "freeze.json" not in files:
        raise ValueError(f"freeze.json is missing from {directory}")
    _object(files["freeze.json"])
    full_manifest = SUMS in files
    if full_manifest:
        hashes = _manifest(files[SUMS])
        _same_paths(hashes.keys(), files.keys() - {SUMS}, SUMS)
        if HEADS not in files:
            raise ValueError(f"{HEADS} is missing from {directory}")
        _check_hashes(hashes, files)
        heads = _object(files[HEADS])
    elif directory.name == "v4-final":
        hashes, heads = _legacy_v4_receipts(files)
        _check_hashes(hashes, files)
    else:
        raise ValueError(f"{SUMS} is missing from {directory}")
    audits = {name for name in files if name.endswith(".jsonl")}
    if not audits:
        raise ValueError(f"no audit chains found in {directory}")
    _same_paths(heads.keys(), audits, "audit")
    entries = 0
    for name, receipt in sorted(heads.items()):
        if (
            not isinstance(receipt, dict)
            or not isinstance(receipt.get("head"), str)
            or not HASH.fullmatch(receipt["head"])
            or type(receipt.get("entries")) is not int
            or receipt["entries"] < 1
        ):
            raise ValueError(f"invalid audit receipt for {name}")
        try:
            result = verify(files[name], receipt["head"])
        except (OSError, ValueError) as exc:
            raise ValueError(f"audit verification failed at {name}: {exc}") from exc
        if result.entries != receipt["entries"]:
            raise ValueError(f"audit entry count differs at {name}")
        entries += result.entries
    return {
        "directory": str(directory),
        "full_manifest": full_manifest,
        "files_hashed": len(hashes),
        "audit_chains": len(audits),
        "audit_entries": entries,
    }
