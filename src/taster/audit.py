import errno
import hashlib
import hmac
import json
import os
import stat
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

if os.name == "nt":
    import msvcrt
else:
    import fcntl


ZERO_HEAD = "0" * 64
ENTRY_FIELDS = {"seq", "time_ns", "event", "details", "prev_hash", "hash"}
MAX_ENTRY_BYTES = 64 * 1024


class AuditError(ValueError):
    pass


@dataclass(frozen=True)
class AuditVerification:
    head: str
    entries: int


def _open_regular(path: Path, flags: int) -> int:
    try:
        info = path.lstat()
    except FileNotFoundError:
        info = None
    if info is not None and not stat.S_ISREG(info.st_mode):
        raise AuditError("Expected a regular audit file")
    fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
    actual = os.fstat(fd)
    if stat.S_ISREG(actual.st_mode) and (info is None or os.path.samestat(info, actual)):
        return fd
    os.close(fd)
    raise AuditError("Expected a regular audit file")


@contextmanager
def file_lock(path: Path, *, timeout: float = 10):
    """Lock a stable file across processes. Keep it in place after releasing."""
    fd = _open_regular(Path(path), os.O_CREAT | os.O_RDWR)
    acquired = False
    deadline = time.monotonic() + timeout
    try:
        while not acquired:
            try:
                if os.name == "nt":
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except OSError as exc:
                if exc.errno not in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
                    raise
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Lock busy: {path.name}") from exc
                time.sleep(0.01)
        yield
    finally:
        os.close(fd)


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _verify_stream(stream, expected_head: str | None = None, visit=None) -> AuditVerification:
    head = ZERO_HEAD
    entries = 0
    while raw := stream.readline(MAX_ENTRY_BYTES + 1):
        entries += 1
        if len(raw) > MAX_ENTRY_BYTES or not raw.endswith(b"\n"):
            raise AuditError(f"Invalid audit record length at line {entries}")
        try:
            entry = json.loads(raw)
            if (
                not isinstance(entry, dict)
                or entry.keys() != ENTRY_FIELDS
                or type(entry["seq"]) is not int
                or entry["seq"] != entries
                or type(entry["time_ns"]) is not int
                or entry["time_ns"] <= 0
                or not isinstance(entry["event"], str)
                or not entry["event"]
                or not isinstance(entry["details"], dict)
                or entry["prev_hash"] != head
                or _canonical(entry) + b"\n" != raw
            ):
                raise ValueError
            claimed = entry.pop("hash")
            head = hashlib.sha256(_canonical(entry)).hexdigest()
            if (
                not isinstance(claimed, str)
                or not claimed.isascii()
                or not hmac.compare_digest(claimed, head)
            ):
                raise ValueError
        except (ValueError, TypeError, RecursionError) as exc:
            raise AuditError(f"Invalid audit record at line {entries}") from exc
        if visit is not None:
            visit(entry)
    if expected_head is not None and (
        not expected_head.isascii() or not hmac.compare_digest(head, expected_head)
    ):
        raise AuditError("Audit head differs from the independently saved head")
    return AuditVerification(head, entries)


def verify(path: Path, expected_head: str | None = None, *, visit=None) -> AuditVerification:
    with os.fdopen(_open_regular(Path(path), os.O_RDONLY), "rb") as stream:
        return _verify_stream(stream, expected_head, visit)


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")

    def append(self, event: str, **details) -> str:
        if not isinstance(event, str) or not event:
            raise AuditError("An audit event needs a name")
        with (
            file_lock(self.lock_path),
            os.fdopen(_open_regular(self.path, os.O_CREAT | os.O_RDWR), "r+b") as stream,
        ):
            previous = _verify_stream(stream)
            entry = {
                "seq": previous.entries + 1,
                "time_ns": time.time_ns(),
                "event": event,
                "details": details,
                "prev_hash": previous.head,
            }
            entry["hash"] = hashlib.sha256(_canonical(entry)).hexdigest()
            record = _canonical(entry) + b"\n"
            if len(record) > MAX_ENTRY_BYTES:
                raise AuditError("Audit record exceeds its size limit")
            stream.write(record)
            stream.flush()
            os.fsync(stream.fileno())
            return entry["hash"]
