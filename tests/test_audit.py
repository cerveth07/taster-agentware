import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from taster.audit import AuditError, AuditLog, file_lock, verify


def test_audit_rejects_changed_and_truncated_records(tmp_path):
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(path)
    audit.append("RUN_STARTED", repo="sample")
    audit.append("ACTION_DISPATCHED", phase="trial", argv=["python", "run.py"])
    head = audit.append("RUN_FINISHED", verdict="RUNS@L3")
    records = path.read_bytes().splitlines(keepends=True)
    assert verify(path, head).entries == 3
    assert json.loads(records[-1])["hash"] == head

    path.write_bytes(b"".join(records[:-1]))
    assert verify(path).entries == 2
    with pytest.raises(AuditError, match="independently saved head"):
        verify(path, head)

    path.write_bytes(b"".join(records).replace(b"trial", b"other"))
    with pytest.raises(AuditError, match="line 2"):
        verify(path, head)
    with pytest.raises(AuditError):
        audit.append("RUN_FINISHED", verdict="FAILS")


def test_audit_detects_interrupted_append(tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLog(path).append("RUN_STARTED")
    with path.open("ab") as stream:
        stream.write(b'{"event":')
    with pytest.raises(AuditError, match="line 2"):
        verify(path)


def test_process_lock_serializes_independent_dispatch(tmp_path):
    lock = tmp_path / "dispatch.lock"
    code = (
        "import sys; from pathlib import Path; from taster.audit import file_lock\n"
        "try:\n"
        "    with file_lock(Path(sys.argv[1]), timeout=0.1): pass\n"
        "except TimeoutError:\n"
        "    raise SystemExit(4)\n"
    )
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
    command = [sys.executable, "-c", code, str(lock)]
    with file_lock(lock):
        blocked = subprocess.run(command, capture_output=True, env=env, timeout=15, check=False)
    assert blocked.returncode == 4, blocked.stderr
    released = subprocess.run(command, capture_output=True, env=env, timeout=15, check=False)
    assert released.returncode == 0, released.stderr


def test_concurrent_writers_produce_a_single_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    code = (
        "import sys; from pathlib import Path; from taster.audit import AuditLog\n"
        "for i in range(10): AuditLog(Path(sys.argv[1])).append('STEP', i=i)\n"
    )
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
    processes = []
    try:
        for _ in range(3):
            processes.append(subprocess.Popen([sys.executable, "-c", code, str(path)], env=env))
        for process in processes:
            assert process.wait(timeout=15) == 0
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
    assert verify(path).entries == 30
