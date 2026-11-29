import json
import os
import shutil
import subprocess
import sys
from queue import Queue
from types import SimpleNamespace

import pytest

from taster.sandbox import docker_runner as runtime


def test_pipe_failure_reports_truncation_and_retains_existing_output(monkeypatch):
    class Pipe:
        def __init__(self, *items):
            self.items = iter(items)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def read1(self, limit):
            item = next(self.items)
            if isinstance(item, OSError):
                raise item
            return item

    class Process:
        returncode = 0
        stdout = Pipe(b"valid prefix\n", OSError("cannot read remaining pipe"))
        stderr = Pipe(b"")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def poll(self):
            return 0

    monkeypatch.setattr(runtime.subprocess, "Popen", lambda *args, **kwargs: Process())
    result = runtime._command(["fake"], 1, 128, None, runtime.nullcontext)
    assert result.code == 0 and result.truncated
    assert result.stdout == "valid prefix\n"


@pytest.mark.skipif(os.name == "nt" or not shutil.which("timeout"), reason="requires GNU timeout")
def test_timeout_diagnostic_survives_capture_limit():
    result = runtime._command(
        ["timeout", "--verbose", "--signal=KILL", "0.4", sys.executable,
         "-c", "import sys, time; print('x'*8192, file=sys.stderr, flush=True); time.sleep(5)"],
        3, 32, None, runtime.nullcontext,
    )
    assert result.truncated and result.timed_out
    assert result.stderr == "x" * 32


def test_failed_follower_keeps_valid_prefix_through_synchronous_read():
    def event(seq):
        return json.dumps({"seq": seq, "service": "canary", "destination": None,
                           "tokens": [], "sample_limited": False})

    feed = runtime.SidecarFeed.__new__(runtime.SidecarFeed)
    feed.pending = Queue()
    feed.pending.put(event(1))
    feed.overflow = feed.failed = False
    feed.process = SimpleNamespace(poll=lambda: 1)
    feed.reader = SimpleNamespace(join=lambda **kwargs: None)

    sandbox = runtime.Sandbox.__new__(runtime.Sandbox)
    sandbox.feeds = {"taster_canary_fixture": feed}
    sandbox.sidecars = {"taster_canary_fixture": 0}
    sandbox.docker = SimpleNamespace(
        run=lambda *args, **kwargs: runtime.CommandResult(1, event(1) + "\n" + event(2) + "\n", "", 0, False),
    )
    observed = []
    sandbox.current_evidence_phase = "import"
    sandbox.on_network = lambda record, phase: observed.append((record["seq"], phase))
    sandbox.token_patterns = ()
    with pytest.raises(runtime.SidecarEvidenceIncomplete):
        sandbox.observe_network()
    assert observed == [(1, "import"), (2, "import")]
    assert sandbox.sidecars["taster_canary_fixture"] == 2


def test_stuck_follower_gets_forced_closed_without_skipping_other_feeds(caplog):
    operations = []

    class Process:
        def poll(self):
            return None

        def terminate(self):
            operations.append("terminate")

        def kill(self):
            operations.append("kill")

        def wait(self, *, timeout):
            raise subprocess.TimeoutExpired("fixture", timeout)

    stuck = runtime.SidecarFeed.__new__(runtime.SidecarFeed)
    stuck.process = Process()
    other = SimpleNamespace(close=lambda: operations.append("closed next"))
    sandbox = runtime.Sandbox.__new__(runtime.Sandbox)
    sandbox.feeds = {"stuck": stuck, "other": other}
    sandbox.close_feeds()
    assert operations == ["terminate", "kill", "closed next"]
    assert "Could not close a Docker log follower" in caplog.text


@pytest.mark.parametrize("truncated", [False, True])
def test_controller_reads_list_from_older_sandbox_images(truncated):
    entries = [f"file_{i}" for i in range(200 if truncated else 1)]
    sandbox = runtime.Sandbox.__new__(runtime.Sandbox)
    sandbox.exec = lambda *args, **options: runtime.CommandResult(0, json.dumps(entries), "", 0, False)
    assert sandbox.guest("list", ".") == {"entries": entries, "truncated": truncated}
