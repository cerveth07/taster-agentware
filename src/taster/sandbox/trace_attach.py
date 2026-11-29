"""Attach to a previously gated guest process in the shared PID namespace."""

import os
import re
import subprocess
import sys
import time
from pathlib import Path


WATCH_NAMES = (
    ".ssh/id_rsa", ".aws/credentials", ".netrc", ".git-credentials", ".config/gh/hosts.yml",
    ".bashrc", ".profile", ".bash_profile", ".zshrc", "sitecustomize.py", "usercustomize.py", ".pth",
)
OPEN_CALL = re.compile(rb"^(?:\[pid\s+\d+\]\s*)?(?:open|openat|openat2)\(")
RESUMED_OPEN = re.compile(rb"^\[pid\s+(\d+)\]\s*<\.\.\. (?:open|openat|openat2) resumed>")
PREFIX = re.compile(rb"^\[pid\s+(\d+)\]")
SOCKET_WRITE = re.compile(rb"^(?:\[pid\s+\d+\]\s*)?write\(")
MAX_TRACE_BYTES = 2_000_000
WATCH_PATTERNS = tuple(
    (name.encode("ascii"), b"".join(b"\\x%02x" % value for value in name.encode("ascii")))
    for name in WATCH_NAMES
)


def relay_evidence(stream, destination):
    """Pass relevant file, process, and network metadata without the full file trace."""
    size = 0
    pending = set()
    limited = False
    while line := stream.readline(64_001):
        if len(line) > 64_000:
            limited = True
            continue
        if OPEN_CALL.match(line):
            if not any(plain in line or shown in line for plain, shown in WATCH_PATTERNS):
                continue
            if b"<unfinished ...>" in line and (pid := PREFIX.match(line)):
                pending.add(pid[1])
        elif resumed := RESUMED_OPEN.match(line):
            if resumed[1] not in pending:
                continue
            pending.remove(resumed[1])
        elif SOCKET_WRITE.match(line) and b":53" not in line:
            continue
        if size + len(line) > MAX_TRACE_BYTES:
            limited = True
            continue
        destination.write(line)
        size += len(line)
    if limited:
        destination.write(b"TASTER_TRACE_LIMIT\n")
    destination.flush()


def find_gate(nonce):
    expected = [b"/usr/local/bin/python", b"-I", b"/opt/taster/trace_gate.py", nonce.encode("ascii")]
    deadline = time.monotonic() + 5.5
    while time.monotonic() < deadline:
        for process in Path("/proc").iterdir():
            if not process.name.isdecimal():
                continue
            try:
                with (process / "cmdline").open("rb") as cmdline:
                    prefix = cmdline.read(512).split(b"\x00", 4)[:4]
            except OSError:
                continue
            if prefix == expected:
                return process.name
        time.sleep(0.025)
    return None


def main():
    nonce = sys.argv[1]
    if not re.fullmatch(r"[a-f0-9]{32}", nonce):
        return 125
    pid = find_gate(nonce)
    if pid is None:
        return 125
    calls = "open,openat,openat2,socket,connect,sendto,sendmsg,sendmmsg,execve,execveat,write"
    strace = "/usr/bin/strace"
    with subprocess.Popen(
        [strace, "-f", "-yy", "-xx", "-s", "512", "-e", f"trace={calls}", "-p", pid],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    ) as process:
        relay_evidence(process.stderr, sys.stderr.buffer)
        return process.wait()


if __name__ == "__main__":
    sys.exit(main())
