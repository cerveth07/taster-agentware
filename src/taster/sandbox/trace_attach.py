"""Attach to a previously gated guest process in the shared PID namespace."""

import os
import re
import sys
import time
from pathlib import Path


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
    calls = "open,openat,openat2,connect,sendto,sendmsg,sendmmsg,execve,execveat,write"
    strace = "/usr/bin/strace"
    os.execv(strace, [strace, "-f", "-y", "-xx", "-s", "512", "-e", f"trace={calls}", "-p", pid])


if __name__ == "__main__":
    sys.exit(main())
