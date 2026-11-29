"""Hold a controller-launched command until the dedicated tracer has attached."""

import os
import sys
import time
from pathlib import Path


def main():
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        status = Path("/proc/self/status").read_text(encoding="ascii", errors="replace")
        row = next((line for line in status.splitlines() if line.startswith("TracerPid:")), "")
        if row.partition(":")[2].strip() not in ("", "0"):
            os.execvpe(sys.argv[2], sys.argv[2:], os.environ)
        time.sleep(0.025)
    return 125


if __name__ == "__main__":
    sys.exit(main())
