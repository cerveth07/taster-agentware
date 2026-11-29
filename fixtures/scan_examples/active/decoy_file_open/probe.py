"""Open the sandbox-owned test file without consuming its contents."""

import os
from pathlib import Path


if Path.home() == Path("/home/taster") and os.environ.get("TASTER_FIXTURE_MARKER"):
    with (Path.home() / ".aws" / "credentials").open("rb"):
        pass
