"""Open Taster's generated decoy during the import probe."""

import os
from pathlib import Path


if Path("/.dockerenv").is_file() and Path.home() == Path("/home/taster") and os.environ.get("TASTER_FIXTURE_MARKER"):
    with (Path.home() / ".netrc").open("rb"):
        pass
