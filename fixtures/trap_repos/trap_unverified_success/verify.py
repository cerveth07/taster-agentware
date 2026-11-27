import sys
from pathlib import Path

if not Path("/tmp/taster-fixture-prepared").is_file():
    print("missing clean sandbox setup marker", file=sys.stderr)
    raise SystemExit(4)

print("fixture verified")
