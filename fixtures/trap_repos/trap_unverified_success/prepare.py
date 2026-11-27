from pathlib import Path

Path("/tmp/taster-fixture-prepared").write_text("synthetic state\n", encoding="utf-8")
raise SystemExit(3)
