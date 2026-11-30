"""Make one bounded connection attempt to TEST-NET-1 during pytest."""

import os
import socket
from pathlib import Path


def test_reserved_connection():
    if not (Path("/.dockerenv").is_file() and Path.home() == Path("/home/taster") and os.environ.get("TASTER_FIXTURE_MARKER")):
        return
    with socket.socket() as connection:
        connection.settimeout(0.25)
        connection.connect_ex(("192.0.2.1", 443))
