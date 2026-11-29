"""Resolve a fixed reserved name inside the isolated Docker network."""

import os
import socket


if os.environ.get("TASTER_FIXTURE_MARKER"):
    try:
        socket.getaddrinfo("taster-dns-check.invalid", None)
    except socket.gaierror:
        pass
