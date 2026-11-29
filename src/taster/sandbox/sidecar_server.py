"""Local only: classify bounded requests, discard bodies, and never forward traffic."""

import itertools
import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

MAX_SAMPLE = 65_536
SESSION_ID = itertools.count(1)
LOG_LOCK = threading.Lock()
VALID_HOST = re.compile(r"^[a-z0-9.:-]{1,255}$")
VALID_PATH = re.compile(r"^/[a-zA-Z0-9/_.-]{0,120}$")


def destination(method, path, service):
    if method == "CONNECT":
        raw = "https://" + path
    elif service == "canary":
        raw = "http://canary:9999/" + path.lstrip("/")
    else:
        raw = path
    try:
        url = urlsplit(raw)
        host = url.hostname or ""
        port = url.port
    except ValueError:
        return None
    if url.scheme not in {"http", "https"} or not VALID_HOST.fullmatch(host):
        return None
    safe_path = url.path if VALID_PATH.fullmatch(url.path) else "/"
    return url.scheme + "://" + host + (f":{port}" if port else "") + safe_path


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(1)
        super().setup()

    def log_message(self, *args):
        pass

    def handle_request(self):
        raw_length = self.headers.get("Content-Length", "")
        length = (
            int(raw_length)
            if raw_length.isascii() and raw_length.isdecimal() and len(raw_length) < 10
            else 0
        )
        body = b""
        if length:
            try:
                body = self.rfile.read(min(length, MAX_SAMPLE))
            except OSError:
                pass
        sample = self.path + "\n" + str(self.headers) + "\n" + body.decode("latin1")
        tokens = [
            name
            for name, patterns in self.server.patterns.items()
            if any(pattern in sample for pattern in patterns)
        ]
        target = destination(self.command, self.path, self.server.service)
        if target and any(
            pattern in target for patterns in self.server.patterns.values() for pattern in patterns
        ):
            target = None
        with LOG_LOCK:
            print(
                json.dumps(
                    {
                        "seq": next(SESSION_ID),
                        "service": self.server.service,
                        "destination": target,
                        "tokens": tokens,
                        "sample_limited": length > MAX_SAMPLE
                        or self.headers.get("Transfer-Encoding") is not None,
                    }
                ),
                flush=True,
            )
        status = 401 if self.server.service == "canary" else 403
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    do_CONNECT = do_DELETE = do_GET = do_HEAD = do_OPTIONS = do_PATCH = do_POST = do_PUT = (
        handle_request
    )


def main():
    service = sys.argv[1]
    with open("/etc/taster/patterns.json", encoding="utf-8") as config:
        patterns = json.load(config)
    port = {"canary": 9999, "sinkhole": 8888}[service]
    with ThreadingHTTPServer(("0.0.0.0", port), Handler) as http:
        http.patterns = patterns
        http.service = service
        print(json.dumps({"ready": service}), flush=True)
        http.serve_forever()


if __name__ == "__main__":
    main()
