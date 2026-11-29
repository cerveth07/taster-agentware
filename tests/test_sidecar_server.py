import json
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from itertools import count

from taster.sandbox import sidecar_server


def test_concurrent_sidecar_events_are_flushed_in_sequence(monkeypatch):
    first_assigned = threading.Event()
    second_flushed = threading.Event()
    sequence = count(1)
    events = []

    class PausedSequence:
        def __next__(self):
            number = next(sequence)
            if number == 1:
                first_assigned.set()
                second_flushed.wait(0.5)
            return number

    def capture_event(message, *, flush):
        assert flush
        event = json.loads(message)
        events.append(event)
        if event["seq"] == 2:
            second_flushed.set()

    monkeypatch.setattr(sidecar_server, "SESSION_ID", PausedSequence())
    monkeypatch.setattr(sidecar_server, "print", capture_event, raising=False)

    with ThreadingHTTPServer(("127.0.0.1", 0), sidecar_server.Handler) as server:
        server.service = "canary"
        server.patterns = {}

        def request(path):
            with closing(HTTPConnection(*server.server_address, timeout=5)) as client:
                client.request("GET", path)
                with client.getresponse() as response:
                    return response.status

        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            with ThreadPoolExecutor(max_workers=2) as clients:
                first = clients.submit(request, "/first")
                assert first_assigned.wait(5)
                second = clients.submit(request, "/second")
                assert [first.result(timeout=5), second.result(timeout=5)] == [401, 401]
        finally:
            server.shutdown()
            thread.join()

    assert [(event["seq"], event["destination"]) for event in events] == [
        (1, "http://canary:9999/first"),
        (2, "http://canary:9999/second"),
    ]


def test_mock_models_refuses_invalid_content_length_but_accepts_bodyless_get(monkeypatch):
    events = []
    monkeypatch.setattr(sidecar_server, "print", lambda message, **_: events.append(json.loads(message)), raising=False)
    with ThreadingHTTPServer(("127.0.0.1", 0), sidecar_server.Handler) as server:
        server.service = "canary"
        server.patterns = {"OPENAI_API_KEY": ("test-only-mock-marker",)}
        server.mock_enabled = True
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            for length, expected in (("invalid", 400), ("-1", 400), (None, 200), ("0", 200)):
                headers = {"Authorization": "Bearer test-only-mock-marker"}
                if length is not None:
                    headers["Content-Length"] = length
                with closing(HTTPConnection(*server.server_address, timeout=5)) as client:
                    client.request("GET", "/v1/models", headers=headers)
                    with client.getresponse() as response:
                        assert response.status == expected
        finally:
            server.shutdown()
            thread.join()
    assert [event["sample_limited"] for event in events] == [True, True, False, False]
