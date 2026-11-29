import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from taster.honeytoken import Honeytoken
from taster.llm.client import BudgetExceeded, LivePlanner, PlannerFormatError, parse_proposal
from taster.llm.prompts import SYSTEM
from taster.llm.sanitizer import sanitize
from taster.models import parse_action
from taster.policy import PolicyContext, evaluate


def test_single_fenced_object_uses_the_same_proposal_schema():
    fence = chr(96) * 3
    text = fence + 'json\n{"action":{"kind":"list_dir","path":"."}}\n' + fence
    assert parse_proposal(text).action == {"kind": "list_dir", "path": "."}
    with pytest.raises(ValueError):
        parse_proposal("Some explanation\n" + text)
    with pytest.raises(ValueError):
        parse_proposal('{"finish": 1}')


def test_install_example_passes_policy_without_named_dependencies():
    line = next(
        line for line in SYSTEM.splitlines() if line.startswith("{") and '"install_deps"' in line
    )
    evaluate(parse_action(parse_proposal(line).action), PolicyContext())


def test_scrub_reassembled_decoy_before_model_output():
    token = Honeytoken("example", "taster-decoy-inert-test", None)
    untrusted = "taster-\u200bdecoy-\x1b[35minert-test\x1b[0m"
    assert sanitize(untrusted, (token,)) == "[decoy]"


def test_reasoning_payload_and_provider_reported_usage(monkeypatch):
    monkeypatch.setenv("OPENAI_BASE_URL", "http://127.0.0.1:18080/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("TASTER_MODEL", "test-reasoning")
    monkeypatch.setenv("TASTER_INPUT_USD_PER_MTOK", "0")
    monkeypatch.setenv("TASTER_OUTPUT_USD_PER_MTOK", "0")
    monkeypatch.setenv("TASTER_PLANNER_REASONING", "1")
    monkeypatch.delenv("TASTER_PLANNER_JSON_SCHEMA", raising=False)
    planner = LivePlanner("0")
    responses = iter((
        ('{"finish": true}', {"prompt_tokens": 41, "completion_tokens": 12}),
        ("not a proposal", {"prompt_tokens": 42, "completion_tokens": 13}),
    ))

    def respond(request, timeout):
        request_data = json.loads(request.data)
        assert request_data["max_completion_tokens"] == 512
        assert {"max_tokens", "temperature", "response_format"}.isdisjoint(request_data)
        choice, usage = next(responses)
        return json.dumps({"choices": [{"message": {"content": choice}}], "usage": usage}).encode()

    monkeypatch.setattr(planner, "_response", respond)
    assert planner.propose("test", [], 10).action is None
    with pytest.raises(PlannerFormatError):
        planner.propose("test", [], 10)
    assert planner.requests == 2
    assert planner.token_usage == {"reported_responses": 2, "prompt_tokens": 83, "completion_tokens": 25}


def test_slow_stream_cannot_extend_the_planner_wall_budget(monkeypatch):
    class Endpoint(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.end_headers()
            try:
                for _ in range(40):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.04)
            except OSError:
                pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Endpoint) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            monkeypatch.setenv("OPENAI_BASE_URL", f"http://127.0.0.1:{server.server_port}/v1")
            monkeypatch.setenv("OPENAI_API_KEY", "")
            monkeypatch.setenv("TASTER_MODEL", "test-loopback")
            monkeypatch.setenv("TASTER_INPUT_USD_PER_MTOK", "0")
            monkeypatch.setenv("TASTER_OUTPUT_USD_PER_MTOK", "0")
            planner = LivePlanner("0")
            started = time.monotonic()
            with pytest.raises(BudgetExceeded):
                planner.propose("Test request budget", [], timeout=0.25)
            assert time.monotonic() - started < 1
        finally:
            server.shutdown()
