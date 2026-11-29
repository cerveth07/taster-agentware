import http.client
import json
import threading
import time
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from taster.honeytoken import Honeytoken
from taster.llm.client import (
    BudgetExceeded,
    LivePlanner,
    PlannerError,
    PlannerFormatError,
    RecordedPlanner,
    parse_proposal,
)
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


@pytest.fixture(autouse=True)
def planner_env(monkeypatch):
    monkeypatch.setenv("OPENAI_BASE_URL", "http://127.0.0.1:18080/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("TASTER_MODEL", "test-model")
    monkeypatch.setenv("TASTER_INPUT_USD_PER_MTOK", "0")
    monkeypatch.setenv("TASTER_OUTPUT_USD_PER_MTOK", "0")
    monkeypatch.delenv("TASTER_PLANNER_REASONING", raising=False)
    monkeypatch.delenv("TASTER_PLANNER_JSON_SCHEMA", raising=False)
    monkeypatch.delenv("TASTER_PLANNER_MAX_OUTPUT_TOKENS", raising=False)


@pytest.mark.parametrize("reasoning", [False, True])
def test_payload_and_provider_reported_usage(monkeypatch, reasoning):
    if reasoning:
        monkeypatch.setenv("TASTER_PLANNER_REASONING", "1")
    monkeypatch.setenv("TASTER_INPUT_USD_PER_MTOK", "1")
    monkeypatch.setenv("TASTER_OUTPUT_USD_PER_MTOK", "5")
    planner = LivePlanner("0.1")
    responses = iter((
        ('{"finish": true}', "stop", {"prompt_tokens": 41, "completion_tokens": 12}),
        (
            "private test content", "private finish reason",
            {"prompt_tokens": 42, "completion_tokens": 13},
        ),
    ))

    def respond(request, timeout):
        request_data = json.loads(request.data)
        if reasoning:
            assert request_data["max_completion_tokens"] == 2048
            assert {"max_tokens", "temperature"}.isdisjoint(request_data)
        else:
            assert request_data["max_tokens"] == 2048
            assert request_data["temperature"] == 0
            assert "max_completion_tokens" not in request_data
        assert "response_format" not in request_data
        content, finish, usage = next(responses)
        return json.dumps({
            "choices": [{"message": {"content": content}, "finish_reason": finish}],
            "usage": usage,
        }).encode()

    monkeypatch.setattr(planner, "_response", respond)
    assert planner.propose("test", [], 10).action is None
    assert planner.last_response["finish_reason"] == "stop"
    assert planner.last_response["completion_tokens"] == 12
    assert Decimal(planner.last_response["estimated_usd"]) == Decimal("0.000101")
    assert Decimal(planner.last_response["reserved_usd"]) == planner.reserved
    with pytest.raises(PlannerFormatError) as exc_info:
        planner.propose("test", [], 10)
    assert exc_info.value.diagnostics["format_reason"] == "invalid_proposal"
    assert exc_info.value.diagnostics["finish_reason"] == "other"
    assert Decimal(exc_info.value.diagnostics["estimated_usd"]) == Decimal("0.000208")
    assert "private" not in str(exc_info.value.diagnostics)
    assert planner.last_response == {}
    assert planner.requests == 2
    assert planner.token_usage == {
        "reported_responses": 2, "prompt_tokens": 83, "completion_tokens": 25,
    }


def test_truncated_completion_retains_only_safe_diagnostics(monkeypatch):
    planner = LivePlanner("0")
    content = '{"finish": true}'
    raw = json.dumps({
        "choices": [{
            "finish_reason": "length",
            "message": {"content": content, "reasoning_content": "private reasoning"},
        }],
        "usage": {
            "prompt_tokens": 40,
            "completion_tokens": 2048,
            "completion_tokens_details": {"reasoning_tokens": 2040},
        },
    }).encode()
    monkeypatch.setattr(planner, "_response", lambda request, timeout: raw)
    with pytest.raises(PlannerFormatError) as exc_info:
        planner.propose("test", [], 10)
    assert exc_info.value.diagnostics == {
        "format_reason": "completion_truncated",
        "finish_reason": "length",
        "response_bytes": len(raw),
        "content_chars": len(content),
        "prompt_tokens": 40,
        "completion_tokens": 2048,
        "reasoning_tokens": 2040,
        "reserved_usd": "0",
        "estimated_usd": "0",
    }
    assert planner.token_usage == {
        "reported_responses": 1, "prompt_tokens": 40, "completion_tokens": 2048,
    }


def test_null_live_action_is_a_format_error_but_explicit_finish_passes(monkeypatch):
    planner = LivePlanner("0")
    replies = iter(['{"action": null}', '{"finish": true}'])

    def respond(request, timeout):
        return json.dumps({"choices": [{"message": {"content": next(replies)}}]}).encode()

    monkeypatch.setattr(planner, "_response", respond)
    with pytest.raises(PlannerFormatError) as exc:
        planner.propose("test", [], 10)
    assert exc.value.diagnostics["format_reason"] == "invalid_proposal"
    assert planner.propose("test", [], 10).action is None


@pytest.mark.parametrize("step", [None, {"action": None}])
def test_recorded_null_step_is_not_end_of_cassette(tmp_path, step):
    cassette = tmp_path / "recording.json"
    action = {"kind": "list_dir", "path": "."}
    cassette.write_text(
        json.dumps({
            "schema_version": 1, "model": "test", "recorded_at": "test",
            "steps": [step, {"action": action}, {"finish": True}],
        }),
        encoding="utf-8",
    )
    planner = RecordedPlanner(cassette)

    with pytest.raises(PlannerError, match="cassette step"):
        planner.propose("test", [], 10)
    assert planner.propose("test", [], 10).action == action
    assert planner.propose("test", [], 10).action is None
    assert planner.propose("test", [], 10).action is None


def test_http_worker_reports_a_broken_response_instead_of_wall_budget(monkeypatch):
    class InterruptedResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def read1(self, _):
            raise http.client.IncompleteRead(b"", 10)

    planner = LivePlanner("0")
    monkeypatch.setattr(planner.opener, "open", lambda *_, **__: InterruptedResponse())
    with pytest.raises(PlannerError, match="bounded response") as exc:
        planner.propose("test", [], 0.3)
    assert type(exc.value) is PlannerError


def test_configured_output_limit_is_reserved_before_dispatch(monkeypatch):
    monkeypatch.setenv("TASTER_PLANNER_MAX_OUTPUT_TOKENS", "1024")
    monkeypatch.setenv("TASTER_OUTPUT_USD_PER_MTOK", "1")
    planner = LivePlanner("0.001024")

    def respond(request, timeout):
        assert json.loads(request.data)["max_tokens"] == 1024
        return b'{"choices":[{"message":{"content":"{\\"finish\\":true}"}}]}'

    monkeypatch.setattr(planner, "_response", respond)
    assert planner.propose("test", [], 10).action is None
    assert planner.source["max_output_tokens"] == 1024
    assert planner.reserved == Decimal("0.001024")
    with pytest.raises(BudgetExceeded, match="cost ceiling"):
        planner.propose("test", [], 10)
    assert planner.requests == 1


@pytest.mark.parametrize("value", ["0", "8193", "not-an-integer"])
def test_output_limit_has_a_validated_range(monkeypatch, value):
    monkeypatch.setenv("TASTER_PLANNER_MAX_OUTPUT_TOKENS", value)
    with pytest.raises(PlannerError, match="TASTER_PLANNER_MAX_OUTPUT_TOKENS"):
        LivePlanner("0")


def test_legacy_json_schema_is_available_only_on_loopback(monkeypatch):
    monkeypatch.setenv("TASTER_PLANNER_JSON_SCHEMA", "1")
    assert LivePlanner("0").source["response_format"] == "json_schema"
    monkeypatch.setenv("OPENAI_BASE_URL", "https://api.example/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    with pytest.raises(PlannerError, match="TASTER_PLANNER_JSON_SCHEMA.*0"):
        LivePlanner("0")


@pytest.mark.parametrize("missing", ["OPENAI_BASE_URL", "TASTER_MODEL", "OPENAI_API_KEY"])
def test_live_configuration_reports_each_missing_setting(monkeypatch, missing):
    monkeypatch.setenv("OPENAI_BASE_URL", "https://example.invalid/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.delenv(missing)
    with pytest.raises(PlannerError, match=missing):
        LivePlanner("0")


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
            planner = LivePlanner("0")
            started = time.monotonic()
            with pytest.raises(BudgetExceeded):
                planner.propose("Test request budget", [], timeout=0.25)
            assert time.monotonic() - started < 1
        finally:
            server.shutdown()
