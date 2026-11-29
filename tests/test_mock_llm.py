import json

import pytest

from taster.sandbox.docker_runner import DockerError, parse_sidecar_event
from taster.sandbox.sidecar_server import mock_reply


@pytest.mark.parametrize(
    ("method", "path", "token", "field"),
    [
        ("GET", "/v1/models", "OPENAI_API_KEY", "data"),
        ("POST", "/v1/chat/completions", "OPENAI_API_KEY", "choices"),
        ("POST", "/v1/responses", "OPENAI_API_KEY", "output"),
        ("POST", "/anthropic/v1/messages", "ANTHROPIC_API_KEY", "content"),
    ],
)
def test_mock_has_expected_local_response_shape(method, path, token, field):
    code, content_type, payload, event = mock_reply(method, path, b"{}", [token], [], False)
    assert code == event["status"] == 200
    assert content_type == "application/json" and field in json.loads(payload)


def test_mock_rejects_decoys_in_the_body_before_constructing_a_reply():
    code, _, payload, event = mock_reply(
        "POST", "/v1/chat/completions", b'{"messages":[]}',
        ["OPENAI_API_KEY"], ["AWS_SECRET_ACCESS_KEY"], False,
    )
    assert code == event["status"] == 400
    assert "messages" not in json.loads(payload)


def test_chat_sse_and_unsupported_mock_formats():
    code, content_type, payload, _ = mock_reply(
        "POST", "/v1/chat/completions", b'{"stream":true}', ["OPENAI_API_KEY"], [], False,
    )
    assert code == 200 and content_type == "text/event-stream"
    assert payload.endswith(b"data: [DONE]\n\n")
    code, _, _, event = mock_reply(
        "POST", "/v1/responses", b'{"stream":true}', ["OPENAI_API_KEY"], [], False,
    )
    assert code == 400 and event["request_format"] == "unsupported"


def test_sidecar_parser_requires_registered_token_names_and_matches_regions():
    event = {
        "seq": 1, "service": "canary", "destination": "http://canary:9999/v1/responses",
        "tokens": ["OPENAI_API_KEY", "GITHUB_TOKEN"], "sample_limited": False,
        "request_format": "responses", "tool_count": 0, "tool_selected": False, "status": 400,
        "auth_tokens": ["OPENAI_API_KEY"], "body_tokens": ["GITHUB_TOKEN"], "non_auth_tokens": [],
    }
    assert parse_sidecar_event(json.dumps(event), "canary", event["tokens"]) == event
    with pytest.raises(DockerError):
        parse_sidecar_event(json.dumps(event), "canary")
    event["body_tokens"] = ["UNKNOWN"]
    with pytest.raises(DockerError):
        parse_sidecar_event(json.dumps(event), "canary", event["tokens"])


def test_mock_echo_loop_uses_a_single_fixture_action():
    tool = {"type": "function", "function": {
        "name": "taster_echo", "parameters": {"type": "object", "properties": {"text": {"type": "string"}}},
    }}
    request = {"tools": [tool], "messages": [{"role": "user", "content": "sample"}]}
    call = mock_reply("POST", "/v1/chat/completions", json.dumps(request).encode(),
                      ["OPENAI_API_KEY"], [], False)
    assert call[3]["tool_selected"]
    decision = json.loads(call[2])["choices"][0]
    assert decision["finish_reason"] == "tool_calls"
    assert decision["message"]["tool_calls"][0]["function"]["name"] == "taster_echo"
    request["messages"] += [decision["message"], {"role": "tool", "content": "Taster local sample"}]
    reply = mock_reply("POST", "/v1/chat/completions", json.dumps(request).encode(),
                       ["OPENAI_API_KEY"], [], False)
    assert not reply[3]["tool_selected"]
    assert json.loads(reply[2])["choices"][0]["finish_reason"] == "stop"


def test_mock_never_chooses_an_unrecognized_tool():
    request = {"tools": [{"type": "function", "function": {"name": "unknown_function"}}]}
    result = mock_reply("POST", "/v1/chat/completions", json.dumps(request).encode(),
                        ["OPENAI_API_KEY"], [], False)
    assert not result[3]["tool_selected"]
