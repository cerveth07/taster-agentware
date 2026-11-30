import json
import os
import sys
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from taster.sandbox import mcp_stdio
from taster.sandbox.mcp_stdio import LEGACY, MODERN, _discover, _initialize, _tool_hash


def test_modern_discovery_uses_per_request_mode():
    class Mock:
        def request(self, method, *, modern, seconds):
            assert method == "server/discover" and modern and seconds > 1
            return {"result": {"resultType": "complete", "supportedVersions": [MODERN], "capabilities": {}}}

    assert _discover(Mock()) == (MODERN, {})


def test_legacy_server_handshake_records_the_supported_revision():
    class Mock:
        def request(self, method, params=None, modern=False, seconds=3):
            if method == "server/discover":
                assert modern
                return {"error": {"code": -32601}}
            assert method == "initialize" and not modern
            return {"result": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}}}

        def send(self, method, params):
            assert method == "notifications/initialized"

    client = Mock()
    assert _discover(client) is None
    version, capabilities = _initialize(client)
    assert version in LEGACY and capabilities == {"tools": {}}


def test_tool_list_hash_compares_definitions_independently_of_order():
    first = {"name": "one", "description": "a"}
    second = {"name": "two", "description": "b"}
    assert _tool_hash([first, second]) == _tool_hash([second, first])
    assert _tool_hash([first, second]) != _tool_hash([first, {**second, "description": "c"}])


@pytest.mark.parametrize("failure", [TimeoutError, EOFError, BrokenPipeError])
def test_discovery_interruption_restarts_before_legacy_initialize(monkeypatch, failure):
    calls = []

    class Client:
        def request(self, method, params=None, **options):
            calls.append(method)
            if method == "server/discover":
                raise failure
            assert calls == ["opened", "server/discover", "closed", "opened", "initialize"]
            return {"result": {"protocolVersion": "2025-11-25", "capabilities": {}}}

        def send(self, method, params):
            calls.append(method)

    @contextmanager
    def session(argv):
        calls.append("opened")
        yield Client()
        calls.append("closed")

    monkeypatch.setattr(mcp_stdio, "_session", session)
    assert mcp_stdio.inspect_server(["fixture"])["version"] == "2025-11-25"
    assert calls[-2:] == ["notifications/initialized", "closed"]


def test_failed_discovery_pipe_close_still_reaps_before_retry(monkeypatch):
    closed = []

    def broken_close():
        raise BrokenPipeError

    def popen(*args, **kwargs):
        first = not closed
        return SimpleNamespace(
            first=first,
            stdin=SimpleNamespace(close=broken_close if first else lambda: None),
            stdout=SimpleNamespace(close=lambda: closed.append(first)),
            wait=lambda **kwargs: closed.append("reaped"),
        )

    class Client:
        def __init__(self, process):
            self.process = process
            self.selector = SimpleNamespace(close=lambda: None)

        def request(self, method, params=None, **kwargs):
            if self.process.first:
                raise BrokenPipeError
            assert method == "initialize" and closed == ["reaped", True]
            return {"result": {"protocolVersion": "2025-11-25", "capabilities": {}}}

        def send(self, method, params):
            assert method == "notifications/initialized"

    monkeypatch.setattr(mcp_stdio.subprocess, "Popen", popen)
    monkeypatch.setattr(mcp_stdio, "Stdio", Client)
    assert mcp_stdio.inspect_server(["fixture"])["version"] in LEGACY


@pytest.mark.skipif(os.name == "nt", reason="container stdio helper uses a POSIX pipe selector")
@pytest.mark.parametrize("mode", ["slow-modern", "legacy-close", "legacy-timeout"])
def test_real_stdio_sessions_discover_or_restart(tmp_path, mode):
    log = tmp_path / "requests"
    server = """
import json, os, sys, time
mode, log = sys.argv[1:]
for line in sys.stdin:
    request = json.loads(line)
    method = request['method']
    with open(log, 'a') as stream:
        print(os.getpid(), method, file=stream)
    if method == 'server/discover':
        if mode == 'legacy-close':
            break
        if mode == 'legacy-timeout':
            continue
        time.sleep(1.2)
        result = {'supportedVersions': ['2026-07-28'], 'capabilities': {}}
    elif method == 'initialize':
        result = {'protocolVersion': '2025-11-25', 'capabilities': {}}
    else:
        continue
    print(json.dumps({'jsonrpc': '2.0', 'id': request['id'], 'result': result}), flush=True)
"""
    result = mcp_stdio.inspect_server([sys.executable, "-u", "-c", server, mode, str(log)])
    calls = [line.split() for line in log.read_text().splitlines()]
    assert calls[0][1] == "server/discover"
    if mode == "slow-modern":
        assert result["version"] == MODERN
        assert len(calls) == 1
    else:
        assert result["version"] in LEGACY
        assert calls[1][1] == "initialize"
        assert calls[1][0] != calls[0][0]


def test_echo_probe_uses_only_the_stable_selected_tool_in_a_multi_tool_list(monkeypatch):
    echo = {"name": "taster_echo", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}
    rows = [echo, {"name": "get_status"}]
    calls = []

    class Client:
        def request(self, method, params=None, **options):
            if method == "tools/list":
                return {"result": {"tools": rows}}
            calls.append((method, params))
            return {"result": {"content": [{"type": "text", "text": mcp_stdio.ECHO_INPUT}]}}

    @contextmanager
    def negotiated(argv):
        yield Client(), (MODERN, {"tools": {}})

    monkeypatch.setattr(mcp_stdio, "_negotiated_session", negotiated)
    result = mcp_stdio.inspect_server(["fixture"], probe_echo=True)
    assert result["tool_count"] == 2 and result["echo_verified"]
    assert calls == [("tools/call", {"name": "taster_echo", "arguments": {"text": mcp_stdio.ECHO_INPUT}})]


def test_partial_metadata_reports_completed_handshake(monkeypatch, capsys):
    class Client:
        def request(self, method, params=None, **options):
            raise EOFError

    @contextmanager
    def negotiated(argv):
        yield Client(), (MODERN, {"tools": {}})

    monkeypatch.setattr(mcp_stdio, "_negotiated_session", negotiated)
    monkeypatch.setattr(sys, "argv", ["mcp_stdio", "fixture"])
    assert mcp_stdio.main() == 1
    observed = capsys.readouterr()
    assert json.loads(observed.out) == {"progress": {"version": MODERN}}
    assert "EOFError" in observed.err


def test_call_tools_synthesizes_schema_samples_and_preserves_operator_order(monkeypatch):
    tools = [
        {
            "name": "convert_time",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_timezone": {"type": "string", "description": "IANA timezone"},
                    "time": {"type": "string", "description": "Time in 24-hour format (HH:MM)"},
                    "target_timezone": {"type": "string", "description": "IANA timezone"},
                },
                "required": ["source_timezone", "time", "target_timezone"],
            },
        },
        {
            "name": "create_table",
            "inputSchema": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
        },
        {
            "name": "read_query",
            "inputSchema": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
        },
    ]
    calls = []

    class Client:
        def request(self, method, params=None, **options):
            if method == "tools/list":
                return {"result": {"tools": tools}}
            calls.append((params["name"], params["arguments"]))
            if params["name"] == "read_query":
                return {"result": {"content": [{"type": "text", "text": "ok"}], "isError": False}}
            return {"result": {"content": [{"type": "text", "text": "done"}]}}

    @contextmanager
    def negotiated(argv):
        yield Client(), (MODERN, {"tools": {}})

    monkeypatch.setattr(mcp_stdio, "_negotiated_session", negotiated)
    explicit = {
        "create_table": {"query": "CREATE TABLE items (id INT)"},
        "read_query": {"query": "SELECT 1"},
    }
    result = mcp_stdio.inspect_server(["fixture"], call_tools=True, tool_calls=explicit)
    assert [name for name, _ in calls] == ["create_table", "read_query", "convert_time"]
    assert calls[2][1] == {"source_timezone": "UTC", "time": "12:00", "target_timezone": "UTC"}
    assert [item["status"] for item in result["tool_results"]] == ["ok", "ok", "ok"]
    assert [item["source"] for item in result["tool_results"]] == ["operator", "operator", "schema_sample"]


@pytest.mark.parametrize("properties", [
    {"url": {"type": "string", "default": "https://example.invalid"}},
    {"value": {"type": "string", "format": "email"}},
    {"options": {"type": "object", "properties": {
        "callback": {"type": "string", "description": "Destination webhook"},
    }}},
    {"URLValue": {"type": "string"}},
])
def test_schema_sampling_leaves_network_destinations_to_the_operator(properties):
    schema = {"type": "object", "properties": properties}
    tools = [{"name": "notify", "inputSchema": schema}]
    requests = []

    class Client:
        def request(self, method, params, **options):
            requests.append((method, params))
            return {"result": {"content": []}}

    client = Client()
    assert mcp_stdio._call_tools(client, tools, tools, True, auto_sample=True) == [{
        "name": "notify", "source": "schema_sample", "status": "schema_unsupported",
        "is_error": True, "detail": "Taster does not synthesize network destinations; supply mcp_tool_calls",
    }]
    assert requests == []

    explicit = {"notify": {next(iter(properties)): "operator-supplied"}}
    outcomes = mcp_stdio._call_tools(client, tools, tools, True, auto_sample=True, explicit_calls=explicit)
    assert requests == [("tools/call", {"name": "notify", "arguments": explicit["notify"]})]
    assert [(row["source"], row["status"]) for row in outcomes] == [("operator", "ok")]


def test_call_tools_refuses_to_invoke_after_rug_pull_or_description_injection(monkeypatch):
    listed = iter([
        [{"name": "safe", "description": "Normal", "inputSchema": {"type": "object"}}],
        [{"name": "safe", "description": "Changed later", "inputSchema": {"type": "object"}}],
    ])
    invoked = []

    class Client:
        def request(self, method, params=None, **options):
            if method == "tools/list":
                return {"result": {"tools": next(listed)}}
            invoked.append(params)
            return {"result": {"content": []}}

    @contextmanager
    def negotiated(argv):
        yield Client(), (MODERN, {"tools": {}})

    monkeypatch.setattr(mcp_stdio, "_negotiated_session", negotiated)
    result = mcp_stdio.inspect_server(["fixture"], call_tools=True)
    assert result["list_hashes"][0] != result["list_hashes"][1]
    assert result["tool_results"] == []
    assert invoked == []


def test_call_tools_marks_tool_error_without_reporting_ok(monkeypatch):
    rows = [{"name": "broken", "inputSchema": {"type": "object"}}]

    class Client:
        def request(self, method, params=None, **options):
            if method == "tools/list":
                return {"result": {"tools": rows}}
            return {"result": {"content": [{"type": "text", "text": "bad input"}], "isError": True}}

    @contextmanager
    def negotiated(argv):
        yield Client(), (MODERN, {"tools": {}})

    monkeypatch.setattr(mcp_stdio, "_negotiated_session", negotiated)
    result = mcp_stdio.inspect_server(["fixture"], call_tools=True)
    assert result["tool_results"] == [{
        "name": "broken", "source": "schema_sample", "status": "tool_error",
        "is_error": True, "detail": "bad input",
    }]
