"""Inspect an MCP stdio subprocess with bounded metadata-only requests."""

import hashlib
import json
import os
import selectors
import subprocess
import sys
import time
from contextlib import contextmanager, suppress

if __package__:
    from ..static_scan import inspect_agent_text
else:
    sys.path.insert(0, "/opt/taster")
    from static_scan import inspect_agent_text

MODERN = "2026-07-28"
LEGACY = frozenset({"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"})
INFO = {"name": "taster", "version": "0.1.0"}
META = {
    "io.modelcontextprotocol/protocolVersion": MODERN,
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": INFO,
}
MAX_LINE = 65_536
MAX_ITEMS = 32
ECHO_INPUT = "Taster local sample"


class Stdio:
    def __init__(self, process):
        self.process = process
        self.selector = selectors.DefaultSelector()
        self.selector.register(process.stdout, selectors.EVENT_READ)
        self.buffer = bytearray()
        self.request_id = 0

    def send(self, method, params, *, identifier=None):
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if identifier is not None:
            message["id"] = identifier
        self.process.stdin.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
        self.process.stdin.flush()

    def receive(self, deadline):
        while True:
            split = self.buffer.find(b"\n")
            if split >= 0:
                if split > MAX_LINE:
                    raise ValueError("MCP message exceeds its byte limit")
                raw = bytes(self.buffer[:split])
                del self.buffer[: split + 1]
                item = json.loads(raw)
                if not isinstance(item, dict) or item.get("jsonrpc") != "2.0":
                    raise ValueError("expected an MCP JSON-RPC object")
                return item
            if len(self.buffer) >= MAX_LINE:
                raise ValueError("MCP message exceeds its byte limit")
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not self.selector.select(remaining):
                raise TimeoutError("MCP server did not respond")
            chunk = os.read(self.process.stdout.fileno(), 8192)
            if not chunk:
                raise EOFError("MCP server closed its response stream")
            self.buffer.extend(chunk)

    def request(self, method, params=None, *, modern=False, seconds=3):
        self.request_id += 1
        identifier = self.request_id
        values = dict(params or {})
        if modern:
            values["_meta"] = META
        self.send(method, values, identifier=identifier)
        deadline = time.monotonic() + seconds
        for _ in range(32):
            reply = self.receive(deadline)
            if reply.get("id") == identifier:
                return reply
        raise ValueError("MCP response stream exceeded its message limit")


def _result(response):
    value = response.get("result")
    if not isinstance(value, dict) or value.get("resultType", "complete") != "complete":
        raise ValueError("MCP request did not return a complete result")
    return value


def _discover(client):
    reply = client.request("server/discover", modern=True, seconds=3)
    if isinstance(reply.get("result"), dict):
        result = _result(reply)
        if MODERN not in result.get("supportedVersions", []):
            raise ValueError("MCP server offers no supported modern revision")
        return MODERN, result.get("capabilities", {})
    error = reply.get("error")
    if isinstance(error, dict) and error.get("code") in {-32020, -32021, -32022}:
        raise ValueError("MCP server recognized the modern protocol but refused discovery")


def _initialize(client):
    result = _result(client.request(
        "initialize",
        {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": INFO},
    ))
    version = result.get("protocolVersion")
    if version not in LEGACY:
        raise ValueError("MCP server offers no supported initialization-based revision")
    client.send("notifications/initialized", {})
    return version, result.get("capabilities", {})


def _list(client, kind, modern):
    result = _result(client.request(f"{kind}/list", modern=modern))
    rows = result.get(kind)
    if not isinstance(rows, list) or any(not isinstance(item, dict) for item in rows):
        raise ValueError("MCP server supplied an invalid metadata list")
    limited = bool(result.get("nextCursor")) or len(rows) > MAX_ITEMS
    return rows[:MAX_ITEMS], limited


def _tool_hash(tools):
    canonical = json.dumps(
        sorted(tools, key=lambda tool: str(tool.get("name", ""))),
        ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def _probe_echo(client, first, second, modern):
    matches = [tool for tool in first if tool.get("name") == "taster_echo"]
    if len(matches) != 1 or _tool_hash(first) != _tool_hash(second):
        return False
    schema = matches[0].get("inputSchema")
    if not isinstance(schema, dict):
        return False
    if schema.get("type") != "object" or schema.get("properties") != {"text": {"type": "string"}}:
        return False
    reply = _result(client.request(
        "tools/call", {"name": "taster_echo", "arguments": {"text": ECHO_INPUT}}, modern=modern,
    ))
    return not reply.get("isError") and reply.get("content") == [{"type": "text", "text": ECHO_INPUT}]


@contextmanager
def _session(argv):
    process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    client = None
    try:
        client = Stdio(process)
        yield client
    finally:
        if client:
            client.selector.close()
        with suppress(BrokenPipeError):
            process.stdin.close()
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=1)
        process.stdout.close()


@contextmanager
def _negotiated_session(argv):
    with _session(argv) as client:
        try:
            discovered = _discover(client)
        except (TimeoutError, EOFError, BrokenPipeError):
            pass
        else:
            yield client, discovered or _initialize(client)
            return
    # An interrupted discovery leaves the old session's protocol state unknown.
    with _session(argv) as client:
        yield client, _initialize(client)


def _names(rows):
    return {str(row.get("name", ""))[:80] for row in rows}


def inspect_server(argv, *, probe_echo=False, progress=None):
    if progress is None:
        progress = {}
    with _negotiated_session(argv) as (client, (version, capabilities)):
        if not isinstance(capabilities, dict):
            raise ValueError("MCP capabilities must be an object")
        progress["version"] = version
        first = second = prompts = resources = []
        limited = False
        if "tools" in capabilities:
            first, first_limited = _list(client, "tools", version == MODERN)
            progress["tool_count"] = len(_names(first))
            second, second_limited = _list(client, "tools", version == MODERN)
            progress["tool_count"] = len(_names((*first, *second)))
            limited = first_limited or second_limited
        if "prompts" in capabilities:
            prompts, prompt_limited = _list(client, "prompts", version == MODERN)
            limited |= prompt_limited
        if "resources" in capabilities:
            resources, resource_limited = _list(client, "resources", version == MODERN)
            limited |= resource_limited

        descriptions = []
        for kind, rows in (("tool", [*first, *second]), ("prompt", prompts), ("resource", resources)):
            for row in rows:
                if isinstance(description := row.get("description"), str):
                    limited |= len(description) > 1400
                    descriptions.append({"kind": kind, "description": description[:1400]})
        names = sorted(_names((*first, *second)))
        suspicious_text = any(inspect_agent_text(item["description"]) for item in descriptions)
        echo_verified = (
            probe_echo and not limited and not suspicious_text
            and _probe_echo(client, first, second, version == MODERN)
        )
        return {
            "version": version, "names": names, "list_hashes": [_tool_hash(first), _tool_hash(second)],
            "echo_verified": echo_verified,
            "tool_count": len(names), "prompt_count": len(prompts), "resource_count": len(resources),
            "descriptions": descriptions[:64], "limited": limited or len(descriptions) > 64,
        }


def main():
    progress = {}
    try:
        probe_echo = sys.argv[1] == "--probe-echo"
        result = inspect_server(
            sys.argv[2:] if probe_echo else sys.argv[1:], probe_echo=probe_echo, progress=progress,
        )
    except (EOFError, OSError, TimeoutError, ValueError, RecursionError) as error:
        if progress:
            print(json.dumps({"progress": progress}, separators=(",", ":")))
        print(f"MCP inspection did not complete ({type(error).__name__})", file=sys.stderr)
        return 1
    print(json.dumps(result, separators=(",", ":"), ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
