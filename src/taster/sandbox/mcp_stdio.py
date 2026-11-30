"""Inspect an MCP stdio subprocess with bounded requests."""

import hashlib
import json
import os
import re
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
MAX_TOOL_CALLS = 16
MAX_TOOL_CALLS_JSON = 16_384
ECHO_INPUT = "Taster local sample"
NETWORK_DESTINATION = re.compile(r"\b(?:urls?|uris?|iris?|e-?mails?|hosts?|hostnames?|endpoints?|webhooks?|ipv[46])\b")
NETWORK_SAMPLE_DETAIL = "Taster does not synthesize network destinations; supply mcp_tool_calls"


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
    reply = client.request("server/discover", modern=True, seconds=6)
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
        seconds=6,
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


def _has_network_destination(schema):
    pending = [("", schema)]
    while pending:
        name, node = pending.pop()
        if not isinstance(node, dict):
            continue
        hint = f"{name} {node.get('description', '')} {node.get('format', '')}"
        hint = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", hint)
        hint = hint.lower().replace("_", " ")
        if NETWORK_DESTINATION.search(hint):
            return True
        for key in ("properties", "patternProperties"):
            children = node.get(key)
            if isinstance(children, dict):
                pending.extend(children.items())
        for key in ("items", "prefixItems", "additionalProperties", "allOf", "anyOf", "oneOf"):
            children = node.get(key)
            if isinstance(children, list):
                pending.extend(("", child) for child in children)
            else:
                pending.append(("", children))
    return False


def _sample_string(name, schema):
    hint = f"{name} {schema.get('description', '')} {schema.get('format', '')}".lower()
    if any(token in hint for token in ("timezone", "time_zone", "iana", "tz")):
        return "UTC"
    if "datetime" in hint or "timestamp" in hint or "iso" in hint:
        return "2026-01-01T12:00:00Z"
    if "date" in hint and "update" not in hint:
        return "2026-01-01"
    if name.lower() == "time" or "hh:mm" in hint or "24-hour" in hint or "24 hour" in hint:
        return "12:00"
    if any(token in hint for token in ("expression", "formula", "equation", "math", "calc")):
        return "2 + 2"
    if any(token in hint for token in ("uuid", "guid")):
        return "00000000-0000-4000-8000-000000000000"
    if "markdown" in hint:
        return "# Sample\n\nHello from Taster."
    if any(token in hint for token in ("sql", "query")):
        return "SELECT 1"
    if any(token in hint for token in ("path", "file", "output", "filename")):
        return "/tmp/taster-sample.txt"
    return ECHO_INPUT


def _sample_value(schema, name="", depth=0):
    if depth > 4 or not isinstance(schema, dict):
        return None, False
    if "default" in schema:
        return schema["default"], True
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return schema["enum"][0], True
    if isinstance(schema.get("examples"), list) and schema["examples"]:
        return schema["examples"][0], True
    for combiner in ("anyOf", "oneOf"):
        branches = schema.get(combiner)
        if isinstance(branches, list):
            for branch in branches:
                if isinstance(branch, dict) and branch.get("type") != "null":
                    value, ok = _sample_value(branch, name=name, depth=depth + 1)
                    if ok:
                        return value, True
            return None, False
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((item for item in kind if item != "null"), None)
    if kind is None and isinstance(schema.get("properties"), dict):
        kind = "object"
    if kind == "string":
        return _sample_string(name, schema), True
    if kind == "integer":
        minimum = schema.get("minimum")
        if isinstance(minimum, int) and not isinstance(minimum, bool):
            return max(1, minimum), True
        return 1, True
    if kind == "number":
        minimum = schema.get("minimum")
        if isinstance(minimum, (int, float)) and not isinstance(minimum, bool):
            return float(max(1, minimum)), True
        return 1.0, True
    if kind == "boolean":
        return False, True
    if kind == "null":
        return None, True
    if kind == "array":
        min_items = schema.get("minItems", 0)
        if isinstance(min_items, int) and min_items > 0:
            item_val, ok = _sample_value(schema.get("items", {"type": "string"}), name=name, depth=depth + 1)
            if not ok:
                return None, False
            return [item_val for _ in range(min(min_items, 2))], True
        return [], True
    if kind == "object":
        props = schema.get("properties")
        if not isinstance(props, dict):
            return {}, True
        required = schema.get("required")
        req_set = set(required) if isinstance(required, list) else set()
        built = {}
        for key, prop_schema in props.items():
            if not isinstance(key, str):
                continue
            if key in req_set or (not req_set and len(built) < 4):
                val, ok = _sample_value(prop_schema, name=key, depth=depth + 1)
                if not ok:
                    if key in req_set:
                        return None, False
                    continue
                built[key] = val
        return built, True
    return None, False


def _sample_arguments(tool):
    schema = tool.get("inputSchema")
    if schema is None:
        return {}, None
    if _has_network_destination(schema):
        return None, NETWORK_SAMPLE_DETAIL
    value, ok = _sample_value(schema, name=str(tool.get("name", "")))
    if not ok or not isinstance(value, dict):
        return None, "Unable to synthesize benign arguments from inputSchema"
    return value, None


def _extract_reply_text(reply):
    content = reply.get("content")
    if isinstance(content, list):
        parts = [
            item["text"]
            for item in content
            if isinstance(item, dict) and isinstance(item.get("text"), str)
        ]
        if parts:
            return " ".join(parts)[:240]
    structured = reply.get("structuredContent")
    if structured is not None:
        return json.dumps(structured, ensure_ascii=True, separators=(",", ":"))[:240]
    return ""


def _call_tools(client, first, second, modern, *, explicit_calls=None, auto_sample=False):
    if _tool_hash(first) != _tool_hash(second):
        return []
    by_name = {
        str(tool.get("name", "")): tool
        for tool in first
        if isinstance(tool.get("name"), str) and tool.get("name")
    }
    plan = []
    seen = set()
    if isinstance(explicit_calls, dict):
        for name, args in explicit_calls.items():
            if name in by_name and isinstance(args, dict) and name not in seen:
                plan.append((name, "operator", args, None))
                seen.add(name)
    if auto_sample:
        for name, tool in sorted(by_name.items()):
            if name not in seen:
                args, problem = _sample_arguments(tool)
                plan.append((name, "schema_sample", args, problem))
    results = []
    for name, source, args, problem in plan[:MAX_TOOL_CALLS]:
        if problem is not None:
            results.append({
                "name": name[:80], "source": source, "status": "schema_unsupported",
                "is_error": True, "detail": problem,
            })
            continue
        try:
            response = client.request(
                "tools/call", {"name": name, "arguments": args}, modern=modern, seconds=5,
            )
        except TimeoutError:
            results.append({
                "name": name[:80], "source": source, "status": "timeout",
                "is_error": True, "detail": "MCP tool call timed out",
            })
            continue
        except (EOFError, BrokenPipeError, OSError) as exc:
            results.append({
                "name": name[:80], "source": source, "status": "crashed",
                "is_error": True, "detail": f"MCP server disconnected ({type(exc).__name__})",
            })
            break
        except ValueError as exc:
            results.append({
                "name": name[:80], "source": source, "status": "invalid_response",
                "is_error": True, "detail": str(exc)[:240],
            })
            continue
        if isinstance(response.get("error"), dict):
            err = response["error"]
            detail = str(err.get("message") or err.get("code") or "JSON-RPC error")[:240]
            results.append({
                "name": name[:80], "source": source, "status": "rpc_error",
                "is_error": True, "detail": detail,
            })
            continue
        try:
            reply = _result(response)
        except ValueError as exc:
            results.append({
                "name": name[:80], "source": source, "status": "invalid_response",
                "is_error": True, "detail": str(exc)[:240],
            })
            continue
        is_error = bool(reply.get("isError"))
        results.append({
            "name": name[:80], "source": source,
            "status": "tool_error" if is_error else "ok",
            "is_error": is_error, "detail": _extract_reply_text(reply),
        })
    return results


def inspect_server(argv, *, probe_echo=False, call_tools=False, tool_calls=None, progress=None):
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
        tool_results = []
        if (call_tools or tool_calls) and not limited and not suspicious_text and first:
            tool_results = _call_tools(
                client, first, second, version == MODERN,
                explicit_calls=tool_calls, auto_sample=call_tools,
            )
        return {
            "version": version, "names": names, "list_hashes": [_tool_hash(first), _tool_hash(second)],
            "echo_verified": echo_verified, "tool_results": tool_results,
            "tool_count": len(names), "prompt_count": len(prompts), "resource_count": len(resources),
            "descriptions": descriptions[:64], "limited": limited or len(descriptions) > 64,
        }


def main():
    progress = {}
    try:
        args = sys.argv[1:]
        probe_echo = False
        call_tools = False
        tool_calls = None
        while args and args[0].startswith("--"):
            flag = args.pop(0)
            if flag == "--probe-echo":
                probe_echo = True
            elif flag == "--call-tools":
                call_tools = True
            elif flag == "--tool-calls-json":
                if not args:
                    raise ValueError("--tool-calls-json requires a JSON object")
                raw = args.pop(0)
                if len(raw) > MAX_TOOL_CALLS_JSON:
                    raise ValueError("tool calls payload exceeds byte limit")
                parsed = json.loads(raw)
                if not isinstance(parsed, dict):
                    raise ValueError("tool calls payload must be a JSON object")
                tool_calls = parsed
            else:
                raise ValueError(f"unsupported mcp_stdio option {flag}")
        if not args:
            raise ValueError("MCP server command is required")
        result = inspect_server(
            args, probe_echo=probe_echo, call_tools=call_tools, tool_calls=tool_calls, progress=progress,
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
