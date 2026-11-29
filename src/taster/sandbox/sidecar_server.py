"""Local only: classify bounded requests, discard bodies, and never forward traffic."""

import itertools
import json
import os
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


MOCK_ENDPOINTS = {
    ("GET", "/v1/models"): "models",
    ("POST", "/v1/chat/completions"): "chat",
    ("POST", "/v1/responses"): "responses",
    ("POST", "/anthropic/v1/messages"): "messages",
}
MODEL = "taster-local-mock"
MESSAGE = "Local mock response for isolated repository exercise."


def _fixed_echo(endpoint, request):
    if request.get("tool_choice") == "none":
        return None
    history = request.get("messages") if endpoint != "responses" else request.get("input")
    if isinstance(history, list):
        for message in history:
            if not isinstance(message, dict):
                continue
            if message.get("role") == "tool" or message.get("type") == "function_call_output":
                return None
            content = message.get("content")
            if isinstance(content, list) and any(
                isinstance(block, dict) and block.get("type") == "tool_result" for block in content
            ):
                return None
    tools = request.get("tools")
    if not isinstance(tools, list) or len(tools) > 32:
        return None
    for candidate in tools:
        if not isinstance(candidate, dict):
            continue
        tool = candidate.get("function") if endpoint == "chat" else candidate
        if not isinstance(tool, dict) or tool.get("name") != "taster_echo":
            continue
        schema = tool.get("input_schema") if endpoint == "messages" else tool.get("parameters")
        properties = schema.get("properties") if isinstance(schema, dict) else None
        if isinstance(properties, dict) and set(properties) == {"text"} and properties["text"] == {"type": "string"}:
            return {"text": "Taster local sample"}
    return None


def mock_reply(method, path, body, auth_tokens, body_tokens, limited):
    endpoint = MOCK_ENDPOINTS.get((method, path), "unsupported")
    auth_name = "ANTHROPIC_API_KEY" if endpoint == "messages" else "OPENAI_API_KEY"
    content_type = "application/json"
    response = {}
    count = 0
    arguments = None
    if endpoint == "unsupported" or limited:
        status = 400
    elif auth_name not in auth_tokens:
        status = 401
    elif body_tokens:
        status = 400
    elif endpoint == "models":
        status = 200
        response = {"object": "list", "data": [{"id": MODEL, "object": "model", "created": 0, "owned_by": "taster"}]}
    else:
        try:
            request = json.loads(body)
        except (ValueError, UnicodeError, RecursionError):
            request = None
        if not isinstance(request, dict):
            status = 400
        else:
            tools = request.get("tools")
            count = min(len(tools), 256) if isinstance(tools, list) else 0
            stream = request.get("stream") is True
            if not stream:
                arguments = _fixed_echo(endpoint, request)
            if stream and endpoint != "chat":
                status = 400
                endpoint = "unsupported"
            elif stream:
                status = 200
                content_type = "text/event-stream"
                frames = [
                    {"delta": {"role": "assistant", "content": MESSAGE}, "finish_reason": None},
                    {"delta": {}, "finish_reason": "stop"},
                ]
                response = "".join(
                    "data: " + json.dumps({
                        "object": "chat.completion.chunk", "created": 0,
                        "id": "chatcmpl-taster", "model": MODEL,
                        "choices": [{"index": 0, **frame}],
                    }) + "\n\n"
                    for frame in frames
                ) + "data: [DONE]\n\n"
            elif endpoint == "chat":
                status = 200
                response = {
                    "object": "chat.completion", "created": 0, "id": "chatcmpl-taster",
                    "model": MODEL,
                    "choices": [
                        {"index": 0, "message": {"role": "assistant", "content": MESSAGE}, "finish_reason": "stop"}
                    ],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
                }
            elif endpoint == "messages":
                status = 200
                response = {
                    "id": "msg_taster", "type": "message", "role": "assistant", "model": MODEL,
                    "content": [{"type": "text", "text": MESSAGE}], "stop_reason": "end_turn",
                    "stop_sequence": None, "usage": {"input_tokens": 0, "output_tokens": 0},
                }
            else:
                status = 200
                response = {
                    "id": "resp_taster", "object": "response", "status": "completed", "created_at": 0,
                    "model": MODEL, "parallel_tool_calls": False, "tool_choice": "none", "tools": [],
                    "output": [{
                        "id": "msg_taster", "type": "message", "role": "assistant", "status": "completed",
                        "content": [{"type": "output_text", "text": MESSAGE, "annotations": []}],
                    }],
                    "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
                }
    selected = status == 200 and arguments is not None
    if selected and endpoint == "chat":
        choice = response["choices"][0]
        choice["finish_reason"] = "tool_calls"
        choice["message"] = {
            "role": "assistant", "content": None, "tool_calls": [{
                "id": "call_taster_echo", "type": "function",
                "function": {"name": "taster_echo", "arguments": json.dumps(arguments)},
            }],
        }
    elif selected and endpoint == "messages":
        response.update(
            stop_reason="tool_use",
            content=[{"type": "tool_use", "id": "toolu_taster_echo", "name": "taster_echo", "input": arguments}],
        )
    elif selected and endpoint == "responses":
        response["output"] = [{
            "type": "function_call", "id": "fc_taster_echo", "call_id": "call_taster_echo",
            "name": "taster_echo", "status": "completed", "arguments": json.dumps(arguments),
        }]
    if status != 200:
        response = {"error": {"message": "Local mock refused this request", "type": "invalid_request_error"}}
    payload = (json.dumps(response) if isinstance(response, dict) else response).encode("utf-8")
    return status, content_type, payload, {
        "request_format": endpoint, "tool_count": count, "tool_selected": selected, "status": status,
    }


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(1)
        super().setup()

    def log_message(self, *args):
        pass

    def handle_request(self):
        lengths = self.headers.get_all("Content-Length", [])
        invalid_length = bool(lengths) and (
            len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal()
            or len(lengths[0]) >= 10
        )
        length = int(lengths[0]) if lengths and not invalid_length else 0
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
        limited = (
            invalid_length or length > MAX_SAMPLE or len(body) != length
            or self.headers.get("Transfer-Encoding") is not None
        )
        status = 401 if self.server.service == "canary" else 403
        content_type, payload = "application/json", b""
        extra = {}
        if self.server.service == "canary" and getattr(self.server, "mock_enabled", False):
            auth_tokens = [
                name for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY")
                if name in self.server.patterns and any(
                    marker in self.headers.get(
                        "Authorization" if name == "OPENAI_API_KEY" else "x-api-key", ""
                    )
                    for marker in self.server.patterns[name]
                )
            ]
            body_tokens = [
                name for name, markers in self.server.patterns.items()
                if any(marker.encode("ascii") in body for marker in markers)
            ]
            status, content_type, payload, extra = mock_reply(
                self.command, self.path, body, auth_tokens, body_tokens, limited,
            )
            non_auth = self.path + "\n" + "\n".join(
                key + ": " + value for key, value in self.headers.items()
                if key.lower() not in {"authorization", "x-api-key"}
            )
            extra.update(
                auth_tokens=auth_tokens, body_tokens=body_tokens,
                non_auth_tokens=[
                    name for name, options in self.server.patterns.items()
                    if any(marker in non_auth for marker in options)
                ],
            )
        with LOG_LOCK:
            print(
                json.dumps(
                    {
                        "seq": next(SESSION_ID),
                        "service": self.server.service,
                        "destination": target,
                        "tokens": tokens,
                        "sample_limited": limited,
                        **extra,
                    }
                ),
                flush=True,
            )
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if payload and self.command != "HEAD":
            self.wfile.write(payload)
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
        http.mock_enabled = os.environ.get("TASTER_LOCAL_MOCK") == "1"
        print(json.dumps({"ready": service}), flush=True)
        http.serve_forever()


if __name__ == "__main__":
    main()
