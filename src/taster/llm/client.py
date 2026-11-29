"""Bounded Chat Completions proposals and explicit recorded cassettes."""

import hashlib
import http.client
import ipaddress
import json
import os
import queue
import re
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.parse import urlsplit

from .prompts import SYSTEM
from .sanitizer import wrap_untrusted

REPLY_LIMIT = 128_000
DEFAULT_OUTPUT_TOKENS = 2048
MAX_OUTPUT_TOKENS = 8192
FINISH_REASONS = {"stop", "length", "tool_calls", "function_call", "content_filter"}
JSON_FENCE = re.compile(
    r"\x60\x60\x60(?:json)?[ \t]*\r?\n(.*?)\r?\n\x60\x60\x60", re.IGNORECASE | re.DOTALL
)
JSON_PROPOSAL_FORMAT = {
    "type": "json_schema",
    "json_schema": {
        "name": "taster_proposal",
        "strict": True,
        "schema": {
            "type": "object",
            "anyOf": [
                {
                    "properties": {"action": {"type": "object"}},
                    "required": ["action"],
                    "additionalProperties": False,
                },
                {
                    "properties": {"finish": {"const": True}},
                    "required": ["finish"],
                    "additionalProperties": False,
                },
            ],
        },
    },
}


class PlannerError(ValueError):
    pass


class PlannerFormatError(PlannerError):
    def __init__(self, message: str = "", diagnostics: dict[str, str | int] | None = None):
        super().__init__(message)
        self.diagnostics = diagnostics if diagnostics is not None else {}


class BudgetExceeded(PlannerError):
    pass


@dataclass(frozen=True)
class Proposal:
    action: object | None
    expected_observation: str | None = None


def parse_proposal(content: str) -> Proposal:
    content = content.strip()
    if fence := JSON_FENCE.fullmatch(content):
        content = fence.group(1)
    proposal = json.loads(content)
    if not isinstance(proposal, dict):
        raise TypeError("expected a proposal object")
    if set(proposal) == {"finish"} and proposal["finish"] is True:
        return Proposal(None)
    if set(proposal) != {"action"} or proposal["action"] is None:
        raise ValueError("expected one action")
    return Proposal(proposal["action"])


class RecordedPlanner:
    name = "recorded"
    requests = 0
    reserved = Decimal(0)

    def __init__(self, path: Path):
        with path.open("rb") as stream:
            raw = stream.read(REPLY_LIMIT + 1)
        if len(raw) > REPLY_LIMIT:
            raise PlannerError("cassette exceeds 128 kB")
        payload = json.loads(raw)
        if (
            not isinstance(payload, dict)
            or payload.get("schema_version") != 1
            or not isinstance(payload.get("steps"), list)
            or not isinstance(payload.get("model"), str)
            or not isinstance(payload.get("recorded_at"), str)
        ):
            raise PlannerError("invalid recorded cassette")
        self.source = {
            "cassette_sha256": hashlib.sha256(raw).hexdigest(),
            "model": payload["model"][:100],
            "recorded_at": payload["recorded_at"][:100],
        }
        self.steps = iter(payload["steps"])

    def propose(self, task, observations, timeout) -> Proposal:
        try:
            step = next(self.steps)
        except StopIteration:
            return Proposal(None)
        if isinstance(step, dict) and set(step) == {"finish"} and step["finish"] is True:
            return Proposal(None)
        if not isinstance(step, dict) or step.get("action") is None:
            raise PlannerError("a cassette step needs an action")
        return Proposal(step["action"], step.get("expected_observation"))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _decimal(value, label):
    try:
        number = Decimal(value)
    except (InvalidOperation, ValueError) as exc:
        raise PlannerError(f"{label} must be a nonnegative decimal") from exc
    if not number.is_finite() or number < 0:
        raise PlannerError(f"{label} must be a nonnegative decimal")
    return number


class LivePlanner:
    name = "live"

    def __init__(self, budget: str):
        base = os.environ.get("OPENAI_BASE_URL", "").rstrip("/")
        model = os.environ.get("TASTER_MODEL", "")
        if not base:
            raise PlannerError("live planning requires OPENAI_BASE_URL")
        if not model:
            raise PlannerError("live planning requires TASTER_MODEL")
        url = urlsplit(base)
        try:
            loopback = ipaddress.ip_address(url.hostname or "").is_loopback
        except ValueError:
            loopback = url.hostname == "localhost"
        if (
            (url.scheme != "https" and not (url.scheme == "http" and loopback))
            or not url.hostname
            or url.username
            or url.password
            or url.fragment
            or url.query
        ):
            raise PlannerError("planner endpoint must use HTTPS or loopback HTTP")
        self.structured_json = os.environ.get("TASTER_PLANNER_JSON_SCHEMA") == "1"
        if self.structured_json and not loopback:
            raise PlannerError(
                "TASTER_PLANNER_JSON_SCHEMA=1 uses the local LM Studio schema. "
                "Set TASTER_PLANNER_JSON_SCHEMA=0 for a remote planner."
            )
        self.key = os.environ.get("OPENAI_API_KEY", "")
        if not loopback and not self.key:
            raise PlannerError("a remote planner requires OPENAI_API_KEY from the operator")
        output_tokens = os.getenv("TASTER_PLANNER_MAX_OUTPUT_TOKENS", str(DEFAULT_OUTPUT_TOKENS))
        try:
            max_output_tokens = int(output_tokens)
        except ValueError:
            max_output_tokens = 0
        if not 1 <= max_output_tokens <= MAX_OUTPUT_TOKENS:
            raise PlannerError(
                "TASTER_PLANNER_MAX_OUTPUT_TOKENS must be an integer "
                f"from 1 through {MAX_OUTPUT_TOKENS}"
            )
        self.url = base + "/chat/completions"
        self.model = model
        self.max_output_tokens = max_output_tokens
        self.source = {"model": model, "max_output_tokens": self.max_output_tokens}
        if self.structured_json:
            self.source["response_format"] = "json_schema"
        self.reasoning_request = os.environ.get("TASTER_PLANNER_REASONING") == "1"
        if self.reasoning_request:
            self.source["completion_token_parameter"] = "max_completion_tokens"
        self.limit = _decimal(budget, "maximum cost")
        default = "0" if loopback else ""
        self.input_price = _decimal(os.getenv("TASTER_INPUT_USD_PER_MTOK", default), "input price")
        self.output_price = _decimal(
            os.getenv("TASTER_OUTPUT_USD_PER_MTOK", default), "output price"
        )
        self.reserved = Decimal(0)
        self.requests = 0
        self.token_usage = {"reported_responses": 0, "prompt_tokens": 0, "completion_tokens": 0}
        self.last_response: dict[str, str | int] = {}
        proxy_handlers = [urllib.request.ProxyHandler({})] if loopback else []
        self.opener = urllib.request.build_opener(_NoRedirect(), *proxy_handlers)

    def _response(self, request, timeout):
        deadline = min(25, max(0.1, timeout))
        replies = queue.Queue(maxsize=1)
        expired = threading.Event()

        def receive():
            try:
                with self.opener.open(request, timeout=deadline) as response:
                    data = bytearray()
                    while not expired.is_set() and len(data) <= REPLY_LIMIT:
                        block = response.read1(min(8192, REPLY_LIMIT + 1 - len(data)))
                        if not block:
                            break
                        data.extend(block)
                    result = bytes(data)
            except urllib.error.HTTPError as exc:
                result = PlannerError(f"planner endpoint returned HTTP {exc.code}")
            except (http.client.HTTPException, OSError, ValueError):
                result = PlannerError("planner endpoint did not return a bounded response")
            replies.put(result)

        worker = threading.Thread(target=receive, daemon=True)
        worker.start()
        try:
            result = replies.get(timeout=deadline)
        except queue.Empty:
            expired.set()
            if timeout <= 25:
                raise BudgetExceeded(
                    "wall-clock budget expired during the planner request"
                ) from None
            raise PlannerError("planner request exceeded 25 seconds") from None
        if isinstance(result, PlannerError):
            raise result
        return result

    def propose(self, task, observations, timeout) -> Proposal:
        self.last_response = {}
        recent = observations if len(observations) <= 4 else [observations[0], *observations[-3:]]
        quoted = "\n".join(wrap_untrusted(item) for item in recent)
        user = f"Control-plane task:\n{task}\n\nRecent observations:\n{quoted}"
        schema_bytes = len(json.dumps(JSON_PROPOSAL_FORMAT).encode()) if self.structured_json else 0
        estimate = (
            (len(SYSTEM.encode()) + len(user.encode()) + 256 + schema_bytes) * self.input_price
            + self.max_output_tokens * self.output_price
        ) / 1_000_000
        if self.reserved + estimate > self.limit:
            raise BudgetExceeded("the next planner request exceeds the cost ceiling")
        self.reserved += estimate
        self.requests += 1
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": user},
            ],
        }
        if self.reasoning_request:
            payload["max_completion_tokens"] = self.max_output_tokens
        else:
            payload.update(temperature=0, max_tokens=self.max_output_tokens)
        if self.structured_json:
            payload["response_format"] = JSON_PROPOSAL_FORMAT
        data = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["Authorization"] = f"Bearer {self.key}"
        request = urllib.request.Request(self.url, data=data, headers=headers, method="POST")
        return self._parse_response(self._response(request, timeout))

    def _cost_diagnostics(self):
        result = {"reserved_usd": str(self.reserved)}
        if self.token_usage["reported_responses"]:
            cost = (
                self.token_usage["prompt_tokens"] * self.input_price
                + self.token_usage["completion_tokens"] * self.output_price
            ) / 1_000_000
            result["estimated_usd"] = str(cost)
        return result

    def _parse_response(self, raw: bytes) -> Proposal:
        diagnostics: dict[str, str | int] = {"response_bytes": len(raw)}
        if len(raw) > REPLY_LIMIT:
            diagnostics["format_reason"] = "response_too_large"
            raise PlannerFormatError("planner response exceeded 128 kB", diagnostics)
        try:
            response = json.loads(raw)
            if not isinstance(response, dict):
                raise TypeError
            usage = response.get("usage")
            if isinstance(usage, dict):
                prompt = usage.get("prompt_tokens")
                completion = usage.get("completion_tokens")
                if (
                    type(prompt) is int
                    and prompt >= 0
                    and type(completion) is int
                    and completion >= 0
                ):
                    self.token_usage["reported_responses"] += 1
                    self.token_usage["prompt_tokens"] += prompt
                    self.token_usage["completion_tokens"] += completion
                    diagnostics.update(prompt_tokens=prompt, completion_tokens=completion)
                    details = usage.get("completion_tokens_details")
                    if isinstance(details, dict):
                        reasoning = details.get("reasoning_tokens")
                        if type(reasoning) is int and 0 <= reasoning <= completion:
                            diagnostics["reasoning_tokens"] = reasoning
            diagnostics.update(self._cost_diagnostics())
            choice = response["choices"][0]
            if not isinstance(choice, dict):
                raise TypeError
        except (TypeError, ValueError, KeyError, IndexError, RecursionError):
            diagnostics["format_reason"] = "invalid_envelope"
            raise PlannerFormatError(
                "planner returned an invalid response envelope", diagnostics
            ) from None

        finish_reason = choice.get("finish_reason")
        if isinstance(finish_reason, str) and finish_reason in FINISH_REASONS:
            diagnostics["finish_reason"] = finish_reason
        else:
            diagnostics["finish_reason"] = "missing" if finish_reason is None else "other"
        message = choice.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if isinstance(content, str):
            diagnostics["content_chars"] = len(content)
        if diagnostics["finish_reason"] == "length":
            diagnostics["format_reason"] = "completion_truncated"
            raise PlannerFormatError("planner completion reached the output limit", diagnostics)

        try:
            if not isinstance(content, str):
                raise TypeError
            proposal = parse_proposal(content)
        except (TypeError, ValueError, RecursionError):
            diagnostics["format_reason"] = "invalid_proposal"
            raise PlannerFormatError(
                "planner response did not contain a JSON action", diagnostics
            ) from None
        self.last_response = diagnostics
        return proposal
