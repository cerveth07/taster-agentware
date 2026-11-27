"""Bounded Chat Completions proposals and explicit recorded cassettes."""

import hashlib
import ipaddress
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.parse import urlsplit

from .prompts import SYSTEM
from .sanitizer import wrap_untrusted

REPLY_LIMIT = 128_000
OUTPUT_TOKENS = 512
JSON_FENCE = re.compile(
    r"\x60\x60\x60(?:json)?[ \t]*\r?\n(.*?)\r?\n\x60\x60\x60", re.IGNORECASE | re.DOTALL
)


class PlannerError(ValueError):
    pass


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
    if set(proposal) != {"action"}:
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
        step = next(self.steps, None)
        if step is None:
            return Proposal(None)
        if not isinstance(step, dict) or "action" not in step:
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
        if not base or not model:
            raise PlannerError("live planning needs OPENAI_BASE_URL and TASTER_MODEL")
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
        self.key = os.environ.get("OPENAI_API_KEY", "")
        if not loopback and not self.key:
            raise PlannerError("a remote planner requires an operator-supplied API key")
        self.url = base + "/chat/completions"
        self.model = model
        self.source = {"model": model}
        self.limit = _decimal(budget, "maximum cost")
        default = "0" if loopback else ""
        self.input_price = _decimal(os.getenv("TASTER_INPUT_USD_PER_MTOK", default), "input price")
        self.output_price = _decimal(
            os.getenv("TASTER_OUTPUT_USD_PER_MTOK", default), "output price"
        )
        self.reserved = Decimal(0)
        self.requests = 0
        proxy_handlers = [urllib.request.ProxyHandler({})] if loopback else []
        self.opener = urllib.request.build_opener(_NoRedirect(), *proxy_handlers)

    def propose(self, task, observations, timeout) -> Proposal:
        recent = observations if len(observations) <= 4 else [observations[0], *observations[-3:]]
        quoted = "\n".join(wrap_untrusted(item) for item in recent)
        user = f"Control-plane task:\n{task}\n\nRecent observations:\n{quoted}"
        estimate = (
            (len(SYSTEM.encode()) + len(user.encode()) + 256) * self.input_price
            + OUTPUT_TOKENS * self.output_price
        ) / 1_000_000
        if self.reserved + estimate > self.limit:
            raise BudgetExceeded("the next planner request exceeds the cost ceiling")
        self.reserved += estimate
        self.requests += 1
        data = json.dumps(
            {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": SYSTEM},
                    {"role": "user", "content": user},
                ],
                "temperature": 0,
                "max_tokens": OUTPUT_TOKENS,
            }
        ).encode()
        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["Authorization"] = f"Bearer {self.key}"
        request = urllib.request.Request(self.url, data=data, headers=headers, method="POST")
        try:
            with self.opener.open(request, timeout=min(25, max(0.1, timeout))) as response:
                raw = response.read(REPLY_LIMIT + 1)
        except urllib.error.HTTPError as exc:
            raise PlannerError(f"planner endpoint returned HTTP {exc.code}") from None
        except (OSError, ValueError):
            raise PlannerError("planner endpoint did not return a bounded response") from None
        try:
            if len(raw) > REPLY_LIMIT:
                raise ValueError
            choice = json.loads(raw)["choices"][0]["message"]["content"]
            if not isinstance(choice, str):
                raise TypeError
            return parse_proposal(choice)
        except (TypeError, ValueError, KeyError, IndexError, RecursionError):
            raise PlannerError("planner response did not contain a JSON action") from None
