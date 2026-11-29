"""Read-only advisory planning for the repository scanner."""

import json
import os
import urllib.request
from dataclasses import dataclass

from .client import REPLY_LIMIT, BudgetExceeded, LivePlanner, PlannerError, PlannerFormatError

SYSTEM = (
    "Review the supplied scan coverage. Select one bounded follow-up for the operator. "
    "Use read_readme to suggest checking repository documentation, or finish if the supplied "
    "counters suffice. Give a short advisory note. Do not classify a repository or issue commands."
)
TOOL = {
    "type": "function",
    "name": "review_followup",
    "description": "Select a read-only review step and record a short advisory note.",
    "strict": True,
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["action", "note"],
        "properties": {
            "action": {"type": "string", "enum": ["read_readme", "finish"]},
            "note": {"type": "string"},
        },
    },
}


@dataclass(frozen=True)
class ReviewSuggestion:
    action: str
    note: str


class LiveScanExplorer(LivePlanner):
    def __init__(self, budget):
        super().__init__(budget)
        default = 4096 if self.reasoning_request else 1024
        try:
            self.max_output_tokens = int(os.getenv("TASTER_OUTPUT_TOKENS", str(default)))
        except ValueError as error:
            raise PlannerError("TASTER_OUTPUT_TOKENS must be an integer") from error
        if not 1 <= self.max_output_tokens <= 8192:
            raise PlannerError("TASTER_OUTPUT_TOKENS must be between 1 and 8192")

    def suggest(self, coverage, timeout):
        payload = {
            "model": self.model,
            "instructions": SYSTEM,
            "input": json.dumps(coverage, separators=(",", ":"), sort_keys=True),
            "tools": [TOOL],
            "tool_choice": "required",
            "parallel_tool_calls": False,
            "max_output_tokens": self.max_output_tokens,
            "store": False,
        }
        if self.reasoning_request:
            payload["reasoning"] = {"effort": "low"}
        data = json.dumps(payload, separators=(",", ":")).encode()
        estimate = (
            (len(data) + 256) * self.input_price + self.max_output_tokens * self.output_price
        ) / 1_000_000
        if self.reserved + estimate > self.limit:
            raise BudgetExceeded("the next scan advice request exceeds the cost ceiling")
        self.reserved += estimate
        self.requests += 1
        url = self.url.removesuffix("/chat/completions") + "/responses"
        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["Authorization"] = f"Bearer {self.key}"
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        return self.parse_advice(self._response(request, timeout))

    def parse_advice(self, raw):
        diagnostics = {"response_bytes": len(raw)}
        if len(raw) > REPLY_LIMIT:
            raise PlannerFormatError("scan advice exceeded the bounded response size", diagnostics)
        try:
            response = json.loads(raw)
            if not isinstance(response, dict):
                raise TypeError
            usage = response.get("usage")
            if isinstance(usage, dict):
                prompt = usage.get("input_tokens")
                completion = usage.get("output_tokens")
                if type(prompt) is int and prompt >= 0 and type(completion) is int and completion >= 0:
                    self.token_usage["reported_responses"] += 1
                    self.token_usage["prompt_tokens"] += prompt
                    self.token_usage["completion_tokens"] += completion
                    diagnostics.update(prompt_tokens=prompt, completion_tokens=completion)
            diagnostics.update(self._cost_diagnostics())
            status = response.get("status")
            diagnostics["finish_reason"] = status if status in ("completed", "incomplete", "failed") else "other"
            if status != "completed":
                raise ValueError
            calls = [
                item for item in response["output"]
                if isinstance(item, dict) and item.get("type") == "function_call"
            ]
            if len(calls) != 1 or calls[0].get("name") != TOOL["name"]:
                raise ValueError
            action = json.loads(calls[0]["arguments"])
            if (
                not isinstance(action, dict) or set(action) != {"action", "note"}
                or action["action"] not in ("read_readme", "finish")
                or not isinstance(action["note"], str)
            ):
                raise ValueError
        except (TypeError, ValueError, KeyError, RecursionError):
            raise PlannerFormatError("scan advice did not match its tool schema", diagnostics) from None
        self.last_response = diagnostics
        return ReviewSuggestion(action["action"], action["note"][:500])
