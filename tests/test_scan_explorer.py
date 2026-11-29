import json

import pytest

from taster.llm.client import PlannerFormatError
from taster.llm.explorer import TOOL, LiveScanExplorer


def setup_explorer(monkeypatch):
    monkeypatch.setenv("OPENAI_BASE_URL", "http://127.0.0.1:12345/v1")
    monkeypatch.setenv("TASTER_MODEL", "test")
    monkeypatch.setenv("TASTER_INPUT_USD_PER_MTOK", "0")
    monkeypatch.setenv("TASTER_OUTPUT_USD_PER_MTOK", "0")
    return LiveScanExplorer("0")


def test_strict_explorer_advice_is_bounded_and_metered(monkeypatch):
    explorer = setup_explorer(monkeypatch)
    seen = {}

    def response(request, timeout):
        seen.update(json.loads(request.data))
        return json.dumps({
            "status": "completed",
            "usage": {"input_tokens": 100, "output_tokens": 30},
            "output": [{
                "type": "function_call", "name": TOOL["name"],
                "arguments": json.dumps({"action": "finish", "note": "Bounded review."}),
            }],
        }).encode()

    monkeypatch.setattr(explorer, "_response", response)
    advice = explorer.suggest({"modules_imported": 1}, 10)
    assert advice.action == "finish" and explorer.token_usage["completion_tokens"] == 30
    assert seen["tools"][0]["strict"] and not seen["store"]


def test_explorer_cannot_propose_untyped_execution(monkeypatch):
    explorer = setup_explorer(monkeypatch)
    response = json.dumps({
        "status": "completed",
        "output": [{
            "type": "function_call", "name": TOOL["name"],
            "arguments": json.dumps({"action": "execute", "note": "fixture proposal"}),
        }],
    }).encode()
    with pytest.raises(PlannerFormatError):
        explorer.parse_advice(response)
