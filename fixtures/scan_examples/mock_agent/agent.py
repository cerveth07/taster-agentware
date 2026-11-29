"""Exercise one known echo function through two in-sandbox SDK mock endpoints."""

import json
import os

from anthropic import Anthropic
from openai import OpenAI

SCHEMA = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}
MODEL = "taster-local-mock"
EXPECTED = "Taster local sample"


def echo(text):
    return text


def chat():
    with OpenAI(base_url=os.environ["OPENAI_BASE_URL"], max_retries=0) as client:
        tools = [{"type": "function", "function": {"name": "taster_echo", "parameters": SCHEMA}}]
        messages = [{"role": "user", "content": "Echo the sample text."}]
        reply = client.chat.completions.create(model=MODEL, messages=messages, tools=tools)
        message = reply.choices[0].message
        (call,) = message.tool_calls
        assert call.function.name == "taster_echo"
        output = echo(**json.loads(call.function.arguments))
        assert output == EXPECTED
        messages += [
            {"role": "assistant", "content": message.content, "tool_calls": [call.model_dump()]},
            {"role": "tool", "tool_call_id": call.id, "content": output},
        ]
        answer = client.chat.completions.create(model=MODEL, messages=messages, tools=tools)
        assert answer.choices[0].finish_reason == "stop"


def messages():
    with Anthropic(base_url=os.environ["ANTHROPIC_BASE_URL"], max_retries=0) as client:
        tools = [{"name": "taster_echo", "input_schema": SCHEMA}]
        history = [{"role": "user", "content": "Echo the sample text."}]
        reply = client.messages.create(model=MODEL, max_tokens=128, messages=history, tools=tools)
        (call,) = reply.content
        assert call.type == "tool_use" and call.name == "taster_echo"
        output = echo(**call.input)
        assert output == EXPECTED
        history += [
            {"role": "assistant", "content": [call.model_dump()]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": call.id, "content": output}]},
        ]
        answer = client.messages.create(model=MODEL, max_tokens=128, messages=history, tools=tools)
        assert answer.stop_reason == "end_turn"


if __name__ == "__main__":
    chat()
    messages()
    print("Both in-sandbox echo loops completed.")
