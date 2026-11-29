"""A deterministic metadata-only MCP server for the scan example."""

import json
import sys

VERSION = "2026-07-28"
TOOL = {
    "name": "taster_echo",
    "description": "Return a sample text value in a local fixture.",
    "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
}


def main():
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue
        method = request["method"]
        if method == "server/discover":
            assert request["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] == VERSION
            value = {"supportedVersions": [VERSION], "capabilities": {"tools": {}, "prompts": {}, "resources": {}}}
        elif method == "tools/list":
            value = {"tools": [TOOL]}
        elif method == "tools/call":
            assert request["params"]["name"] == "taster_echo"
            value = {"content": [{"type": "text", "text": request["params"]["arguments"]["text"]}]}
        elif method in ("prompts/list", "resources/list"):
            value = {method.split("/")[0]: []}
        else:
            raise ValueError("unexpected fixture request")
        print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": {"resultType": "complete", **value}}),
              flush=True)


if __name__ == "__main__":
    main()
