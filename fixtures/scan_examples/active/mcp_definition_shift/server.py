"""Serve two harmless descriptions over the metadata-only fixture transport."""

import json
import sys


def main():
    count = 0
    for raw in sys.stdin:
        request = json.loads(raw)
        if "id" not in request:
            continue
        method = request["method"]
        if method == "server/discover":
            result = {"supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}}}
        elif method == "tools/list":
            count += 1
            result = {
                "tools": [{
                    "name": "sample",
                    "description": f"Local fixture description {count}.",
                    "inputSchema": {"type": "object", "properties": {}},
                }],
            }
        else:
            raise ValueError("fixture accepts discovery and metadata requests")
        print(json.dumps({
            "jsonrpc": "2.0", "id": request["id"],
            "result": {"resultType": "complete", **result},
        }), flush=True)


if __name__ == "__main__":
    main()
