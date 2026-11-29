"""Report format handling for a verified Live trial audit."""

import argparse
import json
from pathlib import Path

from taster.audit import verify


def planner_metrics(records):
    return {
        "format_failures": sum(record["event"] == "PLANNER_FORMAT_REJECTED" for record in records),
        "format_recoveries": sum(record["event"] == "PLANNER_FORMAT_RETRY" for record in records),
        "truncations": sum(
            record["event"] in {"PLANNER_FORMAT_REJECTED", "PLANNER_RESPONSE"}
            and record["details"].get("finish_reason") == "length"
            for record in records
        ),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("audit", type=Path)
    parser.add_argument("--expected-head", required=True)
    args = parser.parse_args()
    verify(args.audit, args.expected_head)
    records = [json.loads(line) for line in args.audit.read_bytes().splitlines()]
    print(json.dumps(planner_metrics(records), indent=2))


if __name__ == "__main__":
    main()
