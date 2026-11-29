# Taster agent behavior

Taster accepts a local Python repository or a public HTTPS Git URL. The operator supplies the task contract or chooses the default health check. The control plane holds its expected exit code, output substring, output file, and deadline.

## One proposal at a time

1. The host hashes the source scope and creates a snapshot. The sandbox mounts it read-only and copies it to its temporary working directory.
2. The planner receives sanitized observations from the sandbox. Each observation is limited to 4,000 characters and enclosed with a random nonce.
3. The control plane validates the action schema and repository policy before dispatch. A command may be tried once per verified dependency and configuration state. The controller rejects repeated preparation and inspection actions and stops when progress or budgets run out.
4. The control plane evaluates an eligible command against the trusted assertions. It fingerprints the working source before accepting a candidate recipe.
5. The control plane discards the first container. A new sandbox reads `recipe.json` and executes its typed actions through the same policy and evidence paths.
6. A successful replay is provisional until source, host scopes, cleanup, and the audit chain verify.

## Proposal types

| Action | Boundaries |
| --- | --- |
| `read_file`, `list_dir` | Relative paths inside the sandbox checkout. Trusted probes refuse symlink traversal. |
| `install_deps` | Declared package names and the local project. The control plane chooses the wheelhouse. |
| `write_env_file` | Static placeholder values in a new `.env` file |
| `copy_example_config` | An example copied to its matching runtime configuration path |
| `run_command`, `propose_smoke_test` | A declared entry point, a repository Python script, or an allowed module. The executor uses argv and a hard container timeout. |

The planner can stop making proposals. The contract and replay determine the verdict.

<a id="build-provenance"></a>

## Build Provenance & Originality

Before kickoff, the project was discussed and planned. Project code was developed in stages with Codex after the Agentware kickoff on November 27, 2026 at 18:00 UTC. The earliest project commit is at 18:02:05 UTC. Timestamped local session records are available for judging verification.

The first 18 commits were mapped to corrected author and committer attribution. Their source trees and timestamps match the original commits byte for byte. [Attribution and evidence map](tests/evidence/history-map.json)

The Live evidence uses Qwen 3.5 9B in LM Studio and OpenAI GPT-6.1 Terra through the OpenAI Chat Completions-compatible interface. The core stack is Python 3.12, Linux Docker, Pydantic, PyYAML, and packaging. Rich is optional for the terminal watcher.

## Core modules

| Module | Responsibility |
| --- | --- |
| `cli.py` | Starts trials, demos, independent stops, and offline audit verification |
| `models.py` | Defines typed actions, meaningful task assertions, recipes, and security events |
| `policy.py` | Checks proposals, configuration, command paths, and dependency names |
| `fsm.py` | Runs the trial and replay phases, budgets, and working-tree checks |
| `snapshot.py` | Preserves the source snapshot and computes host-scope fingerprints |
| `replay.py` | Dispatches sandbox actions and checks the declared behavior |
| `sandbox/` | Manages Docker isolation, resource checks, Canary, Sinkhole, and the PyPI proxy |
| `llm/` | Supplies Live and recorded proposals and sanitizes model observations |
| `kill_switch.py` | Revokes dispatch, stops the run, verifies cleanup, and seals the outcome |
| `audit.py` and `report.py` | Verify hash-chained events and render the operator report |


## Scan mode

The scanner records bounded static findings before its Docker startup checks. A dedicated tracer observes selected runtime operations. The MCP helper negotiates the supported stdio revision and hashes two lists of tool definitions. The optional model receives coverage counters and can propose a read-only follow-up.

The control plane combines recorded evidence, coverage, and the stop state to determine the verdict. The finalizer checks host integrity and cleans staging for trials and scans. The audit retains the observed signals and limits.

The scan implementation was developed after the separate v4 repository trial controller froze. Its previous branch retains the original evidence.
