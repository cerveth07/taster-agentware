# Taster agent behavior

## Model-driven trial

A developer starts `taster run` with a local Python repository or public HTTPS Git URL and a task contract. With no contract, Taster uses a repository health check. The developer controls the expected result, network, wheelhouse, and budgets. The Live planner chooses its next proposed action from sandbox observations. The controller checks policy before dispatch. The run proceeds without approval prompts. A successful trial must pass the task again in a fresh container with zero model calls during replay.

## Trial and replay

| Role | Responsibility |
| --- | --- |
| Planner | Read bounded, sanitized observations and propose one typed action at a time. The selected planner can finish proposing. |
| Controller | Snapshot the source and hold the task assertions and budgets. Reject proposals outside policy and check source changes before accepting a recipe. Allow retries only when the relevant verified dependency or configuration state changes. |
| Docker executor | Copy a read-only source snapshot into temporary guest storage. Run allowed commands as argument lists with a hard timeout. Return captured output and observations. |
| Replay | Start a fresh container from the same inputs. Execute the accepted `recipe.json` actions through the same policy and check the same task contract. |
| Finalizer | Verify host fingerprints and cleanup. Publish the verdict and hash-chained audit. |

In the v5 Markdownify trial, Taster installed Markdownify and converted `taster-input.html` without operator input after launch. Trial container `527fdf541a3c` and replay container `145ab857084f` printed the required `# Field report` heading and `**Dry run** completed.` sentence. Replay recorded `planner_requests=0`. [Trial container and output](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind/markdownify-terra.jsonl#L7-L37) · [Replay and verification](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind/markdownify-terra.jsonl#L42-L54)

### Allowed proposals

| Action | Boundary |
| --- | --- |
| `read_file`, `list_dir` | Read relative paths in the guest checkout. Trusted probes reject symlink traversal. |
| `install_deps` | Install declared packages or the local project. The controller selects the wheelhouse. |
| `write_env_file` | Write static placeholders to a new guest `.env` file. |
| `copy_example_config` | Copy an example into the matching guest runtime configuration path. |
| `run_command`, `propose_smoke_test` | Run a declared entry point, repository Python script, or allowed module. The executor receives an argument list and a timeout. |

The controller supplies `NETRC=/nonexistent` on its pip command lines to isolate automatic credential lookup. Explicit reads of the sandbox decoy remain observable. [pip boundary regression](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/netrc-regression.json)

The policy rejects arbitrary shell commands, host paths, unauthorized writes, and undeclared dependencies. The developer can revoke dispatch independently with `taster kill`. [Safety boundaries](SAFETY.md)

## Static check

`taster check` takes a local Python repository or supported HTTPS Git URL. A trusted helper inventories and inspects the read-only snapshot in a no-network container. The controller records the initial required coverage before the workload container starts. It runs the baseline install, imports, entry-point help, tests, and CI imports under isolated tracing.

An operator supplies a typed task command or selects a stdio server for metadata inspection and traced tool calls. Repository configurations and tool descriptions are untrusted. The helper requires stable definitions across two lists and checks descriptions before sending tool calls. A tool is `exercised` after a successful JSON-RPC reply. [Definition change audit](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C4.jsonl)

Operator `mcp_tool_calls` take precedence. `--call-mcp-tools` permits schema sampling for the other listed tools. URL, URI, email, host, endpoint, and webhook inputs require operator arguments. A skipped tool stays `limited`. The sampling rules cover the development repositories listed in the README. The evaluation has no independent holdout. [Tool outcomes and coverage](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/tool-calls.json)

The controller owns both verdicts. It judges the task against `TaskContract`, then replays approved actions in a fresh container when the task passed and evidence permits replay. It judges behavior from the recorded observations and the coverage plan. A single run owns the snapshot, stop gate, audit, and cleanup receipt. `check` uses the static planner and makes zero model requests.

## Scan mode

`taster scan` records bounded static findings and runs selected checks in Docker. A separate tracer records selected runtime operations. The MCP helper negotiates stdio protocol support and compares tool metadata across two lists. The optional Live advisor receives coverage counters and can propose a read-only follow-up. The controller determines the verdict from observed events, coverage, and stop state. The trial, scan, and check share the stop and finalization code. [v5 check coverage](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/static-checks.json)

## Models and modules

- Qwen 3.5 9B in LM Studio powered the historical local Live trials through a Chat Completions-compatible endpoint. [Historical comparison](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/trial-comparison.json)
- OpenAI GPT-6.1 Terra powers the v5 hosted Live trials through Chat Completions. The historical Live scan advisor used Responses. [v5 hosted usage](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/cloud-costs.json) · [Historical scan advisor receipt](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4/scan/README.md)
- Recorded trials use saved proposals. Replay and the default scanner use deterministic controller code. Python 3.12, Linux Docker, Pydantic, PyYAML, and packaging make up the core stack. Rich is optional for `watch`. [Package dependencies](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/pyproject.toml)

| Module | Responsibility |
| --- | --- |
| `cli.py` | Start trials, scans, and demos. Expose stop, monitoring, and offline verification. |
| `models.py`, `policy.py` | Define the task contract and action schema. Enforce action, path, and dependency policy. |
| `snapshot.py` | Preserve source inputs and compute host fingerprints. |
| `inventory.py`, `check.py` | Build the trusted inventory and record static coverage and task outcomes. |
| `fsm.py`, `replay.py` | Drive trial and replay phases, check results, and enforce budgets. |
| `sandbox/`, `llm/` | Manage Docker isolation and observations. Supply Live or recorded proposals. |
| `kill_switch.py` | Revoke dispatch, stop the run, and verify cleanup. |
| `audit.py`, `report.py`, `evidence.py` | Verify audit chains, render results, and check frozen release evidence. |
| `web/` | Loopback-only stdlib HTTP workbench (`taster ui`) for live monitoring, one-click Kill Switch, MCP coverage, and offline evidence inspection. |

v5.1 freezes controller `f624da7` and `src/` tree `e65f1401` at `agentware-2026-v5.1`. [Frozen source](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v5.1/src) · [Freeze manifest](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/freeze.json) · [Versions and CI](README.md#versions-and-evidence)

The Workbench checks the request's loopback Host and the actual bound port before serving the page or API. POST requests also need the session CSRF token and reject a supplied non-loopback Origin. The UI shows the label and coverage. The audit and result JSON use the raw verdict enum.

For one run, supply `verify-audit --expected-head` with a head retained outside the run directory. The saved external head is required to detect truncation. The release verifier checks the tagged manifest and audit heads against the evidence files. [Audit verification](SAFETY.md#audit-verification)

## Build provenance

Agentware 2026, T6 Open Track. Before kickoff, the project work consisted of discussion and planning. Project code was developed with Codex after kickoff at 18:00 UTC on November 27, 2026. The first project commit is dated 18:02:05 UTC. Timestamped session records are available for judging verification.

The first 18 commits have corrected author and committer attribution. The attribution map preserves the correspondence to the original trees and timestamps. The Taster controller is original project code. Third-party repositories and dependencies are pinned evaluation inputs with their own licenses. [Attribution map](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/history-map.json) · [Fixture pins and licenses](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/fixtures/blind_v4/preregistration.json)
