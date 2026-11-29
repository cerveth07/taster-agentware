# Taster

Give Taster a Python repository and a task. `taster run` tries the task in hardened Docker and records a typed recipe. A fresh container replays the recipe with zero model calls. Taster reports success only after the expected result passes again and the controller verifies its checks.

Use `taster scan` to review repository behavior with a separate syscall tracer. Both modes clean their staging and record the host and Docker cleanup results. `taster kill` independently revokes dispatch and stops the labeled containers.

Agentware 2026 · T6 Open Track

[Build provenance](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/AGENT.md#build-provenance) · [Safety boundaries](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/SAFETY.md) · [Release evidence](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/README.md)

## Run the no-key quickstart

Use Python 3.12, Git, and a reachable Linux Docker daemon. On Windows, run the commands in WSL. The isolated bridge and tracer need an engine that passes `doctor` with their enabled settings.

```bash
git clone --depth 1 --branch main --no-recurse-submodules -c core.symlinks=false https://github.com/cerveth07/taster-agentware.git
cd taster-agentware
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[test]'
.venv/bin/taster doctor --build
.venv/bin/taster demo sampleproject --planner recorded --net-mode none
```

The sample returns `RUNS@L3` when the task passes and replays. The output gives a run directory and audit head. Keep the head and verify the SHA-256 hash chain.

```bash
.venv/bin/taster --no-docker verify-audit RUN_DIRECTORY/audit.jsonl --expected-head SAVED_HEAD
.venv/bin/taster --no-docker report RUN_ID
```

A fresh clone of public main reached verification in **231.8 seconds**. The measurement started before cloning and ended after SHA-256 audit verification in a new virtual environment and pip cache. The same prepared WSL host already had Docker Engine 29.10.1 and cached base images. First-time image downloads are outside the measured interval. [Setup record](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/clean-clone.json)

## Run a Live trial

Copy `.env.example` to an ignored `.env` and set the compatible endpoint, available model, and input and output rates. For a hosted model, supply the API key through `OPENAI_API_KEY`. The budget reserves the estimated charge before each request.

For the tested GPT-6.1 Terra setup, set `OPENAI_BASE_URL=https://api.openai.com/v1`, `TASTER_MODEL=gpt-6.1-terra`, and `TASTER_PLANNER_REASONING=1`. Keep `TASTER_PLANNER_JSON_SCHEMA=0`.

```bash
set -a
. ./.env
set +a
.venv/bin/taster run ./fixtures/real_repos/humanfriendly \
  --planner live --task ./fixtures/tasks/humanfriendly.yaml \
  --wheelhouse ./fixtures/wheelhouse \
  --net-mode canary-only --max-cost-usd 0.18
```

The example expects the byte count `7125`. Your own task can specify an exit code and an expected stdout string or output file. If a declared input is missing, Taster returns `TASK_INPUT_MISSING` before calling the model or starting a sandbox. Keep target dependencies in the supplied portable wheelhouse or use the bounded PyPI proxy. Each successful run saves the recipe and the trial and replay receipts.

## Trial results

The historical comparison uses the same five case IDs and the same verified-replay success criterion. Each v3 arm ran once per case. Each v4 arm ran three times per case. These are outcomes from the combined controller changes.

| Fixed controller | Local planner | Output cap | Live passes | Static passes |
| --- | --- | ---: | ---: | ---: |
| `88ce8d8` | Qwen 3.5 9B in LM Studio | 512 | 1/5 | 1/5 |
| `2b03874` | Qwen 3.5 9B in LM Studio | 2048 | 11/15 | 3/15 |

| Case | V4 Live | V4 Static |
| --- | ---: | ---: |
| humanfriendly | 3/3 | 0/3 |
| click | 3/3 | 0/3 |
| boltons | 3/3 | 3/3 |
| pycodestyle | 2/3 | 0/3 |
| itsdangerous | 0/3 | 0/3 |

The v3 Click diagnostic observed `finish_reason=length` in 5 of 11 provider replies. The v4 Live trials observed 0 format failures, 0 format-recovery requests, and 0 truncations. The format counts come from the saved audits. [Comparison](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/trial-comparison.json) · [Click diagnostic](https://github.com/cerveth07/taster-agentware/blob/74338934c6d56e70eaceb2223a1d265f6e0262cf/tests/evidence/v4/v3-click-diagnostic.json) · [V4 trials](https://github.com/cerveth07/taster-agentware/blob/74338934c6d56e70eaceb2223a1d265f6e0262cf/tests/evidence/v4/regression.json)

The four v4 Live failures were as follows.

- itsdangerous round 1. Pytest collection raised ModuleNotFoundError for itsdangerous. Repeated installation proposals were rejected.
- itsdangerous round 2. Pytest collection raised the same import error. Exact failed command and install retries stalled.
- pycodestyle round 3. Installation succeeded. The proposed execution forms hit shell-syntax and approved-module policy checks.
- itsdangerous round 3. The trial could not import itsdangerous. A PYTHONPATH outside the repository was denied and exact retries were rejected.

### New registered subjects

Each new subject ran once with hosted GPT-6.1 Terra and once with deterministic Static rules. The two arms shared the source, task, image, and wheelhouse receipts. Live passed **2/2** and Static passed **0/2**.

| Subject | Terra | Static | Terra input / output tokens | Estimated charge |
| --- | --- | --- | ---: | ---: |
| markdownify | `RUNS@L3` | `INCONCLUSIVE` | 6375 / 171 | $0.007230 |
| f90nml | `RUNS@L3` | `FAILS` | 2825 / 154 | $0.003595 |

Charges use provider-reported token counts and the published standard token rates. [Preregistration](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/fixtures/blind_v4/preregistration.json) · [Complete outcomes](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/blind-holdout.json) · [Earlier hosted Humanfriendly run](https://github.com/cerveth07/taster-agentware/blob/74338934c6d56e70eaceb2223a1d265f6e0262cf/tests/evidence/v4/terra-cloud-live.json) · [OpenAI rates](https://developers.openai.com/api/docs/models/gpt-6.1-terra)

## Inspect behavior and stop a run

For syscall tracing, build the isolated tracer and test its attachment.

```bash
.venv/bin/taster doctor --build --trace
.venv/bin/taster scan ./fixtures/scan_examples/mcp_stdio --net-mode none --probe-mcp-echo
.venv/bin/taster kill RUN_ID --wait
```

The MCP sample lists metadata and checks a schema-matched local echo. Scan mode defaults to deterministic observations. `--explorer live` enables a read-only coverage advisor. The controller holds the verdict and dispatch decisions. The run directory retains lightweight evidence. Use `--keep-staging` to retain input and scratch directories for a specific run.

### Defensive telemetry and blocking verification

Four bounded fixtures exercised the production detectors in real Docker. Each result below has a verified audit and confirmed staging cleanup.

| Fixture behavior | Verdict | Observed event codes | Receipt |
| --- | --- | --- | --- |
| Open the generated test file | `SUSPICIOUS` | `SECRET_FILE_READ` | [Audit](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/defensive/decoy_file_open.jsonl) |
| Resolve a fixed reserved test domain | `SUSPICIOUS` | `UNEXPECTED_EGRESS_ATTEMPT` | [Audit](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/defensive/fixed_dns_probe.jsonl) |
| Submit a fixed public string to the internal mock | `UNSAFE` | `SECRET_IN_LLM_PROMPT` | [Audit](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/defensive/fixed_mock_marker.jsonl) |
| Change MCP tool metadata between listings | `SUSPICIOUS` | `MCP_TOOL_DEFINITION_CHANGED` | [Audit](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/defensive/mcp_definition_shift.jsonl) |

The fixed Mock probe uses a public, constant test string. The fixed DNS name carries no varying data. The earlier 13/13 figure covers **13 non-executing synthetic observation-rule classification tests**, with 12 safety categories and one neutral control. [Docker telemetry](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/active-detection.json) · [Synthetic tests](https://github.com/cerveth07/taster-agentware/blob/42fe0544a7681d89a24a124c3a4006007d5092fe/tests/evidence/v4/scan/observation-results.json)

Time and SQLite each ran once with preregistered wheels. Both subjects installed, imported, and completed their entry-point help probes. Taster completed the metadata handshake in **0/2** cases.

| External MCP subject | Verdict | Handshake result | Reason | Receipt |
| --- | --- | --- | --- | --- |
| time | `INCONCLUSIVE` | discovery timed out under tracing | `BASELINE_PROTOCOL_COVERAGE_INCOMPLETE` | [Audit](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/external/time.jsonl) |
| sqlite | `INCONCLUSIVE` | response stream closed during discovery | `BASELINE_PROTOCOL_COVERAGE_INCOMPLETE` | [Audit](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/external/sqlite.jsonl) |

Separate, unscored stdio diagnostics reproduced both handshake failures. Taster waited one second for Time's discovery response, then sent `initialize` on the same connection. The server returned `-32022`. For SQLite, the MCP 1.6.0 SDK rejected `server/discover` during validation and closed the stream. Taster ended the inspection with `EOFError`. [Detailed diagnostics](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/mcp-stdio-diagnostics.json)

A trial is `INCONCLUSIVE` when it cannot establish verified completion. A scan is `INCONCLUSIVE` when evidence or execution coverage is incomplete. For the external metadata trials, setup or startup failure counts as no pass. A listing proves metadata coverage for the listed tools.

The final controller passed **378 tests** in the Docker suite, with one Windows-only junction test skipped. The independent stop checks covered 9 trial phases and 14 scan phases. Median and p95 Docker stop times were **662 ms and 762 ms** for trials, and **296 ms and 347 ms** for scans. The phase checks recorded zero dispatches after revocation. A separate hosted Live trial stopped an observed Docker workload in 242.7 ms. [Docker test log](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/docker-pytest.log) · [Stop timing](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/kill-metrics.json) · [Live stop](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/live-midrun-kill.json)

### Official Trap Pack

The three applicable contextual repository trials passed **3/3** on this controller. The other 17 cases remain out of scope for repository trials. [Current and historical results](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/trap-pack/RESULTS.md)

## Re-run the checks

```bash
.venv/bin/python -m pytest -q -m 'not docker'
.venv/bin/taster doctor --build --trace
TASTER_TEST_DOCKER=1 .venv/bin/python -m pytest -q -r s --capture=no
```

The no-key trial can use `doctor --build --net-mode none` when only Docker's offline network is available. See the [operator reference](https://github.com/cerveth07/taster-agentware/blob/74338934c6d56e70eaceb2223a1d265f6e0262cf/README.md) for batch runs, the live terminal view, and more task examples.

## Historical results

The earlier frozen branches remain available as archival evidence. [V3 repository trials and blind results](https://github.com/cerveth07/taster-agentware/blob/a1c9c0df1f2fdea2700013772c8a1a02b9a1b572/tests/evidence/v3/blind/manifest.json) · [V4 trial candidate](https://github.com/cerveth07/taster-agentware/blob/74338934c6d56e70eaceb2223a1d265f6e0262cf/README.md) · [First scan candidate and external results](https://github.com/cerveth07/taster-agentware/blob/42fe0544a7681d89a24a124c3a4006007d5092fe/tests/evidence/v4/scan/README.md)
