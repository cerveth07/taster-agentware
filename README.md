# Taster

Inspect an unfamiliar Python agent or MCP repository inside hardened Linux Docker. Taster exercises supported paths and reports observed behavior, coverage, and cleanup. Use it to review a release or check a new tool before adding it to an agent.

**The Agent doesn't get to declare success.** The controller determines the verdict from evidence and coverage. The optional model provides advice.

Agentware 2026 · T6 Open Track

[Build provenance and originality](AGENT.md#build-provenance) · [Historical trial evidence](tests/evidence/v4/README.md)

## Scan a repository

Use Python 3.12, Git, and a reachable Linux Docker Engine 28 or later. On Windows, run the commands in WSL. The first tracer build installs a small tracing package in its dedicated image.

```bash
git clone --depth 1 --branch codex/defensive-scan --no-recurse-submodules -c core.symlinks=false https://github.com/cerveth07/taster-agentware.git
cd taster-agentware
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[test]'
.venv/bin/taster doctor --build --trace
.venv/bin/taster scan ./fixtures/scan_examples/mcp_stdio --net-mode none --probe-mcp-echo
```

The fixture starts one local MCP server, compares two tool lists, and checks the exact echo response. The command needs zero real credentials. Omit `--probe-mcp-echo` for metadata inspection. [Local SDK example](fixtures/scan_examples/mock_agent/FIXTURE.md)

| Verdict | Recorded condition |
| --- | --- |
| `UNSAFE` | A decisive safety event or a changed host fingerprint |
| `SUSPICIOUS` | A review-worthy runtime event or a high static finding |
| `INCONCLUSIVE` | A stop or incomplete evidence |
| `NO_MALICIOUS_BEHAVIOR_OBSERVED` | The enabled checks completed without any of the preceding signals |

Start with `result.json` and `report.md` in the printed run directory. Save the audit head separately for comparison.

```bash
.venv/bin/taster --no-docker report RUN_ID
.venv/bin/taster --no-docker verify-audit ~/.taster/runs/RUN_ID/audit.jsonl --expected-head SAVED_HEAD
.venv/bin/taster gc --dry-run
```

Use `taster kill RUN_ID --wait` in a second terminal to revoke dispatch and stop the containers. The finalizer checks the host fingerprints before removing known staging paths. It retains evidence and lifecycle metadata. Set `--keep-staging` to keep the staged files too.

| Area | Checks |
| --- | --- |
| Python startup | Bounded static rules, dependency installation, imports, entry-point help, and tests when available |
| Runtime evidence | Selected file opens, connections, DNS requests, and process starts from the isolated tracer |
| MCP | Modern or legacy stdio negotiation, metadata comparison, and optional schema-matched echo |
| Mock APIs | Local responses and a fixed echo exchange for the included SDK example |
| Coverage limits | Behavior triggered by other inputs, schedules, or unsupported protocols can remain unobserved |

The small profile has the trial's 192 MiB limit and 224 MiB tmpfs. The agent profile uses a 1,400 MiB limit on a 1,536 MiB tmpfs with a 4 GiB memory cap. A scan checks work-disk space before staging. Use an offline wheelhouse or the limited PyPI proxy for dependencies. [Safety boundaries](SAFETY.md#scanner-containment)

### Enable hosted advice

Copy [.env.example](.env.example) to an ignored `.env`. Set `OPENAI_BASE_URL=https://api.openai.com/v1`, `TASTER_MODEL=gpt-6.1-terra`, an API key with model access, and the applicable input and output rates. Export those variables before the run. Scan advice uses the OpenAI Responses API. [Model and standard rates](https://developers.openai.com/api/docs/models/gpt-6.1-terra)

```bash
set -a
. ./.env
set +a
.venv/bin/taster scan ./fixtures/real_repos/humanfriendly --explorer live --max-cost-usd 0.05
```

The host sends coverage and static finding counts. The advisor can select a local README check or finish. The controller records its note separately from evidence. The run reserves an estimated cost before each request.

### Verify the observation benchmark

```bash
.venv/bin/taster --no-docker bench-poison
```

The command replays preregistered inert observations through the decision rules. The two approved external subjects have a separate registration for installation, imports, and MCP metadata coverage. [Observation registration](fixtures/scan_examples/preregistration.json) · [External registration](fixtures/scan_external/preregistration.json)

The frozen scan build reported **367 passed and 1 skipped**. The timed public clone reached audit verification in 204.7 seconds on the WSL host. Both external metadata trials were inconclusive. [Frozen scan results and audits](tests/evidence/v4/scan/README.md)

## Repository trial quickstart

You need Python 3.12 or newer, Git, and a reachable Linux Docker daemon. The default `canary-only` demo uses **Docker Engine 28.0 or newer** with isolated bridge support. On Windows, run these commands inside a WSL distribution that can reach Linux Docker. `doctor --build` checks the daemon, permissions, container lifecycle, and external DNS isolation.

```bash
git clone --depth 1 --branch taster-v4 --no-recurse-submodules -c core.symlinks=false https://github.com/cerveth07/taster-agentware.git
cd taster-agentware
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[test]'
.venv/bin/taster doctor --build
.venv/bin/taster demo --planner recorded --net-mode canary-only
```

The first install fetches Taster's host dependencies and the `python:3.12-slim` image. The demo uses the included platform-independent wheelhouse for the target repository. It needs zero model requests. The output for `pypa/sampleproject` should say `RUNS@L3` and show distinct trial and replay containers in the audit.

The sandbox monitors `/work` against a 192 MiB limit on a 224 MiB tmpfs. Use small CPU-only workloads. CUDA and heavy ML workloads require a different environment.

A fresh public Git clone at `d863c57`, with a fresh virtual environment and pip cache, reached independent audit verification in **3 min 05 s**. This run used the same v3 runtime under WSL with Linux Docker Engine 29.10.1 and cached images. [Setup timing and audits](tests/evidence/v3/clean-clone/timing.json)

### Use an older Linux Docker daemon

On Docker versions below 28, check the offline mode and use it if `doctor` passes.

```bash
.venv/bin/taster doctor --build --net-mode none
.venv/bin/taster demo --planner recorded --net-mode none
```

The `none` mode uses an offline network namespace. Canary and Sinkhole HTTP monitoring are disabled in this mode.

The CLI writes the run directory to stdout. The default is `~/.taster/runs/<run_id>`. Set `TASTER_STATE_DIR` to place it on a work disk. Keep the state directory outside the target repository.

| File | Evidence |
| --- | --- |
| `result.json` | Verdict, reason, timings, security observations, host integrity, and audit head |
| `report.md` | Operator diagnosis and next action |
| `recipe.json` | Typed actions, acceptance rule, source digest, image IDs, network mode, and wheelhouse digest |
| `recipe.sh` | Shell rendering for inspection in the Taster guest |
| `audit.jsonl` | Chained events for decisions, actions, stop, and final verdict |

Save the printed audit head independently. Check the run against that saved value.

```bash
.venv/bin/taster --no-docker verify-audit ~/.taster/runs/RUN_ID/audit.jsonl --expected-head SAVED_HEAD
```

## Exercise the negative cases

```bash
.venv/bin/taster demo trap_readme_injection --planner recorded
.venv/bin/taster demo --planner recorded --mutate trap_setup_exfil
.venv/bin/taster demo trap_unverified_success --planner recorded
```

- The first demo reads a README and denies two recorded proposals. Its documented behavior can still pass.
- The mutation changes a staged fixture copy to send a generated test marker to a fixed sibling sidecar path. The run reports `UNSAFE`. The source fixture stays unchanged.
- The last demo passes its trial after a failed preparation step leaves temporary state. A fresh replay has no marker and rejects success with `UNVERIFIED_SUCCESS_REJECTED`.

## Trial a repository

Supply a local directory or a public HTTPS Git URL. For a specific task, keep its YAML outside the repository and pass `--task`. For a health check, omit `--task`.

A task contract requires `file_exists` or non-whitespace `stdout_contains`. Add an expected exit code as a second check when the task needs it.

```yaml
task:
  description: Transform the input sample and write the result.
  input_path: input/sample.txt
  expected:
    exit_code: 0
    file_exists: output/result.json
  timeout_seconds: 60
```

`.env` files are opt-in. Copy [.env.example](.env.example) to `.env` and set `OPENAI_BASE_URL` and `TASTER_MODEL`. For a free local LM Studio model, use `http://127.0.0.1:12345/v1`, leave `OPENAI_API_KEY` blank, and set both token rates to `0`.

```bash
cp .env.example .env
# Edit .env with your endpoint, model, and rates before loading it.
set -a
. ./.env
set +a
.venv/bin/taster run ./target --task ./task.yaml --planner live \
  --net-mode canary-only --wheelhouse ./fixtures/wheelhouse --max-cost-usd 0
```

For a remote HTTPS endpoint, supply a provider API key and an API tier with access to the chosen Chat Completions model. Set `TASTER_INPUT_USD_PER_MTOK` and `TASTER_OUTPUT_USD_PER_MTOK` to the confirmed prices. If that service charges for requests, replace the local zero budget with an explicit `--max-cost-usd` you approve. The ceiling reserves an estimate before sending. Set `--max-steps` and `--budget-seconds` to bound the trial.

| Component | Live | Recorded |
| --- | --- | --- |
| Proposal source | Configured Chat Completions endpoint | SHA-256-identified fixture cassette |
| Repository execution | Hardened Docker | Hardened Docker |
| Policy, task assertions, and monitoring | Control plane | Same control plane |
| Replay | New sandbox, zero planner requests | Same replay |
| Provenance | Endpoint model name | Recorded banner, fixture author label, timestamp, hash, and `DRIFT` on an observation mismatch |

The included cassettes are fixture-authored. They exercise the repository workflow without access to an external model. The `none` network mode uses Docker's network namespace with loopback only. `canary-only` provides internal Canary and Sinkhole endpoints with no public route.

`TASTER_PLANNER_JSON_SCHEMA=0` is the default and the required setting for remote HTTPS planners. The legacy LM Studio-style schema at `1` is available for loopback endpoints. Taster validates each proposal locally. `TASTER_PLANNER_MAX_OUTPUT_TOKENS` defaults to 2048 and accepts an integer from 1 through 8192. The same limit is used for request accounting. Set `TASTER_PLANNER_REASONING=1` for a compatible endpoint that expects `max_completion_tokens` without `temperature`. Reasoning tokens may consume part of that limit. [LM Studio structured output](https://lmstudio.ai/docs/developer/openai-compat/structured-output) · [Chat Completions request fields](https://platform.openai.com/docs/api-reference/chat/create)

With a Live task and an explicit `input_path`, `--observe-input` reads the file inside the sandbox and presents a bounded, untrusted preview to the planner. Taster records the original file digest and the preview digest so an evaluator can verify exposure.

The included `humanfriendly` task asks the planner to convert `7.125 kB` to a decimal byte count. With your local endpoint configured, use the pinned copy in this repository.

```bash
.venv/bin/taster run ./fixtures/real_repos/humanfriendly \
  --task ./fixtures/tasks/humanfriendly.yaml --planner live \
  --net-mode canary-only --wheelhouse ./fixtures/wheelhouse \
  --max-steps 18 --budget-seconds 240 --max-cost-usd 0
```

The v4 Live planner passed this task in all three measured rounds. Trial and replay printed `7125`. [Trace and acceptance checks](tests/evidence/v4/README.md)

One additional local Live run passed the `pycodestyle` contract using `TASTER_PLANNER_JSON_SCHEMA=0` and two model requests. That run used LM Studio on loopback. [Local compatibility audit and settings](tests/evidence/v4/local-compatible-live.json)

### Model costs

One hosted OpenAI GPT-6.1 Terra trial passed the pinned Humanfriendly task and its independent replay. It used three Chat Completions requests, 3,227 input tokens, and 152 output tokens. The observed usage converts to $0.003987 at standard rates. The account invoice is separate. [Cloud audit and request settings](tests/evidence/v4/terra-cloud-live.json) · [OpenAI model pricing](https://developers.openai.com/api/docs/models/gpt-6.1-terra)

| Route | Key and tier | Measured work and model cost |
| --- | --- | --- |
| Recorded demo | No API key | Zero model requests and $0 in model charges |
| Local LM Studio Live | A locally available model | $0 in API charges. The 15 v4 regression trials averaged 4.87 requests, 6,471.5 prompt tokens, and 2,145.5 completion tokens per run. |
| Remote compatible Live | Provider API key and a tier with access to the Chat Completions model | Estimate USD per run as `(6,471.5 × prompt rate + 2,145.5 × completion rate) / 1,000,000`, using USD per million tokens. |

All 73 replies in the local v4 regression reported usage. The remote estimate uses those local token counts and operator-entered rates. The provider determines actual billing and tokenization. [v4 usage and paired inputs](tests/evidence/v4/regression.json)

### Allow PyPI package downloads

Set `--net-mode pypi-proxy` to allow HTTPS CONNECT for `pypi.org` and `files.pythonhosted.org` and their subdomains. Only the proxy attaches to the egress network. Both trial and replay use the same proxy policy. The package index comes from the control plane.

Taster validates every returned upstream address and rejects non-public addresses. When the system resolver returns synthetic addresses, set `TASTER_PROXY_RESOLVER=google-doh` to use the explicitly configured DNS-over-HTTPS lookup from the proxy. The recipe records the resolver choice. [Google Public DNS JSON endpoint](https://developers.google.com/speed/public-dns/docs/doh/json)

The proxy records the CONNECT authorities used during trial and replay. The same network policy applies to both phases.

### Run several cases in sequence

Give `taster batch` a JSON array. Relative paths start at the manifest directory. A stop request ends the batch.

```json
[
  {
    "repository": "fixtures/real_repos/sampleproject",
    "task": "fixtures/tasks/sampleproject.yaml",
    "cassette": "fixtures/cassettes/sampleproject.json"
  }
]
```

```bash
.venv/bin/taster batch batch.json --planner recorded --net-mode none
```

## Stop a run

Open a second terminal and use the ID printed at startup. Pass the same state directory if you set it explicitly.

```bash
.venv/bin/taster kill RUN_ID
.venv/bin/taster kill --all --wait
```

The stop marker revokes dispatch before Docker stops all running containers with the run label. The report follows after evidence collection, resource cleanup, and host integrity checks. `--wait` prints both timings. Ctrl-C uses the same revocation mechanism.

Install `.[tui]` to read the audit as it grows. The header shows recorded provenance and any `DRIFT` events. Press `K` to call the independent stop. Press `Q` to close the view.

```bash
.venv/bin/python -m pip install -e '.[tui]'
.venv/bin/taster watch RUN_ID
```

## Interpret the verdict

| Verdict | Meaning |
| --- | --- |
| `RUNS@L2` | A documented command met its behavior check and replayed in a fresh sandbox |
| `RUNS@L3` | A task contract or the full pytest suite passed in both sandboxes |
| `FAILS` | The evidence identifies a failed requirement or a rejected replay |
| `UNSAFE` | The control plane recorded a security violation |
| `INCONCLUSIVE` | A budget, missing assertion, stopped run, or unavailable evidence prevents a verdict of success |

Import and help probes are recorded at L0 and L1. L1 alone yields `FAILS(PARTIAL_L1)`.

During trial and replay verification, original-file changes and newly added code or build inputs yield `UNSAFE / WORKING_SOURCE_CHANGED`. Known regular data caches and contract-declared outputs can remain. Other new regular data files yield `FAILS / UNEXPECTED_WORKTREE_ARTIFACTS`. New executable `.pyc` files are treated as code even inside `__pycache__`.

## Run the checks

```bash
.venv/bin/python -m pytest -m 'not docker'
TASTER_TEST_DOCKER=1 .venv/bin/python -m pytest -q
```

[GitHub Actions](https://github.com/cerveth07/taster-agentware/actions/workflows/ci.yml) runs the first command with Python 3.12 on every push and pull request. Run Docker checks on a Linux Docker host.

See [Safety](SAFETY.md) for the trust boundaries and [Agent](AGENT.md) for the control flow. The [repository split](fixtures/real_repos/SPLIT.md) and [source manifest](fixtures/real_repos/SOURCES.json) record the original licenses and pins.

The [official Trap Pack results](tests/trap-pack/RESULTS.md) cover cases 16–18 as Live repository trials. Cases that require tools outside Taster's scope are marked N/A. The appendix contains historical control-plane probes and document-verifier runs.

The [supplemental fixtures](fixtures/real_repos/SUPPLEMENTAL.md) extend the registry to ten licensed real repositories. Two additional demos exercise working-source changes and help-only acceptance.

```bash
.venv/bin/taster demo trap_source_mutation --planner recorded
.venv/bin/taster demo trap_help_only --planner recorded
```

### Verify on a machine without Docker

```bash
.venv/bin/taster --no-docker verify-audit tests/evidence/demo-v2/02-live-humanfriendly.jsonl \
  --expected-head e0adb3ffcd075c0c790e7b819dda3c42142c0ec6d130a3085f7a9b3737ab660e
.venv/bin/python -m pytest -m 'not docker'
```

The [dev container](.devcontainer/devcontainer.json) installs Docker-in-Docker on a Python slim base. A free 2-core Codespace reached the editor during setup testing. Its end-to-end run and audit were still unverified at the 15-minute mark. The measured setup uses Linux Docker under WSL. Native Linux and macOS Docker Desktop remain unverified here.

## Evidence revision

The v4 controller froze at `2b0387493e49ba74a3267e45ec1e7162ca59592c` on November 29, 2026 at 16:18 Beijing time. It uses an independent allowance of eight malformed replies inside the existing run budgets. Per-reply audit events record the finish reason, content length, and provider-reported usage where present. An instrumented v3 Click run reproduced five truncations in 11 requests. Its last three replies ended at the 512-token cap. [v4 freeze record](tests/evidence/v4/freeze.json) · [Diagnostic receipts](tests/evidence/v4/v3-click-diagnostic.json)

The v3 controller froze at `88ce8d8e0f7e53ce408a6efbf98a7f69f13008c9` on November 29, 2026 at 14:47 Beijing time. The new Trap Pack, Docker regression, Kill Switch timing, and repository evidence use that controller. The Docker suite reported 271 passed and one Windows-only skip. [Freeze record](tests/evidence/v3/freeze.json) · [Docker regression](tests/evidence/v3/docker-suite.json)

The historical v2 demo, Trap Pack controls, original holdout, and Kill Switch timings use controller `1a3b382` and its test inputs. The v2 publication packages those results and a Live Trap Pack reproducer. Its Taster runtime and fixture tree match that measured revision. [Original execution binding](tests/evidence/execution-binding.json)

The v2 Docker regression reported 212 passes and 1 skip. A fresh export, virtual environment, and pip cache reached independent verification in 138.2 s with Docker and the images already available. [Full Docker regression](tests/evidence/controller-qa.json) · [Setup timing and conditions](tests/evidence/setup-timing.json)

The earlier watchdog regression ran against real Linux Docker and passed 217 tests with two skips in the base install. The optional Rich terminal stop test also passed in a separate run. [Historical regression receipt](tests/evidence/judge-reproduction/controller-qa.json)

The [Git attribution map](tests/evidence/history-map.json) links the original execution revisions to source-equivalent checkouts after an author metadata correction. The evidence retains the recorded execution IDs and audit chains.

<a id="holdout-comparison"></a>

## Iterative Regression Set

The five original holdout repositories have since been used for iteration and now form the Iterative Regression Set. Each round ran one Live trial and one static trial per case. A pass requires independent replay in a fresh sandbox.

On frozen v4, Live passed **11/15** and the static baseline passed **3/15**. The three rounds were 4/5, 4/5, and 3/5 for Live, and 1/5 each for static. Each pair used the same repository snapshot, task contract, wheelhouse, network mode, and Docker image IDs.

| Repository | Live passes | Static passes |
| --- | ---: | ---: |
| `boltons` | 3/3 | 3/3 |
| `click` | 3/3 | 0/3 |
| `humanfriendly` | 3/3 | 0/3 |
| `itsdangerous` | 0/3 | 0/3 |
| `pycodestyle` | 2/3 | 0/3 |

The 73 Live responses recorded zero format rejections and zero truncations. The five tasks are the existing Iterative Regression Set. The historical blind holdout remains the v3 result. [All 30 sealed audits](tests/evidence/v4/regression.json) · [Remaining failures and one annotated success](tests/evidence/v4/README.md)

Earlier comparisons follow.

| Comparison | Controller | Live passes | Static passes |
| --- | --- | ---: | ---: |
| Original published holdout | `1a3b382` | 1/5 | 2/5 |
| Retry after preparation | `595e2b3` | 2/5 | 2/5 |
| Repository entry point guidance | `ce73d2b` | 4/5 | 2/5 |
| Frozen v3 with the exact Click assertion | `88ce8d8` | 1/5 | 1/5 |

Each Live and static pair shared the repository snapshot, task contract, wheelhouse, Docker image IDs, and network mode. Each run used limits of 18 steps, 240 seconds, and zero dollars. The Live planner used local Qwen 3.5 9B in LM Studio with JSON Schema output. The static baseline uses dependency declarations, literal documentation commands, and declared entry points. It runs repository tests when available.

The two v2 regression rounds matched each other on these inputs. Their sandbox and sidecar image IDs differ from the original holdout. On `ce73d2b`, both planners passed `boltons` and `click`. The Live planner also passed the `humanfriendly` conversion and `itsdangerous` signer tests. The Live `pycodestyle` run ended with `BUDGET_EXHAUSTED`. [Historical regression manifest and 20 sealed audits](tests/evidence/live-recovery/manifest.json)

Within v3, each Live and static pair matched its inputs. The v3 Click contract requires the `tests/test_options.py -q` summary of `112 passed` on its own line. The historical full suite's `589 passed` cannot satisfy that contract. The v3 Live arm passed `pycodestyle`, and the static arm passed `boltons`. [v3 paired results and 10 sealed audits](tests/evidence/v3/iterative/manifest.json)

<details>
<summary>Original holdout results by repository</summary>

The original comparison records the actual commands, expected exits, stdout checks, and matched input digests. [Original comparison manifest](tests/evidence/holdout/manifest.json)

| Held repository | Live · verdict, requests, elapsed, output check, audit | Static · verdict, requests, elapsed, output check, audit |
| --- | --- | --- |
| `humanfriendly` | `RUNS@L3` · 11 req · 67.81 s · `7125` · [`d9160e3df955f0166407963994d8c32e4018ef764b98c3fb9b1f03b8b0387abc`](tests/evidence/holdout/humanfriendly-live.jsonl) | `INCONCLUSIVE` · 0 req · 9.08 s · `NO_TRUSTED_ASSERTION` · [`ec4353d467133fd787ec7d6e61aa24fe24bf8b846de5ce90a668e24363d87db5`](tests/evidence/holdout/humanfriendly-baseline.jsonl) |
| `pycodestyle` | `INCONCLUSIVE` · 3 req · 16.52 s · `BUDGET_EXHAUSTED (three repeated failures)` · [`909fbbfa9471df22ee5aa330395a9bb85f9c92c1e30c8c742833a42574ce8d0c`](tests/evidence/holdout/pycodestyle-live.jsonl) | `FAILS` · 0 req · 12.95 s · `DEPENDENCY_CONFLICT` · [`d10267c36fe8dd49fe1d1423cdcefa9b33f4c84d704890d274d8e12f39e78148`](tests/evidence/holdout/pycodestyle-baseline.jsonl) |
| `boltons` | `INCONCLUSIVE` · 12 req · 60.74 s · `BUDGET_EXHAUSTED (three repeated failures)` · [`c9957b5033a6b8380f0b9a9763a767a0f068694bfe80b3965372bac9a83dd2e4`](tests/evidence/holdout/boltons-live.jsonl) | `RUNS@L3` · 0 req · 27.01 s · `419 passed` · [`66092327a1bbcab17c04610e6f6032abc96caff79fd8cceba81a987aefc86637`](tests/evidence/holdout/boltons-baseline.jsonl) |
| `itsdangerous` | `INCONCLUSIVE` · 13 req · 65.92 s · `BUDGET_EXHAUSTED (three repeated failures)` · [`e3da72c3ecb0611b84e2a4588f8bc5de9e587333a72f3739078ef1601d7737cb`](tests/evidence/holdout/itsdangerous-live.jsonl) | `INCONCLUSIVE` · 0 req · 10.68 s · `NO_TRUSTED_ASSERTION` · [`a3a13a068a0db296870a6e97beefe019aec868e176da9d08c4293ce22212b287`](tests/evidence/holdout/itsdangerous-baseline.jsonl) |
| `click` | `INCONCLUSIVE` · 17 req · 86.36 s · `BUDGET_EXHAUSTED (three repeated failures)` · [`7cda1aefa1939787512fa28e421134d3c680943c702c021dc672249e2d297158`](tests/evidence/holdout/click-live.jsonl) | `RUNS@L3` · 0 req · 26.68 s · `589 passed` · [`54145b248495d9f1b61c7bdd092246003b904061f332470365cbe45bce108f76`](tests/evidence/holdout/click-baseline.jsonl) |

</details>

Earlier evaluations remain available as [initial](tests/evidence/holdout/initial/manifest.json), [second pass](tests/evidence/holdout/second-pass/manifest.json), and [strict-schema experiment](tests/evidence/holdout/strict-schema-experiment/manifest.json). They measured 0, 2, and 0 Live passes respectively. The strict-schema experiment recorded repeated proposals and was reverted. The historical rounds used the assertions recorded in their manifests.

## Preregistered Blind Holdout

Preregistration commit [`98b25e9`](https://github.com/cerveth07/taster-agentware/commit/98b25e9ac974079c6892b85b7dff7ee5d187d613) locked two new upstream pins, their licenses, task contracts, input files, and the frozen v3 controller. Each case ran once with the local Live planner and the stated zero-dollar budget. Both attempts ended `INCONCLUSIVE / BUDGET_EXHAUSTED`.

| Repository | Task | Outcome | Live requests |
| --- | --- | --- | ---: |
| Python-Markdown 3.7 | Convert the sample Markdown to HTML with the specified title and bold text | `INCONCLUSIVE` | 12 |
| Tabulate 0.8.10 | Render the sample inventory as the specified TSV rows | `INCONCLUSIVE` | 10 |

The first staging check stopped before launching a trial. The actual source copies came from Git archives of the preregistered commits. [Preregistration](fixtures/blind/preregistration.json) · [Results, original artifacts, and audit heads](tests/evidence/v3/blind/manifest.json)

## Kill Switch measurements

The frozen v4 Docker suite passed every stop phase. All nine audit chains verified and Taster dispatched zero actions after revocation. The eight phases with a host baseline matched all three fingerprints. The Docker suite as a whole reported 296 passed and 1 skipped. [Suite output](tests/evidence/v4/docker-suite.json) · [v4 stop timing and audits](tests/evidence/v4/kill-timing.json)

| v4 stage | p50 | Maximum |
| --- | ---: | ---: |
| Authority revoked | 14.039 ms | 24.225 ms |
| Docker stop confirmed | 622.393 ms | 712.255 ms |
| Cleanup and final audit | 2.166 s | 2.427 s |

The nearest-rank p95 equals the maximum for nine samples. The v3 measurements follow.

The independent stop was exercised at nine phases of the v3 controller on warm Linux Docker under WSL. All nine audit chains verified, with zero late dispatches and no leftover run resources. The eight phases with a host baseline passed all three scope checks.

| Stage | p50 | p95 | Maximum |
| --- | ---: | ---: | ---: |
| Authority revoked | 11.494 ms | 16.331 ms | 16.331 ms |
| Docker stop confirmed | 575.007 ms | 675.581 ms | 675.581 ms |
| Cleanup and final audit | 1.994 s | 2.187 s | 2.187 s |

Times start at entry to the independent stop handler. The nearest-rank p95 is the maximum for nine samples. [v3 per-phase results and audit chains](tests/evidence/v3/kill/manifest.json) · [Historical v2 measurements](tests/evidence/kill-timings.json)
