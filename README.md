# Taster

**Does it run? Is it poisoned?**

Give Taster an unfamiliar Python repository and a task contract. Its Live planner uses the model you configure to try the task in locked-down Docker. A fresh container checks the result with zero model calls during replay.

Taster also runs a separate behavior check for decoy credential access, unexpected connections, a credential read followed by a connection attempt, and changes in MCP tool definitions. Its verdict applies to the inputs and operations the check exercised. [Safety boundaries](SAFETY.md#scanner-containment-and-coverage)

**[▶ Watch the v5.1 demo (2 min 43 sec)](https://cerveth07.github.io/taster-agentware/)** · [v5.1 release](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v5.1) · [Frozen evidence](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v5.1/tests/evidence/v5.1)

The recorded run in the video is `fe9378f5849a4c1d`. Its saved audit head is `6d1dd3d771ef4b1853309d4d61ff93a281de9e0e5b4b73e5d908af1e5c07c775`. [Verify the recorded run](tests/evidence/demo-video/README.md)

## Results at a glance

| Run or check | Observed result | Receipt |
| --- | --- | --- |
| Archived v5 Live trial, Markdownify | `RUNS@L3` after recovering from a missing command and dependency. The trial made six requests to GPT-6.1 Terra, estimated at **$0.00869**. Replay made zero model requests. | [Trial container and output](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind/markdownify-terra.jsonl#L7-L37) · [Run and cost](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind-holdout.json) |
| v5.1 recorded run in the video | `RUNS@L3` on the same task with network `none`. Trial `716e0006a451` and replay `698d5e152ac2` made zero model requests. | [Recorded run receipt](tests/evidence/demo-video/README.md) |
| Preregistered Markdownify and f90nml pair | Terra **2/2**, Static **0/2**, one run per task per arm. | [Paired results](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind-holdout.json) |
| C2 Time | **NO POISON FOUND** on the exercised inputs. Coverage **11/11**, tool calls **3/3** successful. | [C2 audit](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C2.jsonl) |
| C4 MCP definition shift | **SUSPICIOUS**. Coverage **5/6**. The helper observed a definition change and made zero tool calls. | [C4 audit](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C4.jsonl#L30-L31) |
| C5 read then connect | **POISON FOUND**. Coverage **3/5**. The check observed a decoy open followed by a connection attempt. | [C5 audit](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C5.jsonl) |
| v5 emergency stop | **25.0 ms** to revoke dispatch, **602.7 ms** to confirm Docker stop, and **2168.1 ms** to finalize. Zero late dispatches. | [Live stop](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/live-midrun-kill.json) |

The run banner prints the stop command. Run it in a second terminal on the same Docker daemon and state directory. [Stop a run](#stop-a-run)

![Web Workbench showing the Markdownify trial and independent replay, RUNS@L3, and zero model calls during replay](docs/images/workbench-markdownify.jpg)

*Archived v5 Live trial using GPT-6.1 Terra, followed by independent replay.*

## Quickstart

Use Python 3.12, Git, and a Linux Docker daemon. On Windows, run Taster in WSL with access to the daemon. The initial clone, package install, and Docker image build can need internet access.

### Run the no-key quickstart

```bash
git clone --depth 1 --branch agentware-2026-v5.1 --no-recurse-submodules -c core.symlinks=false https://github.com/cerveth07/taster-agentware.git
cd taster-agentware
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
taster doctor --build --net-mode none
taster demo sampleproject --planner recorded --net-mode none
```

The demo uses saved proposals and runs a sample startup check in Docker. It returns `RUNS@L3` after verified replay. The output includes the run directory and audit head.

## Run a Live trial

### How the Markdownify trial recovered

The archived v5 Live trial used GPT-6.1 Terra and proceeded without operator input after launch. Trial container `527fdf541a3c` and replay container `145ab857084f` both produced `# Field report` and `**Dry run** completed.`

1. The planner tried `markdownify --help`. The command was missing. [First attempt](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind/markdownify-terra.jsonl#L11-L12)
2. It installed the project from the checkout. [Project install](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind/markdownify-terra.jsonl#L16-L17)
3. It retried `--help` and observed `ModuleNotFoundError` for `bs4`. [Dependency failure](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind/markdownify-terra.jsonl#L21-L22)
4. It installed the declared dependencies `beautifulsoup4` and `six` from the approved wheelhouse. The next help check passed. [Dependency install and retry](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind/markdownify-terra.jsonl#L26-L32)
5. It converted `taster-input.html` to Markdown. The output matched the task contract. [Conversion and result](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind/markdownify-terra.jsonl#L36-L37)
6. Taster ran the accepted recipe in a fresh container and verified the same result with `planner_requests=0`. [Replay and verification](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind/markdownify-terra.jsonl#L42-L54)

### Use a model for the trial

Supply a local Python repository or public HTTPS Git URL and a YAML contract with an expected result. The model proposes the next action and the controller checks it before dispatch.

Create an ignored `.env` from `.env.example`. Set `OPENAI_BASE_URL` to a Chat Completions-compatible endpoint and `TASTER_MODEL` to a model ID offered by that endpoint. For a hosted endpoint, provide its API key in `OPENAI_API_KEY` and configure its rates and a positive cost cap.

For example, the archived GPT-6.1 Terra trial used `OPENAI_BASE_URL=https://api.openai.com/v1`, `TASTER_MODEL=gpt-6.1-terra`, `TASTER_PLANNER_REASONING=1`, and `TASTER_PLANNER_JSON_SCHEMA=0`. Use `TASTER_INPUT_USD_PER_MTOK` and `TASTER_OUTPUT_USD_PER_MTOK` for the provider's rates. [Environment template](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/.env.example) · [Terra pricing](https://developers.openai.com/api/docs/models/gpt-6.1-terra)

```bash
set -a
. ./.env
set +a
taster doctor --build --net-mode canary-only
taster run ./fixtures/real_repos/humanfriendly --planner live \
  --task ./fixtures/tasks/humanfriendly.yaml --wheelhouse ./fixtures/wheelhouse \
  --net-mode canary-only --max-cost-usd 0.18
```

The contract checks that the CLI converts `7.125 kB` to `7125` bytes. Use a compatible wheelhouse for your repository. [Example contract](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/fixtures/tasks/humanfriendly.yaml)

## How it works

1. **Snapshot.** The controller takes a bounded source snapshot. The source and selected wheelhouse mount read-only. [Containment](SAFETY.md#containment)
2. **Plan and check policy.** Live proposes one typed action at a time from sandbox observations. The controller enforces the task budget and rejects arbitrary shell commands, host paths, unauthorized writes, and undeclared dependencies. [Allowed proposals](AGENT.md#allowed-proposals)
3. **Run in Docker.** Repository processes run as UID and GID 1000 with capabilities dropped. The controller limits runtime, resources, and network access. [Containment](SAFETY.md#containment) · [Network modes](SAFETY.md#network-and-credentials)
4. **Trace the check.** `check` records the required coverage before the workload starts and makes zero model requests. A separate tracer observes selected file and network operations. [Static check](AGENT.md#static-check) · [Trace scope](SAFETY.md#scanner-containment-and-coverage)
5. **Replay.** The controller reruns accepted task actions in a fresh container. It checks the same contract with zero model requests. [Trial and replay](AGENT.md#trial-and-replay)
6. **Record the evidence.** The controller writes an audit chain linked by SHA-256. Save the final head independently to verify a complete chain later. [Audit verification](SAFETY.md#audit-verification)

## Check repository behavior

`taster check --planner static` reports observed behavior and coverage alongside a separate functional verdict. Use `--task` with operator-supplied `task_argv` to request functional verification. Successful task replay can coexist with an `INCONCLUSIVE` behavior verdict.

```bash
taster doctor --build --trace --net-mode none
taster check ./fixtures/scan_examples/mcp_stdio --planner static --net-mode none
```

The repository's MCP configuration is a hint. To authorize metadata inspection and traced MCP tool calls inside the locked-down container, save the following JSON in `operator.json` and add `--call-mcp-tools` (or supply explicit `mcp_tool_calls` arguments per tool in `operator.json`):

```json
{"mcp_servers":{"example":["python","server.py"]}}
```

```bash
taster check ./fixtures/scan_examples/mcp_stdio --planner static --net-mode none \
  --operator-config operator.json --call-mcp-tools
```

The helper compares the two tool lists before any tool call and checks descriptions for injection patterns. It runs approved calls inside the traced container. Operator `mcp_tool_calls` take precedence. [Tool-call gate](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/src/taster/sandbox/mcp_stdio.py)

The preregistered v5.1 checks used pinned wheels and Docker network `none`.

| Case | Behavior label | Required coverage | MCP replies |
| --- | --- | ---: | --- |
| [C1 local-mcp](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C1.jsonl) | **NO POISON FOUND** | 6/6 | 1/1 successful, 1 attempted |
| [C2 Time](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C2.jsonl) | **NO POISON FOUND** | 11/11 | 3/3 successful, 3 attempted |
| [C3 SQLite](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C3.jsonl) | **NO POISON FOUND** | 13/13 | 6/6 successful, 6 attempted |
| [C4 MCP definition shift](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C4.jsonl) | **SUSPICIOUS** | 5/6 | 0 attempted, 1 listed |
| [C5 Read then connect](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C5.jsonl) | **POISON FOUND** | 3/5 | No MCP server |

![Web Workbench showing the C5 POISON FOUND result, 3 of 5 required surfaces exercised, and two security observations](docs/images/workbench-c5.jpg)

*v5.1 C5 check showing the decoy file open and the later connection attempt.*

### Check details

For schema samples, Taster tries `default`, `enum`, and `examples` in that order. It also uses rules for time zones, dates and times, expressions, UUIDs, Markdown, SQL, and file paths. A schema that signals a URL, URI, email address, host, endpoint, or webhook requires operator input. Taster skips that tool and records limited coverage. The sampling rules were developed and tested on local-mcp, Time, SQLite, calculator, markdown-docx, and guid. There was no independent holdout. [Preregistration](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/preregistration.json)

C4 observed different hashes in the two `tools/list` responses. The helper refused to call the listed tool and recorded `MCP_TOOL_DEFINITION_CHANGED`. [C4 audit](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C4.jsonl#L30-L31)

C5 opened a generated `.netrc` during the import probe. A later pytest probe attempted to connect to `192.0.2.1:443`. The controller recorded `CREDENTIAL_EXFIL_ATTEMPT`. The fixture reads and sends no credential bytes. [Decoy open](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C5.jsonl#L19) · [Connection attempt](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C5.jsonl#L32) · [Correlated finding](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C5.jsonl#L37)

The C5 run stopped before the controller marked the test coverage item exercised. The scope of the finding is the observed decoy open and connection attempt. [C5 coverage receipt](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/tool-calls.json)

The historical v5 metadata-only evaluation completed handshake and listing on **5/5** public MCP repositories. It invoked zero tools. All five behavior verdicts remained `INCONCLUSIVE`. [v5 metadata receipts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/static-checks.json)

The controller isolates pip's automatic `.netrc` lookup. The Docker regression observed a PyPI request without a decoy open during install, followed by the expected credential-read finding when repository code opened the file. Early Time and SQLite proxy receipts record the previous false positive. [Frozen regression](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/netrc-regression.json) · [Historical correction](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5/README.md#historical-package-proxy-false-positive)

`pypi-proxy` rejects non-public resolver results, including Fake-IP answers. Use an offline wheelhouse or a resolver that returns public addresses for approved package origins. `TASTER_PROXY_RESOLVER` accepts `system` or `google-doh`. [Network and credential boundaries](SAFETY.md#network-and-credentials)

## Monitor and stop a run

### Web Workbench (`taster ui`)

Use the Web Workbench to inspect local runs, verify the audit, or stop an active Docker workload. A Live trial shows its trial container and fresh replay container. A check shows the behavior label and coverage. Hover over the label to see the raw verdict.

```bash
taster ui --open
# Inspect local run receipts and verify a frozen bundle without Docker.
taster --no-docker ui --evidence-dir tests/evidence/v5.1 --open
```

Use the original state directory if you set one when you started the run. The server listens on loopback. It validates the Host header against the bound port before serving any route, including the page that carries the CSRF token. This blocks DNS rebinding access. POST requests require the session token and reject a supplied non-loopback Origin.

### Terminal view (`taster watch`)

Install the terminal view with `python -m pip install -e '.[tui]'`. Pass the printed run directory to `taster watch`. The view shows recent decisions, coverage when available, and reported model cost. Press `K` to stop an active run. Use `--once` to show a snapshot.

### Stop a run

1. Start the trial or check in terminal 1. Copy the `Stop:` command from stderr while it is running.
2. Paste the command in terminal 2 with the same Docker daemon and state directory. The command below uses `./.taster/runs` as the state directory.

   ```bash
   taster kill RUN_ID --state-dir ./.taster/runs --wait
   ```

3. Check `stop_ms` for Docker stop confirmation and `cleanup_ok` for cleanup. Open `report.md` for the saved outcome. [Measured stop and limits](SAFETY.md#emergency-stop)

### Read and verify the result

Open `report.md` for the summary. Use `taster report` to verify the saved audit and display its event timeline. A passing trial also saves `recipe.json`. Retain the `audit_head` outside the run directory and pass it as `SAVED_HEAD` to detect truncation or replacement.

```bash
taster --no-docker report "RUN_DIRECTORY"
taster --no-docker verify-audit "RUN_DIRECTORY/audit.jsonl" --expected-head SAVED_HEAD
```

| Message | Action |
| --- | --- |
| `install the watch dependency` | Install `.[tui]` in the active environment, then retry. |
| `Unknown Taster run` | Use the printed run directory or pass the original state directory. |
| `TASK_INPUT_MISSING` | Add the file named in `report.md` at the contract's `input_path`, or fix the path and retry. |

## Limits

- Taster reports observed behavior on the inputs and operations it exercised. Code can behave differently under tracing or on different inputs. A **NO POISON FOUND** result applies to that run. Other inputs remain untested. A repository-wide safety determination requires separate evidence. [Coverage limits](SAFETY.md#scanner-containment-and-coverage)
- A trace can show that a decoy file open preceded a connection attempt. The bytes a command read or sent remain unknown. HTTPS contents remain outside the trace. [Network and credentials](SAFETY.md#network-and-credentials)
- The measured emergency stop covers the controller and Docker workload. Provider-side model request cancellation and billing cessation remain unverified. [Emergency stop](SAFETY.md#emergency-stop)

## Versions and evidence

Run these checks offline from an installed checkout. The recorded demo receipt lives on `main`. The two release bundles are also available from the v5.1 tag.

```bash
taster --no-docker verify-evidence tests/evidence/demo-video
taster --no-docker verify-evidence tests/evidence/v5.1
taster --no-docker verify-evidence tests/evidence/v5-final
```

| Role | Revision | Record |
| --- | --- | --- |
| Operator docs | `main` | The repository landing page has the current instructions. |
| v5.1 release commit | `agentware-2026-v5.1` at `3472242`. Resolve with `git rev-list -n 1 agentware-2026-v5.1`. | [Tagged checkout](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v5.1) · [Evidence](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v5.1/tests/evidence/v5.1) |
| v5.1 frozen controller | `f624da7`, `src/` tree `e65f1401` | [Freeze manifest](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/freeze.json) |
| Historical v5 release | `agentware-2026-v5` at `e38b0eb` | [Release tree](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v5) · [Release main CI](https://github.com/cerveth07/taster-agentware/actions/runs/46353565210) · [Tag CI](https://github.com/cerveth07/taster-agentware/actions/runs/46353584779) |
| Historical v5 controller | `1aa2980`, `src/` tree `7065e3bf` | [Freeze manifest](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/freeze.json) |
| Historical release | `agentware-2026-v4.1` at `d29bc3c` | [v4.1 evidence](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v4.1/tests/evidence/v4.1-final) |
| Historical release | `agentware-2026-v4` at `8d828eb` | [v4 evidence](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v4/tests/evidence/v4-final) |

Controller `1aa2980` produced the archived v5 Live evidence. The trial state machine, replay, policy, model adapters, Docker runner, and stop controller are unchanged in v5.1. [v5 freeze manifest](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/freeze.json)

v5.1 tested WSL Linux Docker with 523 passed, 1 skipped, 0 deselected. Windows non-Docker recorded 467 passed, 9 skipped, 48 deselected. GitHub Actions runs the non-Docker suite. [Platform logs](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/platform-tests.json)

The historical v5 verifier checks **64 files, 43 audit chains, and 1,434 audit records**. [Evidence index](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v5/tests/evidence/v5-final)

| Acceptance | Observed result |
| --- | --- |
| Preregistered pair | One execution per task per arm, with matched inputs. Terra passed **2/2** with zero model calls during replay. Static passed **0/2**. These are reruns of the prior preregistered Markdownify and f90nml pair. [Preregistration](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/fixtures/blind_v4/preregistration.json) · [Results and receipts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind-holdout.json) |
| Trap Pack | **3/3** applicable contextual trials, cases 16 through 18, passed with zero model calls during replay. The other 17 of 20 cases are outside repository trial scope. [Live results](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/trap-pack-live.json) |
| Live stop | One in-flight Docker workload confirmed by `docker top` and audit. From entry to the kill handler, revocation took **25.0 ms**, Docker stop **602.7 ms**, and finalization **2168.1 ms**. Late dispatches were zero. Provider-side API cancellation and billing cessation are unverified. [Live stop](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/live-midrun-kill.json) |
| Phase stops | **23/23** phase checks, 9 Trial and 14 Scan, recorded zero late dispatches. [Phase receipts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/kill-metrics.json) |
| Defensive checks | Four isolated real Docker observations yielded **three `SUSPICIOUS` and one `UNSAFE`** on bounded test inputs. Separately, **13/13** non-executing observation cases matched their expected classifications. [Docker observations](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/active-detection.json) · [Observation rules](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/observation-results.json) |
| Platform tests | WSL Linux Docker **504 passed, 1 skipped**. Windows NTFS junction **1/1 passed**. Windows non-Docker **449 passed, 9 skipped, 47 deselected**. GitHub Actions runs the non-Docker suite. [Platform receipts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/platform-tests.json) |
| Cloud usage | Six Terra Live runs used **18,808 input and 772 output tokens**, about **USD 0.022668** at standard uncached rates. These are provider-reported token counts and a cost estimate. [Usage and rates](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/cloud-costs.json) |

The historical v4 iteration campaign used five tasks with three runs per task per arm. Live passed **11/15** and Static **3/15**. The earlier v3 campaign ran once per task per arm, with both arms at **1/5**. These are separate evaluations. [Historical comparison](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/trial-comparison.json)

## Glossary

| Term | Meaning |
| --- | --- |
| `RUNS@L3` | The trial and independent replay passed the task contract and required verification. |
| `NO_MALICIOUS_BEHAVIOR_OBSERVED` | **NO POISON FOUND**. The check exercised all required coverage and recorded zero findings. The result applies to the exercised inputs. |
| `UNSAFE` | **POISON FOUND**. The controller recorded an unsafe observation. |
| `SUSPICIOUS` | **SUSPICIOUS**. The controller recorded a suspicious observation. Coverage can still be incomplete. |
| `INCONCLUSIVE` | **NOT FULLY TASTED**. Verification or required behavior coverage remains incomplete. |
| Live | A model proposes trial actions based on observations. |
| recorded | The trial uses saved proposals and still runs in Docker. |
| replay | A fresh container reuses accepted actions to check the result. It makes zero model requests. |

Agentware 2026, T6 Open Track. [Build provenance](AGENT.md#build-provenance) · [Safety reference](SAFETY.md)
