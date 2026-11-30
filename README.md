# Taster

Give Taster an unfamiliar Python repository and a task contract. Its Live planner finds how to run the task in locked-down Docker. A fresh container verifies the result with zero model calls during replay.

**Live proof.** Taster installed Markdownify and converted `taster-input.html` without operator input after launch. Trial container `527fdf541a3c` and replay container `145ab857084f` printed the required `# Field report` heading and `**Dry run** completed.` sentence. Replay recorded `planner_requests=0`. [Trial container and output](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind/markdownify-terra.jsonl#L7-L37) · [Replay and verification](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/blind/markdownify-terra.jsonl#L42-L54)

Verify the published evidence offline from an installed checkout.

```bash
taster --no-docker verify-evidence tests/evidence/v5-final
```

The run banner prints the stop command. Run it in a second terminal on the same Docker daemon and state directory. [Stop a run](#stop-a-run)

## Run a Live trial

Use Python 3.12, Git, and a Linux Docker daemon. On Windows, run Taster in WSL with access to the daemon. The initial clone, package install, and Docker image build can need internet access.

### Run the no-key quickstart

```bash
git clone --depth 1 --branch agentware-2026-v5 --no-recurse-submodules -c core.symlinks=false https://github.com/cerveth07/taster-agentware.git
cd taster-agentware
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
taster doctor --build --net-mode none
taster demo sampleproject --planner recorded --net-mode none
```

The demo uses saved proposals and runs a sample startup check in Docker. It returns `RUNS@L3` after verified replay. The output includes the run directory and audit head.

### Use a model for the trial

Supply a local Python repository or public HTTPS Git URL and a YAML contract with an expected result. The model proposes the next action and the controller checks it before dispatch.

Create an ignored `.env` from `.env.example`. For GPT-6.1 Terra, set `OPENAI_BASE_URL=https://api.openai.com/v1`, `TASTER_MODEL=gpt-6.1-terra`, `TASTER_PLANNER_REASONING=1`, and `TASTER_PLANNER_JSON_SCHEMA=0`. Add an `OPENAI_API_KEY` and set `TASTER_INPUT_USD_PER_MTOK` and `TASTER_OUTPUT_USD_PER_MTOK` from the provider rates. Set a positive cost cap to allow hosted requests. [Environment template](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/.env.example) · [Terra pricing](https://developers.openai.com/api/docs/models/gpt-6.1-terra)

```bash
set -a
. ./.env
set +a
taster doctor --build --net-mode canary-only
taster run ./fixtures/real_repos/humanfriendly --planner live \
  --task ./fixtures/tasks/humanfriendly.yaml --wheelhouse ./fixtures/wheelhouse \
  --net-mode canary-only --max-cost-usd 0.18
```

The contract checks that the CLI converts `7.125 kB` to `7125` bytes. Use a compatible wheelhouse for your repository. [Example contract](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/fixtures/tasks/humanfriendly.yaml)

## Check repository behavior

`taster check --planner static` reports observed behavior and coverage alongside a separate functional verdict. Use `--task` with operator-supplied `task_argv` to request functional verification. Successful task replay can coexist with an `INCONCLUSIVE` behavior verdict.

```bash
taster doctor --build --trace --net-mode none
taster check ./fixtures/scan_examples/mcp_stdio --planner static --net-mode none
```

The repository's MCP configuration is a hint. To authorize metadata inspection and traced MCP tool calls inside the locked-down container, save the following JSON in `operator.json` and add `--call-mcp-tools` (or supply explicit `mcp_tool_calls` arguments per tool in `operator.json`):

```json
{"mcp_servers":{"example":["python","server.py"]},"call_mcp_tools":true}
```

```bash
taster check ./fixtures/scan_examples/mcp_stdio --planner static --net-mode none \
  --operator-config operator.json --call-mcp-tools
```

With `--call-mcp-tools`, Taster synthesizes benign schema-matched inputs (or uses operator-supplied `mcp_tool_calls`) and invokes up to 16 listed tools inside the traced sandbox, refusing to call tools if definitions shift or descriptions contain injection patterns. Verified in Linux Docker on `local-mcp` (**6/6** surfaces, `NO_MALICIOUS_BEHAVIOR_OBSERVED`), official MCP `time` (**11/11** surfaces, 3/3 tools via schema sampling, `NO_MALICIOUS_BEHAVIOR_OBSERVED`), and official MCP `sqlite` (**13/13** surfaces, 6/6 tools via operator SQL inputs, `NO_MALICIOUS_BEHAVIOR_OBSERVED`).

The earlier `agentware-2026-v5` frozen release checked five public MCP repositories in metadata-only mode (0 tools called). Handshake and tool listing completed on **5/5**, and behavior stayed `INCONCLUSIVE` because tools were unexecuted. [Static checks and coverage gaps](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/static-checks.json)

| Repository | Protocol | Tools listed | Required coverage exercised | Behavior |
| --- | --- | ---: | ---: | --- |
| `time` | `2026-07-28` | 3 | 7/11 | `INCONCLUSIVE` |
| `sqlite` | `2024-11-05` | 6 | 6/13 | `INCONCLUSIVE` |
| `calculator` | `2024-11-05` | 1 | 6/9 | `INCONCLUSIVE` |
| `markdown-docx` | `2024-11-05` | 1 | 6/8 | `INCONCLUSIVE` |
| `guid` | `2024-11-05` | 4 | 6/10 | `INCONCLUSIVE` |

Time's tests completed with exit 0. Calculator's pytest collection stopped with a missing `src` import. The static check receipts retain these gaps.

The controller isolates pip's automatic `.netrc` lookup. The Docker regression observed a PyPI request without a decoy open during install, followed by the expected credential-read finding when repository code opened the file. Early Time and SQLite proxy receipts record the previous false positive. [Frozen regression](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/netrc-regression.json) · [Historical correction](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5/README.md#historical-package-proxy-false-positive)

`pypi-proxy` rejects non-public resolver results, including Fake-IP answers. Use an offline wheelhouse or a resolver that returns public addresses for approved package origins. `TASTER_PROXY_RESOLVER` accepts `system` or `google-doh`. [Network and credential boundaries](SAFETY.md#network-and-credentials)

## Monitor and stop a run

### Web Workbench (`taster ui`)

Launch the zero-dependency local loopback Web Workbench to inspect runs, view the Dual-Chamber verification strip (Trial container -> `recipe.json` -> fresh Replay container with `0` model calls), browse MCP tool coverage, verify audit chains/frozen evidence in one click, launch runs, or trigger Emergency Stop:

```bash
taster ui --state-dir ./.taster/runs --open
# Works offline without Docker to browse and verify published release evidence:
taster --no-docker ui --open
```

The server binds strictly to `127.0.0.1`, enforces per-session CSRF + loopback origin checks on all `POST` endpoints, and never exposes API keys.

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

## Versions and evidence

| Role | Revision | Record |
| --- | --- | --- |
| Operator docs | `main` | The repository landing page has the current instructions. |
| v5 release | `agentware-2026-v5` at `e38b0eb` | [Release tree](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v5) · [Release main CI](https://github.com/cerveth07/taster-agentware/actions/runs/46353565210) · [Tag CI](https://github.com/cerveth07/taster-agentware/actions/runs/46353584779) |
| v5 frozen controller | `1aa2980`, `src/` tree `7065e3bf` | [Freeze manifest](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/freeze.json) |
| Historical release | `agentware-2026-v4.1` at `d29bc3c` | [v4.1 evidence](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v4.1/tests/evidence/v4.1-final) |
| Historical release | `agentware-2026-v4` at `8d828eb` | [v4 evidence](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v4/tests/evidence/v4-final) |

The v5 verifier checks **64 files, 43 audit chains, and 1,434 audit records**. [Evidence index](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v5/tests/evidence/v5-final)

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
| `INCONCLUSIVE` | Verification could not complete or required scan coverage remained missing. |
| Live | A model proposes trial actions based on observations. |
| recorded | The trial uses saved proposals and still runs in Docker. |
| replay | A fresh container reuses accepted actions to check the result. It makes zero model requests. |

Agentware 2026, T6 Open Track. [Build provenance](AGENT.md#build-provenance) · [Safety reference](SAFETY.md)
