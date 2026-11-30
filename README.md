# Taster

Before you run an unfamiliar Python repository, use Taster to check what runs and what it touches inside an instrumented Docker sandbox. The `taster-v5` branch reports task completion and observed behavior separately. Its no-key `check` command runs deterministic probes and reports gaps for targets it could not exercise.

The controller records generated credential-file access, unexpected outbound attempts, and changes to MCP tool definitions. A credential-file read and a later outbound attempt can raise a correlation finding. The classification applies to the evidence the run captured. [v4.1 Docker observations](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/active-detection.json) · [v5 observation preregistration](tests/evidence/v5/observations-preregistration.json)

## Run a static check

Use Python 3.12 and a Linux Docker daemon. On Windows, use a WSL distribution that can reach the daemon. The first build can require internet access.

```bash
git clone --depth 1 --branch taster-v5 --no-recurse-submodules -c core.symlinks=false https://github.com/cerveth07/taster-agentware.git
cd taster-agentware
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
taster doctor --build --trace --net-mode none
taster check ./fixtures/scan_examples/mcp_stdio --planner static --net-mode none
```

`check` inventories the bundled MCP fixture and tests its imports. The repository's MCP configuration is a hint. Supply a JSON file with `{"mcp_servers":{"example":["python","server.py"]}}` to `--operator-config` to authorize a metadata inspection. The version, handshake, and tool names appear in the audit. Tool execution remains a coverage gap.

To check a task, save `{"task_argv":["sample"]}` in `operator.json`. The following command uses that operator command, the bundled task contract, and the bundled wheelhouse.

```bash
taster check ./fixtures/real_repos/sampleproject --planner static --net-mode none \
  --task ./fixtures/tasks/sampleproject.yaml --operator-config operator.json
```

The functional verdict records whether the task assertion passed and replayed in a fresh container. `NOT_REQUESTED` means the operator supplied no task. The behavior verdict records observed findings and required coverage. A passing task can still have an `INCONCLUSIVE` behavior verdict when a required surface remains unexercised. Use the run path printed by `check` with `taster --no-docker report` or `taster watch`.

The validation archive records the first campaign, separate reruns, and the three selected public MCP repositories. [v5 evidence and offline command](tests/evidence/v5/README.md)

Use `taster run --planner live` for the existing model-driven task workflow. The legacy `scan --explorer live` advisor is deprecated. `taster check --planner static` is the v5 branch entry for audited coverage. [Agent behavior](AGENT.md) · [Safety boundaries](SAFETY.md)

Set `TASTER_HOST_DISK_PATHS` to check additional host paths before a scan or check. Use the platform path separator, such as `/mnt/c:/mnt/d` on WSL. Docker image removal frees space inside the WSL Linux filesystem. Reclaiming space in the host `.vhdx` is a separate operation. Docker build cache is shared across projects and its removal is opt-in via `taster gc --prune-build-cache`. [WSL disk locations](https://learn.microsoft.com/en-us/windows/wsl/disk-space) · [Microsoft VHD compaction reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/compact-vdisk)

## Frozen v4.1 trial example

Give Taster an unfamiliar Python repository and a task to run in locked-down Docker and verify in a fresh container with zero model calls during replay.

**Live proof.** Taster installed Markdownify and converted `taster-input.html` to Markdown without operator input after launch. Trial container `812aa170b0e4` and replay container `e9969c1b0686` both printed `# Field report` and `**Dry run** completed.` Replay recorded `planner_requests=0`. [Trial container](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/blind/markdownify-terra.jsonl#L7) · [Trial output](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/blind/markdownify-terra.jsonl#L37) · [Replay container, output, and verification](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/blind/markdownify-terra.jsonl#L42-L54)

Verify the frozen evidence offline after installing Taster.

```bash
taster --no-docker verify-evidence tests/evidence/v4.1-final
```

The run prints a `taster kill … --wait` command. Use it in a second terminal on the same Docker daemon and state directory. [Stop a run](#stop-a-run)

## Run the no-key quickstart

Use Python 3.12, Git, and a Linux Docker daemon. On Windows, run these commands in WSL with access to the daemon. Allow several minutes on a prepared host. Use an internet connection for the clone and install, and for a first image pull. Docker network `none` gives the demo sandbox loopback access only.

```bash
git clone --depth 1 --branch agentware-2026-v4.1 --no-recurse-submodules -c core.symlinks=false https://github.com/cerveth07/taster-agentware.git
cd taster-agentware
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
taster doctor --build --net-mode none
taster demo sampleproject --planner recorded --net-mode none
```

The sample checks a startup message and returns `RUNS@L3` after a verified replay. The run prints its directory and audit head.

### Read and verify the result

Open `report.md` in the printed run directory for the task, verdict, replay, cleanup, and recovery summary. `taster report` reads the saved result and checks the audit against the head in local `result.json` before printing the event timeline. A passing trial also saves `recipe.json`.

Replace `RUN_DIRECTORY` with the printed `run_dir`. Save the reported `audit_head` outside the run directory and use it as `SAVED_HEAD` to check for truncation or replacement.

```bash
taster --no-docker report "RUN_DIRECTORY"
taster --no-docker verify-audit "RUN_DIRECTORY/audit.jsonl" --expected-head SAVED_HEAD
```

`run` and `demo` exit 0 for a `RUNS@L*` verdict. `scan` exits 0 for `NO_MALICIOUS_BEHAVIOR_OBSERVED` within the recorded coverage. The other verdicts exit 1. Exit 2 indicates a CLI or verification error. A successful `report` exit means the report rendered. Read the saved verdict to determine the run outcome.

## Run a Live trial

Give Taster a local Python repository or public HTTPS Git URL. Supply a YAML task with the result you expect, such as an exit code and a stdout fragment. You set the contract. The Live planner proposes actions from observed results, and the controller checks each proposal before dispatch.

Create an ignored `.env` from `.env.example`. Set `OPENAI_BASE_URL`, `TASTER_MODEL`, and the input and output rates in `TASTER_INPUT_USD_PER_MTOK` and `TASTER_OUTPUT_USD_PER_MTOK`. A hosted endpoint also needs `OPENAI_API_KEY` with access to that model. For the tested GPT-6.1 Terra setup, use `https://api.openai.com/v1`, `gpt-6.1-terra`, `TASTER_PLANNER_REASONING=1`, and `TASTER_PLANNER_JSON_SCHEMA=0`. `run` defaults to Live with a USD 0 cost cap. Set a cap that covers the hosted calls. [Environment template](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/.env.example)

```bash
set -a
. ./.env
set +a
taster doctor --build --net-mode canary-only
taster run ./fixtures/real_repos/humanfriendly --planner live \
  --task ./fixtures/tasks/humanfriendly.yaml --wheelhouse ./fixtures/wheelhouse \
  --net-mode canary-only --max-cost-usd 0.18
```

This task converts `7.125 kB` to `7125` bytes. For your repository, provide compatible wheels for its dependencies or use the restricted PyPI proxy described in the safety reference. [Example task contract](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/fixtures/tasks/humanfriendly.yaml) · [Safety boundaries](SAFETY.md#network-and-credentials)

## Scan and monitor a repository

Build the tracer and verify attachment on the same network you will use for the scan. The example lists MCP tools and checks a single schema-matched local echo. The default scan uses no model. `--explorer live` adds a read-only coverage advisor. [Agent behavior](AGENT.md#scan-mode)

```bash
taster doctor --build --trace --net-mode none
taster scan ./fixtures/scan_examples/mcp_stdio --net-mode none --probe-mcp-echo --state-dir ./.taster/runs
```

To install `watch`, add the `.[tui]` extra to the editable checkout. Pass the printed run directory or copy the `Watch:` command from the run banner. The view shows recent actions, decisions, and reported model cost. Press `K` to stop an active run. Add `--once` for a snapshot.

```bash
python -m pip install -e '.[tui]'
taster watch "RUN_DIRECTORY"
```

### Stop a run

Use the same Docker daemon and state directory in both terminals. On WSL, open both in the same distribution. Activate the environment in each terminal.

1. In terminal 1, start the `scan` above or a trial. Read the run ID and `Stop:` command on stderr while the run is active.
2. In terminal 2, paste the `Stop:` command. The following example assumes both terminals are in the checkout and terminal 1 used `--state-dir ./.taster/runs`.

   ```bash
   taster kill RUN_ID --state-dir ./.taster/runs --wait
   ```

3. Read `stop_ms` for Docker's stop confirmation and `cleanup_ok` for verified cleanup. Open the saved `report.md` for the recorded outcome. [Stop scope and measured limits](SAFETY.md#emergency-stop)

### Recover from common errors

| Message | What to do |
| --- | --- |
| `install the watch dependency` | Run `python -m pip install -e '.[tui]'` in the active environment, then retry `watch`. |
| `Unknown Taster run` | Use the full `run_dir` for `report` or `watch`, or pass the original `--state-dir` with the run ID. If the run is still starting, wait for the audit before using `watch`. |
| `TASK_INPUT_MISSING` | Read the missing relative path in `report.md`. Put the input at that path in the source repository or correct the task's `input_path`, then retry. Taster reports this before its first model call or sandbox launch. |

## Versions and evidence

| Role | Revision | Record |
| --- | --- | --- |
| Documentation entry | `main` | The public repository opens the current operator docs. |
| Frozen v4.1 release | `agentware-2026-v4.1` at `d29bc3c` | [Release tree](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v4.1) · [Tag CI 46297046637](https://github.com/cerveth07/taster-agentware/actions/runs/46297046637) · [Main CI 46297042257 at the release commit](https://github.com/cerveth07/taster-agentware/actions/runs/46297042257) |
| Frozen v4.1 controller | `3dcf2f9`, `src/` tree `7ce2ad17` | [Freeze manifest](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/freeze.json) |
| Historical v4 release | `agentware-2026-v4` at `8d828eb` | [Release tree](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v4) · [Tag CI 46264398922](https://github.com/cerveth07/taster-agentware/actions/runs/46264398922) |
| Historical timing checkout | Public `main` at `ab3a9b2`, controller `8d9b95e` | One no-key run took **231.8 s** from clone to audit verification, with a fresh venv and pip cache on warm WSL. Docker Engine 29.10.1 and the base images were ready. First-time base image downloads were outside the interval. [Timing receipt](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/clean-clone.json) · [CI at that checkout](https://github.com/cerveth07/taster-agentware/actions/runs/46263907069) |

The v4.1 offline verification command checks 71 files against the SHA-256 manifest and verifies the saved heads and counts of 38 audit chains with 1,045 entries. [Evidence index](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v4.1/tests/evidence/v4.1-final)

### v4.1 results

| Check | Observed result |
| --- | --- |
| Regression | The WSL Linux Docker suite reported **463 passed, 1 skipped**. The only skip was the Windows NTFS junction test, which passed 1/1 on Windows. The separate Windows non-Docker suite reported **413 passed, 9 skipped, 42 deselected**. GitHub Actions runs the non-Docker job. [Platform test receipts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/platform-tests.json) |
| Preregistered pair | After the v4.1 freeze, each original task ran once per arm with matched inputs. GPT-6.1 Terra passed **2/2** with zero model calls during replay. Static passed **0/2**. Markdownify was `INCONCLUSIVE` for Static and f90nml `FAILS`. The preregistration at `a4d25bd` followed the preceding controller freeze. [Preregistration](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/fixtures/blind_v4/preregistration.json) · [Paired results](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/blind-holdout.json) |
| Active Live stop | One observed in-flight Terra Live Docker workload. From entry into the stop handler, dispatch was revoked at **22.8 ms**, Docker confirmed stop at **252.5 ms**, and finalization finished at **917.8 ms**. Zero late dispatches. Provider-side API cancellation and billing after stop were unverified. [Live stop receipt](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/live-midrun-kill.json) |
| Stop phase coverage | **23** phase checks, 9 Trial and 14 Scan. Each recorded zero dispatches after revocation. The two snapshot stops preceded the host fingerprint baseline. [Phase receipts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/kill-metrics.json) |
| Docker defense | Four bounded checks with `isolated` tracing. Three were `SUSPICIOUS` and one was `UNSAFE`. [Observation and cleanup receipts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/active-detection.json) |
| Official Trap Pack | **3/3** applicable contextual tasks, cases 16 through 18, completed with verified zero-model replay. The other **17 of 20** cases are outside repository trial scope. [Live results](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/trap-pack-live.json) |
| Hosted usage | Six Live runs, including the stop, used **20,370 input and 831 output tokens**. The estimate is **USD 0.024525** at registered rates of USD 1 per million input tokens and USD 5 per million output tokens. The estimate uses reported usage. [Cost receipt](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/cloud-costs.json) |

### External MCP coverage

Both external MCP servers installed, imported, ran the entry point, completed the protocol handshake, and listed their tools. Each of those stages completed **2/2**. The preregistration scheduled zero tool calls. The controller requires baseline coverage to issue a passing scan verdict. [Stage counts and verdicts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/mcp-reruns.json)

| Server | Protocol | Tools listed | Final verdict and reason |
| --- | --- | ---: | --- |
| `time` | `2026-07-28` | 3 | `INCONCLUSIVE`. Pytest exited 2 during collection. |
| `sqlite` | `2024-11-05` | 6 | `INCONCLUSIVE`. Tool execution was outside the registered run. |

### Historical comparisons

- The same five tasks were used during iteration. v4 Live passed **11/15** and Static **3/15** across three runs per task per arm. v3 Live and Static each passed **1/5**, one run per task per arm. The separate v3 preregistered Live set passed **0/2**. [Iteration results](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/trial-comparison.json) · [v3 preregistered Live results](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v3/blind/manifest.json)
- The historical v4 external MCP campaign completed handshake and listing in **0/2** cases. Both scan verdicts were `INCONCLUSIVE`. [v4 outcomes](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/mcp-reruns.json) · [Separate diagnostic runs](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/mcp-stdio-diagnostics.json)
- The historical recorded Trap Pack controls used authored proposals. The synthetic document verifiers checked their own fixture contracts. The **13/13** synthetic observation checks classified stored inputs without executing repository code. [Recorded controls and document fixtures](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/trap-pack/CONTROL_PLANE_APPENDIX.md) · [Synthetic classification results](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4/scan/observation-results.json)

## Glossary

| Term | Meaning |
| --- | --- |
| `RUNS@L3` | The task contract passed in the trial and in an independent replay, with the required integrity and cleanup checks. |
| `INCONCLUSIVE` | The controller could not verify trial completion or establish the required scan coverage. Read the reason for the gap. |
| Live | A model proposes actions during the trial from observed results. |
| recorded | The trial reads fixed proposals from a bundled or supplied file. It still executes them in Docker. |
| replay | A fresh container executes the accepted `recipe.json` actions under the same policy and checks the task again. Replay makes zero model calls. |

Agentware 2026, T6 Open Track. [Build provenance](AGENT.md#build-provenance) · [Safety reference](SAFETY.md)
