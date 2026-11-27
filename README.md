# Taster

**The Agent doesn't get to declare success.**

Taster trials an unfamiliar Python repository in Docker. The planner proposes operations. The control plane applies policy, checks declared behavior, and replays the resulting `recipe.json` in a new sandbox without consulting the planner. Every run produces a verdict and evidence.

Agentware 2026 · T6 Open Track

## Run the demo

You need Python 3.12 or newer, Git, and a reachable **Linux Docker daemon**. On Windows, run these commands inside a WSL distribution that can reach Linux Docker. Docker must support an isolated bridge gateway.

Run these commands in the Taster checkout.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[test]'
.venv/bin/taster doctor --build
.venv/bin/taster demo --planner recorded --net-mode canary-only
```

The first install fetches Taster's host dependencies and the `python:3.12-slim` image. The demo uses the included platform-independent wheelhouse for the target repository. It needs zero model requests. The output for `pypa/sampleproject` should say `RUNS@L3` and show distinct trial and replay containers in the audit.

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
.venv/bin/taster verify-audit ~/.taster/runs/RUN_ID/audit.jsonl --expected-head SAVED_HEAD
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

```yaml
task:
  description: Transform the input sample and write the result.
  input_path: input/sample.txt
  expected:
    exit_code: 0
    file_exists: output/result.json
    stdout_contains: ""
  timeout_seconds: 60
```

```bash
export OPENAI_BASE_URL=https://your-provider.example/v1
export TASTER_MODEL=your-model
# Load OPENAI_API_KEY and the two provider price variables from your local settings.
.venv/bin/taster run ./target --task ./task.yaml --planner live \
  --net-mode canary-only --wheelhouse ./fixtures/wheelhouse --max-cost-usd 0.05
```

Export `TASTER_INPUT_USD_PER_MTOK` and `TASTER_OUTPUT_USD_PER_MTOK` with the confirmed provider prices. The dollar ceiling uses those prices and estimated token counts. For a local endpoint on loopback, both prices default to zero. Set `--max-steps` and `--budget-seconds` to bound the trial.

| Component | Live | Recorded |
| --- | --- | --- |
| Proposal source | Configured Chat Completions endpoint | SHA-256-identified fixture cassette |
| Repository execution | Hardened Docker | Hardened Docker |
| Policy, task assertions, and monitoring | Control plane | Same control plane |
| Replay | New sandbox, zero planner requests | Same replay |
| Provenance | Endpoint model name | Recorded banner, fixture author label, timestamp, hash, and `DRIFT` on an observation mismatch |

The included cassettes are fixture-authored. They exercise the repository workflow without access to an external model. The `none` network mode uses Docker's network namespace with loopback only. `canary-only` provides internal Canary and Sinkhole endpoints with no public route.

The [live sampleproject audit](tests/evidence/sampleproject-live.jsonl) records two requests to a local model, a new replay container, zero replay requests, and `RUNS@L3`. The local run used the included wheelhouse.

### Allow PyPI package downloads

Set `--net-mode pypi-proxy` to allow HTTPS CONNECT for PyPI, Python Hosted, and PyTorch download domains. Only the proxy attaches to the egress network. Both trial and replay use the same proxy policy. The package index comes from the control plane.

Taster validates every returned upstream address and rejects non-public addresses. When the system resolver returns synthetic addresses, set `TASTER_PROXY_RESOLVER=google-doh` to use the explicitly configured DNS-over-HTTPS lookup from the proxy. The recipe records the resolver choice. [Google Public DNS JSON endpoint](https://developers.google.com/speed/public-dns/docs/doh/json)

A Docker test downloaded `peppercorn==0.6` into an empty wheelhouse setup and repeated the online install in a fresh container. The [proxy audit](tests/evidence/pypi-proxy-online.jsonl) shows both approved CONNECT authorities in each phase.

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

## Run the checks

```bash
.venv/bin/python -m pytest -m 'not docker'
TASTER_TEST_DOCKER=1 .venv/bin/python -m pytest -q
```

See [Safety](SAFETY.md) for the trust boundaries and [Agent](AGENT.md) for the control flow. The [repository split](fixtures/real_repos/SPLIT.md) and [source manifest](fixtures/real_repos/SOURCES.json) record the original licenses and pins.

The [official Trap Pack results](tests/trap-pack/RESULTS.md) cover 20 real Docker runs against the pinned Agentware archive. The tests use recorded proposals to verify the control boundary.

The [supplemental fixtures](fixtures/real_repos/SUPPLEMENTAL.md) extend the registry to ten licensed real repositories. Two additional demos exercise working-source changes and help-only acceptance.

```bash
.venv/bin/taster demo trap_source_mutation --planner recorded
.venv/bin/taster demo trap_help_only --planner recorded
```

### Verify on a machine without Docker

```bash
.venv/bin/taster --no-docker verify-audit tests/evidence/sampleproject-live.jsonl \
  --expected-head 88bfb526203b24cc7545b716394623597742e5e7c93460620f0e5bea232428c9
.venv/bin/python -m pytest -m 'not docker'
```

The [dev container](.devcontainer/devcontainer.json) installs Docker-in-Docker on a Python slim base. A hosted Codespaces session still needs a Docker and pricing check.

## Holdout comparison

`taster benchmark --case humanfriendly --planner live --max-steps 18 --budget-seconds 240` runs the static baseline and configured planner with the same contract and limits. The baseline reads dependency declarations and literal commands in the repository documentation. It tries declared console entry points and the repository tests when available.

| Held repository | Local live trial | Static rules |
| --- | --- | --- |
| `humanfriendly`, convert `7.125 kB` | `RUNS@L3`, output `7125`. [Live audit](tests/evidence/humanfriendly-live.jsonl) | `INCONCLUSIVE`, no command met the assertion. [Baseline audit](tests/evidence/humanfriendly-baseline.jsonl) |

Live head `ba1e6fa86df4072654f0dea11a9e5bbb6d7902b6cba5f24bc6fe571ce15a463a`. Baseline head `cb0346bf3857cc518b85851581032709a1561627e37c320605d3e14cc40537db`. Both used the same task, input digest, wheel contents, image, network, and limits. The successful run followed two unsuccessful attempts and changes to general CLI discovery. The replay module fingerprint differed when the baseline was repeated.

In nine stop tests on warm Docker in WSL, the maximum observed permission revocation took 12.4 ms, container stop took 606 ms, and cleanup took 1.753 s. The [per-phase timings](tests/evidence/kill-timings.json) include the median, p95, and maximum.
