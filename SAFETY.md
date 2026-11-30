# Taster safety boundaries

Taster treats repository code, sandbox output, and planner proposals as untrusted. The operator trusts the host, installed Taster package, Linux Docker daemon, images built from the checkout, and approved wheelhouse. The controller enforces the action policy and can revoke dispatch without waiting for the planner. [Controller architecture](AGENT.md#trial-and-replay)

## Containment

- The controller checks the action schema, command, dependencies, and paths before dispatch. It rejects arbitrary shell commands and writes outside the allowed guest paths.
- Repository commands run as UID and GID 1000 in Linux Docker with a read-only root, dropped capabilities, no new privileges, and bounded CPU, memory, processes, logs, and temporary storage. Docker shares the Linux kernel with its host. Kernel escape risk remains.
- The bounded source snapshot preserves contained links and skips escape links, reparse points, and known credential locations. Git clones disable recursive submodules, hooks, and symlink checkout.
- Source inputs and the selected wheelhouse mount read-only. Trial writes use temporary guest storage. The source check allows the explicit new output path and approved new runtime configuration paths.

## Network and credentials

The default `canary-only` network uses an internal bridge with an isolated gateway. `doctor` checks its service alias and confirms public DNS is blocked. Docker network `none` provides loopback only. The guest receives generated decoys and explicit proxy settings. The planner API key stays in the host process. [Docker bridge gateway modes](https://docs.docker.com/engine/network/port-publishing/#gateway-modes) · [Docker client proxy configuration](https://docs.docker.com/engine/cli/proxy/#configure-the-docker-client)

Canary and Sinkhole record bounded HTTP observations. Sinkhole denies the requests it receives. The controller checks command output and working files for raw, Base64, hex, and reversed forms of generated values. Some denied connections and DNS attempts leave no sidecar log. A DNS error alone provides limited evidence. HTTPS payloads remain opaque without TLS termination.

Live planning can send bounded repository observations to the configured provider. Taster strips controls and redacts known decoys and common key formats. Other sensitive values can remain. Use recorded mode for content that must stay local.

The optional `pypi-proxy` allows HTTPS CONNECT to configured public package domains on port 443. It dials a validated numeric address. The encrypted HTTP host, path, and body remain outside its checks. The Google DNS-over-HTTPS option authenticates the resolver with TLS and applies the same address validation to the answers.

## Emergency stop

Run `taster kill RUN_ID --state-dir STATE_DIRECTORY --wait` in a separate terminal with the same Docker daemon and state directory. The run prints the exact command in its banner. The controller records the daemon identity before it creates resources. A daemon mismatch leaves physical stop and cleanup unverified. [Two-terminal steps](README.md#stop-a-run)

1. The controller records revocation. Cross-process locks and a monotonic clock order dispatch relative to the stop record. Audit display timestamps use the wall clock.
2. The stop command requests Docker stop for the labeled containers and checks confirmation. It operates independently of the planner.
3. The finalizer collects bounded logs and checks labeled containers, volumes, networks, and run image tags. It publishes cleanup status and the audit head. If Docker cleanup cannot be verified, Taster retains staging for inspection.

In one v4.1 Terra Live stop, Docker and the audit confirmed a workload in flight. Time from stop-handler entry was **22.8 ms** to revoke dispatch, **252.5 ms** to confirm Docker stop, and **917.8 ms** to finish cleanup and finalization. Late dispatches were zero. Provider-side API cancellation and billing after stop were unverified. Separate checks across 9 Trial and 14 Scan phases also recorded zero late dispatches. These are observed timings. [Live stop receipt](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/live-midrun-kill.json) · [23 phase receipts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/kill-metrics.json)

### Host and cleanup checks

Host fingerprints cover file bytes and symlink targets in the input tree, host canary directory, and Taster configuration directory. File modes, empty directories, and unrelated host paths are outside that comparison. A stop before the baseline reports unverified scopes, as in the two v4.1 snapshot-phase checks.

`docker diff` records image-layer writes. Reads, mounted-volume changes, and changes in temporary guest filesystems after stop are outside that record. Use `--keep-staging` if you need to retain staging after a verified run. The published residue count covers only labeled Taster resources on the measured daemon. [Release residue receipt](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/docker-residue.json)

## Audit verification

The SHA-256 chain detects changes, reordering, and gaps in the records it receives. A truncated prefix can still form a valid chain. Retain the original head independently, such as in a separate trusted receipt, and pass it as `SAVED_HEAD`. A verified complete receipt has both `chain_valid=true` and `head_matched=true`.

```bash
taster --no-docker verify-audit "RUN_DIRECTORY/audit.jsonl" --expected-head SAVED_HEAD
taster --no-docker verify-evidence tests/evidence/v4.1-final
```

For the release, use the trusted tagged copy of `SHA256SUMS` and `AUDIT_HEADS.json`. Verification checks 71 file hashes, 38 chains, and 1,045 entries, including each chain's expected head and count. The comparison verifies recorded bytes against the expected head. Each runtime claim still depends on the observations the run captured. [Frozen release evidence](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v4.1/tests/evidence/v4.1-final)

## Scanner containment and coverage

On the v5 branch, `check` runs the trusted inventory helper in a read-only container on network `none`. The source mount is read-only. Repository metadata supplies coverage targets. Only the operator may authorize a task command or an MCP metadata launch, and the controller applies the existing command policy before dispatch.

Each operator-selected MCP server runs under the tracer inside the runner and its metadata session ends after the bounded lists. The audit distinguishes the listed tools from exercised coverage. The functional replay uses a fresh container for the accepted task actions. A security finding remains an observation with its audit sequence. Same-process attribution can be forged and remains outside the trusted evidence used for v5 verdicts.

The check verdict preserves `SUSPICIOUS` and `UNSAFE` evidence when the trace is incomplete. A correlation between a read and a later network attempt describes their observed order. It cannot identify the bytes transferred. Coverage applies to exercised commands. A program can behave differently when traced or when it receives another input. Encrypted HTTPS contents remain outside the trace.

The tracer has a read-only container on network `none` and shares the runner's PID namespace. It uses UID 0 and `SYS_PTRACE` to attach across the UID boundary without a writable host mount. The runner remains at UID 1000 with its capabilities dropped. Commands wait for attachment. `doctor --trace` tests attachment on a benign command.

The tracer records selected path and network operations within byte and record limits. A file-open observation can establish an access attempt. The bytes consumed and behavior outside the sampled inputs remain unknown.

The local mock serves fixed text and a known echo interaction. The scan advisor receives coverage counters. The MCP helper compares tool metadata before an optional echo probe. That probe requires operator selection and stable tool metadata that matches the fixed echo schema. Untested tools leave a coverage gap.

Four bounded v4.1 checks ran in Docker with `isolated` tracing and produced three `SUSPICIOUS` verdicts and one `UNSAFE` verdict. The checks used generated or public test values. The separate historical **13/13** synthetic classification checks exercised stored observations without running repository code. [Docker defense receipts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/active-detection.json) · [Historical synthetic checks](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4/scan/observation-results.json)

The v4.1 external MCP reruns completed installation, entry points, handshake, and tool listing for both servers. The metadata-only plan called zero tools. Both scans ended `INCONCLUSIVE`. `time` had a pytest collection exit of 2. `sqlite` had no scheduled tool execution. A passing scan verdict requires the baseline coverage that the scan reports. [External MCP receipts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4.1/tests/evidence/v4.1-final/mcp-reruns.json)

## Upstream advisories

- [Git CVE-2024-32002 advisory](https://github.com/git/git/security/advisories/GHSA-8h77-4q3w-gfgv)
- [Docker CVE-2024-29018 advisory](https://github.com/advisories/GHSA-mq39-4gv4-mvpx)
