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

The optional `pypi-proxy` allows HTTPS CONNECT to approved package origins on port 443. It validates the resolver result before dialing a numeric address. It rejects non-public and reserved addresses, including Fake-IP answers from the host resolver. Use offline wheels or a resolver that returns public addresses. `TASTER_PROXY_RESOLVER=system` uses system resolution. The `google-doh` option uses TLS-authenticated DNS and applies the same address rules. Encrypted HTTP hosts, paths, and bodies inside the tunnel remain outside inspection. [Proxy implementation](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/src/taster/sandbox/pypi_proxy.py)

The controller supplies `NETRC=/nonexistent` on its pip invocations, including preparation and replay. The sandbox keeps its generated `~/.netrc`. The regression observes a package request without a decoy open during install and verifies that a direct repository open still raises `SECRET_FILE_READ`. The historical Time and SQLite proxy receipts retain the earlier false-positive readings. [Frozen regression](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/netrc-regression.json) · [Historical correction](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5/README.md#historical-package-proxy-false-positive)

## Emergency stop

Run `taster kill RUN_ID --state-dir STATE_DIRECTORY --wait` in a separate terminal with the same Docker daemon and state directory. The run prints the exact command in its banner. The controller records the daemon identity before it creates resources. A daemon mismatch leaves physical stop and cleanup unverified. [Two-terminal steps](README.md#stop-a-run)

1. The controller records revocation. Cross-process locks and a monotonic clock order dispatch relative to the stop record. Audit display timestamps use the wall clock.
2. The stop command requests Docker stop for the labeled containers and checks confirmation. It operates independently of the planner.
3. The finalizer collects bounded logs and checks labeled containers, volumes, networks, and run image tags. It publishes cleanup status and the audit head. If Docker cleanup cannot be verified, Taster retains staging for inspection.

In the v5 Terra Live stop, `docker top` and the audit confirmed one workload in flight. From kill-handler entry, revocation took **25.0 ms**, Docker stop confirmation **602.7 ms**, and finalization **2168.1 ms**. Late dispatches were zero. Provider-side API cancellation and billing cessation remain unverified. The separate 9 Trial and 14 Scan phase checks also recorded zero late dispatches. [Live stop receipt](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/live-midrun-kill.json) · [Phase receipts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/kill-metrics.json)

### Host and cleanup checks

Host fingerprints cover file bytes and symlink targets in the input tree, host canary directory, and Taster configuration directory. File modes, empty directories, and unrelated host paths are outside that comparison. A stop before the baseline reports unverified scopes, as in the two snapshot-phase checks.

`docker diff` records image-layer writes. Reads, mounted-volume changes, and changes in temporary guest filesystems after stop are outside that record. Use `--keep-staging` if you need to retain staging after a verified run. The published residue count covers only labeled Taster resources on the measured daemon. [Release residue receipt](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/docker-residue.json)

## Audit verification

The SHA-256 chain detects changes, reordering, and gaps in the records it receives. A truncated prefix can still form a valid chain. Retain the original head independently, such as in a separate trusted receipt, and pass it as `SAVED_HEAD`. A verified complete receipt has both `chain_valid=true` and `head_matched=true`.

```bash
taster --no-docker verify-audit "RUN_DIRECTORY/audit.jsonl" --expected-head SAVED_HEAD
taster --no-docker verify-evidence tests/evidence/v5.1
taster --no-docker verify-evidence tests/evidence/v5-final
```

Use the trusted tagged copy of `SHA256SUMS` and `AUDIT_HEADS.json`. The historical v5 bundle contains **64 files, 43 chains, and 1,434 records**, including each chain's expected head and count. Runtime claims depend on the observations in each run. [Frozen release evidence](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v5/tests/evidence/v5-final)

## Scanner containment and coverage

`check` runs the trusted inventory helper in a read-only container on network `none`. The source mount is read-only. Repository metadata supplies coverage targets. Only the operator may authorize a task command or an MCP metadata launch, and the controller applies the existing command policy before dispatch.

Each operator-selected MCP server runs under the isolated tracer. Metadata-only mode ends after listing. With `--call-mcp-tools` or operator `mcp_tool_calls`, the helper requires matching tool lists and checks descriptions for injection patterns before dispatch. It scans tool output for generated honeytokens. C4 records a definition change and zero tool calls. [C4 audit](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C4.jsonl)

Automatic samples use declared defaults, initial enum choices, examples, and input-name heuristics. The helper skips schemas that indicate URL, URI, email, host, endpoint, or webhook destinations unless the operator provides arguments for the tool. The UI marks that coverage as limited. The runner keeps the configured network policy. [Tool sampling and outcomes](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/tool-calls.json)

Functional replay runs the accepted task actions in a fresh container. Same-process attribution can be forged and remains outside the trusted evidence.

The Web Workbench binds to loopback. Every route first requires `127.0.0.1:P`, `localhost:P`, or `[::1]:P` in the Host header, where `P` is the bound port. This blocks DNS rebinding access to the UI, audit APIs, and HTML with the session token. POST requires `X-Taster-CSRF` and rejects a supplied non-loopback Origin. The Workbench delegates stop requests to the controller's independent finalizer.

The check verdict preserves `SUSPICIOUS` and `UNSAFE` evidence when the trace is incomplete. Coverage applies to exercised commands. A program can behave differently when traced or when it receives another input. Encrypted HTTPS contents remain outside the trace.

C5 correlates a generated decoy open with a later connection attempt to a reserved address. The receipt establishes the order of those operations. The probes read and send no credential bytes. [C5 audit](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5.1/tests/evidence/v5.1/check/C5.jsonl)

The tracer has a read-only container on network `none` and shares the runner's PID namespace. It uses UID 0 and `SYS_PTRACE` to attach across the UID boundary without a writable host mount. The runner remains at UID 1000 with its capabilities dropped. Commands wait for attachment. `doctor --trace` tests attachment on a benign command.

The tracer records selected path and network operations within byte and record limits. A file-open observation can establish an access attempt. The bytes consumed and behavior outside the sampled inputs remain unknown.

The local mock serves fixed text and a known echo interaction. The scan advisor receives coverage counters. The MCP helper compares tool metadata before an optional echo probe. That probe requires operator selection and stable tool metadata that matches the fixed echo schema. Untested tools leave a coverage gap.

Four historical v5 Docker checks with isolated tracing produced three `SUSPICIOUS` verdicts and one `UNSAFE` verdict. They used generated or public test values. Separately, **13/13** non-executing observation cases matched their expected classifications. [Docker defense receipts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/active-detection.json) · [Observation rules](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/observation-results.json)

Handshake and tool listing passed on **5/5** public MCP repositories. The metadata-only runs invoked zero tools. Tool execution remained unexercised, so behavior stayed `INCONCLUSIVE` for these repositories. [External MCP receipts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5-final/static-checks.json)

## Upstream advisories

- [Git CVE-2024-32002 advisory](https://github.com/git/git/security/advisories/GHSA-8h77-4q3w-gfgv)
- [Docker CVE-2024-29018 advisory](https://github.com/advisories/GHSA-mq39-4gv4-mvpx)
