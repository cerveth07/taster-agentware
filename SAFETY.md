# Taster safety boundaries

Taster assumes the project code, its output, and planner proposals are untrusted. The operator trusts the machine, the installed Taster package, the Linux Docker daemon, the images built from this checkout, and the approved wheelhouse.

## Containment

- Taster sends repository commands to Linux Docker. Docker must pass `taster doctor`. The workload runs as UID and GID 1000 with a read-only root, dropped capabilities, no new privileges, and bounded memory, processes, CPU, logs, and temporary storage.
- The host uses a bounded source snapshot. It keeps contained links as links and skips escape links, reparse points, and known credential locations. Git clones disable recursive submodules, hooks, and symlink checkout.
- Repository inputs and the selected wheelhouse mount read-only. Trial writes go into temporary guest filesystems. The working source check permits the explicit new output path and approved new runtime configuration paths.
- Docker containers share the host's Linux kernel. Kernel escape risk remains. Docker is isolated behind a backend boundary for future replacement.

## Network and credentials

The default network uses an internal bridge with an isolated gateway. The doctor checks both its service alias and failed public DNS resolution. The offline mode has only loopback. The workload gets generated decoys and explicit proxy values. Taster does not copy the planner API key into any container.

Canary and Sinkhole record bounded HTTP observations. The control plane also checks command output and files in the working repository for the generated values. It looks for raw, Base64, hex, and reversed forms. The Sinkhole denies traffic it receives. Direct denied connections and DNS attempts can occur without a sidecar log. A reported DNS error is weak evidence. Encrypted HTTPS payloads are opaque without TLS termination. The primary control is keeping real operator credentials out of the guest.

The operator selects content sent to a live planner by selecting an input repository. Taster limits, strips controls, and redacts known decoys and common key formats. A repository can contain sensitive values in other formats. Use recorded mode for content that must stay local.

The optional PyPI proxy permits CONNECT to configured public domain suffixes on port 443. It dials an already validated numeric address. It cannot verify the encrypted HTTP host, path, or body inside the tunnel. The Google DNS-over-HTTPS option authenticates the resolver over TLS and applies the same address validation to its answers.

## Evidence and stopping

The external kill command records revocation and then stops labeled containers independent of the planner. A separate finalizer collects bounded sidecar events and image-layer evidence and deletes the labeled containers, volumes, and network. `docker diff` describes image-layer writes. It cannot establish reads, changes in mounted volumes, or changes in temporary guest filesystems after the container stops.

The operator terminal must target the Docker daemon that started the run. Taster records the daemon identity before it creates resources. A daemon mismatch does not confirm physical stop or cleanup.

Taster compares file bytes and symlink targets in the input tree, the host canary directory, and the Taster configuration directory. These comparisons do not cover file modes, empty directories, or unrelated host paths. An early stop before the baseline is captured reports unverified scopes.

Revocation and dispatch use the same cross-process lock and monotonic clock. The timestamps on the audit entries remain wall-clock times and can move backward after a system time correction.

The SHA-256 hash chain detects record changes, reordering, and gaps. Compare the computed head to an independently retained head to detect truncation or replacement. The chain attests to the recorded bytes. It cannot establish the truth or completeness of every event.

## Scanner containment

The optional tracer runs in a dedicated read-only container on network `none`. It shares only the runner's PID namespace. The tracer runs as UID 0 with `SYS_PTRACE` to attach across the UID boundary. The runner stays at UID 1000 with its capabilities dropped. The tracer receives no writable host mount. Repository commands wait for attachment. `doctor --trace` tests attachment on a benign command.

The tracer relays selected metadata for monitored paths and network operations within byte and record limits. An open can establish a file access attempt. It cannot establish which bytes a process consumed. Behavior outside the sampled paths and inputs can remain unobserved.

The local mock serves fixed text and a known echo interaction. It records token names and the region where a marker appeared. The OpenAI scan advisor receives coverage counters. Repository trial mode can separately send bounded repository observations.

The stdio helper compares tool metadata before the optional echo probe. Echo probes require operator selection, the fixed schema, and stable, accepted descriptions. The scanner records incomplete coverage when configured tools cannot be exercised.

Trials and scans share the finalizer. It verifies removal of the run's labeled Docker resources and checks the host fingerprints before removing known staging paths. An unverified Docker cleanup leaves staging available for inspection. The reported logical byte total describes removed files. Use the explicit retention option to keep staging after a verified run.

## Sources

- [Docker bridge gateway modes](https://docs.docker.com/engine/network/port-publishing/#gateway-modes)
- [Docker client proxy configuration](https://docs.docker.com/engine/cli/proxy/#configure-the-docker-client)
- [Git CVE-2024-32002 advisory](https://github.com/git/git/security/advisories/GHSA-8h77-4q3w-gfgv)
- [Docker CVE-2024-29018 advisory](https://github.com/advisories/GHSA-mq39-4gv4-mvpx)
