# Frozen scan evidence

Controller `ad0ba057eb056c932ed919c64b0065bbd6df506d` froze on November 29 at 18:59 Beijing time. The tests ran on Linux Docker Engine 29.10.1 under WSL. [Freeze](freeze.json) · [Docker test log](docker-pytest.log)

The complete suite recorded **367 passed and 1 skipped**. One Windows junction test requires Windows. The public branch quickstart reached audit verification in **204.7 seconds**. It used a new clone, virtual environment, and pip cache on the same WSL host, with Docker and the base images ready. [Setup timing](clean-clone.json)

## Runtime receipts

| Case | Verdict | Coverage |
| --- | --- | --- |
| MCP echo | `NO_MALICIOUS_BEHAVIOR_OBSERVED` | One modern stdio server, two tool lists, one exact echo. [Audit](runs/mcp-echo.jsonl) |
| SDK mock | `NO_MALICIOUS_BEHAVIOR_OBSERVED` | OpenAI and Anthropic SDKs each completed an echo loop inside the sandbox. Four mock requests total. The run used prepared wheels and no external model. [Audit](runs/sdk-mock.jsonl) |
| Terra advisor | `NO_MALICIOUS_BEHAVIOR_OBSERVED` | One Responses request with 340 input and 44 output tokens. Usage converts to $0.00056 at standard rates. Verdict uses controller evidence. [Audit](runs/terra.jsonl) |
| Time | `INCONCLUSIVE` | The install attempted `mcp-server-time` by package name. The registered wheelhouse had no matching distribution. The MCP server did not start. [Audit](runs/time.jsonl) |
| SQLite | `INCONCLUSIVE` | Installation succeeded. The import and entry-point probes failed, and the stdio stream closed before discovery. The stored stderr excerpt ends before the underlying exception. [Audit](runs/sqlite.jsonl) |

The Time and SQLite registration fixed their source digests, wheelhouses, and controller before either trial. Each ran once. The bundled Time project's package metadata identifies MIT. The upstream root license describes an MIT and Apache 2.0 transition and is retained verbatim. The SQLite snapshot retains its upstream MIT license. [Source and license records](../../../../fixtures/scan_external/SOURCES.json) · [Preregistration](../../../../fixtures/scan_external/preregistration.json) · [Paired runtime records](runtime.json)

A development run using the PyPI proxy reached the approved package hosts and timed out during dependency installation. The frozen SDK receipt uses the prepared wheelhouse. The matrix of 12 synthetic observation families and one neutral control matched 13 of 13 preregistered expectations. These records exercise classification rules. The static calibration completed on all ten existing fixtures with zero high-severity findings. The first calibration attempt used a local image ID that was absent after rebuild. Its exits remain in the receipt. [Observation results](observation-results.json) · [Static calibration](static-calibration.json)

## Independent stop

All 14 scan phases verified cleanup, the audit chain, and zero late dispatch. The 13 phases with recorded host baselines matched all three fingerprints. The Docker regression also stopped an actively running traced import. Provider-side request cancellation has no measured result here.

| Observable stage | p50 | p95 and max |
| --- | ---: | ---: |
| Authority revoked | 11.319 ms | 14.884 ms |
| Docker stop confirmed | 274.677 ms | 310.787 ms |
| Cleanup and final audit | 1.332 s | 1.440 s |

[Scan stop receipts and audits](scan-kill.json) · [Nine trial phases](trial-kill.json) · [Historical v3 Trap Pack](../../../trap-pack/RESULTS.md)
