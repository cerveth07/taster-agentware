# Unified v4 evidence

[Fixed controller](https://github.com/cerveth07/taster-agentware/commit/8d9b95ea0465bf247ebf8e75e185c5e03e6d9c34) · [Source and environment record](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/freeze.json) · [Docker suite](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/docker-suite.json)

The final WSL run recorded 378 passes and one skip. The skipped check is `tests/test_symlink_escape.py::test_windows_junction_has_no_outside_file_projection`. It requires a Windows NTFS junction. All other cases ran in the recorded Linux Docker suite. The initial attempt ended in a pytest output-capture error. The successful repeat used the same controller and disabled output capture. [First log](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/docker-first-attempt.log) · [Successful log](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/docker-pytest.log)

## Timing the independent stop

All measurements start at entry to `external_kill()` on the independent process's monotonic clock. `revoke_ms` ends when dispatch revocation is recorded in `stop.json`. `stop_ms` ends when Docker confirms the labeled containers are stopped. `clean_ms` ends when finalization returns after collecting evidence, cleaning Docker and staging, checking the hash chain, and publishing the result. Values below are milliseconds. The p95 is the nearest-rank percentile.

| Mode | Sample count | Endpoint | p50 (ms) | p95 (ms) | Maximum (ms) |
| --- | ---: | --- | ---: | ---: | ---: |
| trial | 9 | revoke_ms | 13.296 | 27.788 | 27.788 |
| trial | 9 | stop_ms | 661.943 | 762.125 | 762.125 |
| trial | 9 | clean_ms | 2437.303 | 2684.253 | 2684.253 |
| scan | 14 | revoke_ms | 12.150 | 24.540 | 24.540 |
| scan | 14 | stop_ms | 295.857 | 347.209 | 347.209 |
| scan | 14 | clean_ms | 1368.453 | 1511.438 | 1511.438 |

The phase tests hold the controller at each eligible phase, stop it independently, then let the original process resume and finish. The check counts `ACTION_DISPATCHED.monotonic_ns > stop.monotonic_ns` through the end of each sealed audit. All 23 had zero matching entries. In the blocked loopback planner test, the response was held for 3.218 seconds before release. The endpoint was configured to wait at most 20 seconds. [Phase measurements and original audits](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/kill-metrics.json)

The separate hosted Terra run started a controlled workload inside Docker. Docker process output and the audit dispatch both recorded the workload before a second process stopped it. Revocation took 12.928 ms, Docker stop took 242.699 ms, and cleanup took 866.422 ms. It recorded zero late dispatch, zero Docker residue, and no remaining staging paths. The SHA-256 audit verification exited 0. [Live stop record](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/live-midrun-kill.json)

## Outcomes and scope

- [Historical comparison, individual failures, and format counts](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/trial-comparison.json)
- [Preregistered hosted and Static paired outcomes](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/blind-holdout.json)
- [Four defensive Docker observations](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/active-detection.json)
- [External MCP outcomes and recorded diagnostics](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/mcp-reruns.json)
- [Official contextual Trap Pack outcomes](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/trap-pack-live.json)

A fresh clone of public main reached verification in **231.8 seconds**. The measurement started before cloning and ended after SHA-256 audit verification in a new virtual environment and pip cache. The same prepared WSL host already had Docker Engine 29.10.1 and cached base images. First-time image downloads are outside the measured interval. [Setup record](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v4/tests/evidence/v4-final/clean-clone.json)
