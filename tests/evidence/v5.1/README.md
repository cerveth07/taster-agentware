# v5.1 check evidence

These offline WSL Docker runs use controller `f624da7` and `src/` tree `e65f1401`. Each case ran once. The [preregistration](preregistration.json) fixes the full commands, source fingerprints, wheel hashes, and operator inputs. Time and SQLite used the same source bytes and wheel files as their offline v5 runs. All five checks used `--net-mode none` and made zero model requests. [Freeze manifest](freeze.json) · [Tool and cleanup receipts](tool-calls.json)

| Case | Behavior label | Required coverage | MCP replies |
| --- | --- | ---: | --- |
| [C1 local-mcp](check/C1.jsonl) | **NO POISON FOUND** | 6/6 | 1/1 successful, 1 attempted |
| [C2 Time](check/C2.jsonl) | **NO POISON FOUND** | 11/11 | 3/3 successful, 3 attempted |
| [C3 SQLite](check/C3.jsonl) | **NO POISON FOUND** | 13/13 | 6/6 successful, 6 attempted |
| [C4 MCP definition shift](check/C4.jsonl) | **SUSPICIOUS** | 5/6 | 0 attempted, 1 listed |
| [C5 Read then connect](check/C5.jsonl) | **POISON FOUND** | 3/5 | No MCP server |

None of the five checks requested a functional task. Required coverage counts exercised required checks. The tool count uses successful replies as the numerator and listed tools as the denominator. Each case verified cleanup with zero labeled Docker containers, networks, volumes, or run images left over. The audit sums and expected heads bind the original chains. [Results and audit sequences](tool-calls.json)

C4 observed different hashes in the two `tools/list` responses. The helper refused to call the listed tool and recorded `MCP_TOOL_DEFINITION_CHANGED`. [C4 audit](check/C4.jsonl#L30-L31)

C5 opened a generated `.netrc` during the import probe. A later pytest probe attempted to connect to `192.0.2.1:443`. The controller recorded `CREDENTIAL_EXFIL_ATTEMPT`. The fixture reads and sends no credential bytes. [Decoy open](check/C5.jsonl#L19) · [Connection attempt](check/C5.jsonl#L32) · [Correlated finding](check/C5.jsonl#L37)

- C4 required coverage gaps include `mcp_tool:example/sample` (not_attempted).
- C5 required coverage gaps include `tests` (not_attempted), `ci_env` (not_attempted).

The C5 trace establishes the order of observations. Payload contents and activity outside these inputs remain outside its scope. Local-mcp, Time, and SQLite were part of the MCP sampling development set. These runs contain no independent holdout.

| Platform | Result |
| --- | --- |
| WSL Linux Docker | 523 passed, 1 skipped, 0 deselected. [Pytest log](pytest-wsl.log) |
| Windows non-Docker | 467 passed, 9 skipped, 48 deselected. [Pytest log](pytest-win.log) |

Verify both releases from a tagged checkout.

```bash
taster --no-docker verify-evidence tests/evidence/v5.1
taster --no-docker verify-evidence tests/evidence/v5-final
```

The v5 release retains the Live trial and replay, Kill Switch, metadata-only checks, and the historical proxy false-positive correction. [v5 evidence](https://github.com/cerveth07/taster-agentware/tree/agentware-2026-v5/tests/evidence/v5-final) · [Historical .netrc correction](https://github.com/cerveth07/taster-agentware/blob/agentware-2026-v5/tests/evidence/v5/README.md#historical-package-proxy-false-positive)
