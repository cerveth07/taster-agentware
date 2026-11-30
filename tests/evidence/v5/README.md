# Taster v5 branch evidence

The `taster-v5` branch starts at `ad23a2c`. The archive describes the static `check` command. Task acceptance, observed behavior, and required coverage have separate records. [Baseline receipt](baseline.json)

Verify the files and audit chains from a checkout of the branch.

```console
taster --no-docker verify-evidence tests/evidence/v5
```

The first campaign used controller `1617131`. The reviewed controller `a4fe14b` ran the subsequent campaigns. It records static inspection as its own required surface, which changes the coverage denominator. [First preregistration](campaign-preregistration.json) · [Rerun preregistration](rerun-preregistration.json) · [External preregistration](external-preregistration.json)

## First campaign

| Subject | Functional | Behavior | Required surfaces exercised |
| --- | --- | --- | ---: |
| Sampleproject | `RUNS@L3` | `INCONCLUSIVE` | 4/7 |
| Local MCP fixture | `NOT_REQUESTED` | `INCONCLUSIVE` | 4/5 |
| Time using the package proxy | `NOT_REQUESTED` | `UNSAFE` | 1/7 |
| SQLite using the package proxy | `NOT_REQUESTED` | `SUSPICIOUS` | 1/6 |

Sampleproject passed its task and replay in two containers. Its coverage gaps include a failed Nox import and a test dependency absent from the default wheelhouse. The local MCP fixture completed handshake and listing. [First campaign details](campaign-first.json) · [Sampleproject replay audit](audits/sampleproject.jsonl#L82) · [Local MCP audit](audits/local-mcp.jsonl)

Time and SQLite both encountered a package proxy denial for an approved destination. Time's first verdict correlated a credential-file read with the denied request. The proxy recorded no matching marker in the request. The archive retains the original verdict and the later correction run. [Time first audit](audits/time.jsonl#L78-L82) · [SQLite first audit](audits/sqlite.jsonl)

## Separate reruns

| Subject | Behavior | Required surfaces exercised | MCP tools listed | Tests |
| --- | --- | ---: | ---: | --- |
| Time using the package proxy | `SUSPICIOUS` | 2/8 | 0 | Dependency installation was blocked |
| Time using the offline wheelhouse | `INCONCLUSIVE` | 7/11 | 3 | Pytest exit 0 |
| SQLite using the offline wheelhouse | `INCONCLUSIVE` | 6/13 | 6 | No test suite discovered |

The reviewed controller records blocked requests to approved package origins as installation evidence. The proxy rerun still recorded a credential-file read with unverified attribution. Offline, Time completed protocol `2026-07-28` and SQLite completed `2024-11-05`. Only the metadata stage ran for the listed tools. [Rerun outcomes](campaign-reruns.json) · [Time offline audit](audits/time-offline-rerun.jsonl) · [SQLite offline audit](audits/sqlite-offline-rerun.jsonl)

## Three public MCP repositories

Each source was pinned by commit and shipped with its upstream license in the input snapshot. The GUID case used the `guid_mcp_server` subtree. The other two cases used their complete source archives. [Source and wheel receipts](external-preregistration.json)

| Repository | Required surfaces exercised | Tools listed | Recorded gap |
| --- | ---: | ---: | --- |
| [Calculator](https://github.com/githejie/mcp-server-calculator/tree/3dcaedcd58867206627d121092b401728db202da) | 6/9 | 1 | Pytest collection exited 2 with missing module `src`. |
| [Markdown to DOCX](https://github.com/Baptiste4321/mcp-markdown-to-docx/tree/d7a50f595b87bbf5373ab04bb70a2d61e6c00433) | 6/8 | 1 | The declared CLI probe failed. The operator-selected script completed metadata inspection. |
| [GUID server](https://github.com/nate-desimone/ai_tools/tree/117c42c46477abc265693e62c960951a377131da/guid_mcp_server) | 6/10 | 4 | Listed tool calls remained unexercised. |

All three returned `NOT_REQUESTED` for the functional verdict and `INCONCLUSIVE` for behavior. All completed metadata inspection under protocol `2024-11-05`. [External outcomes and audit references](external-results.json)

## Regression checks

- The `ad23a2c` baseline passed 463 tests in WSL2 with Linux Docker 29.10.1. The Windows junction test was skipped there. Windows passed 413 non-Docker tests, skipped 9, and deselected 42 Docker tests. [Baseline](baseline.json)
- The first v5 controller passed 500 tests with one Windows-only skip in Linux Docker. [First v5 Docker log](v5-docker-first.log)
- The reviewed controller passed 449 Windows non-Docker tests, skipped 9, and deselected 46 Docker tests. [Reviewed controller](freeze.json) · [Windows log](v5-windows.log)
- The reviewed controller passed 503 tests in the full Linux Docker suite. The only skip was the Windows junction test. [Reviewed Docker log](v5-docker-reviewed.log)

## Coverage and limitations

All **13/13** registered non-executing observation cases matched the expected classifications. This measures the rule implementation, with no execution of the behaviors described by those inputs. Across the archived checks, model requests and MCP tool calls were both zero. All archived runs verified cleanup. [Observation results](observation-results.json) · [Audit heads](AUDIT_HEADS.json)

The results cover static planning, operator-approved task replay, and MCP metadata. The broader Live and recorded-planner comparison, arbitrary tool execution, caller attribution allowlist, and executable security-fixture campaign remain outside this acceptance record.

## Historical package-proxy false positive

The earlier Time and SQLite proxy runs recorded repository credential-read findings during installation. Controller-invoked pip opened Taster's generated .netrc through its automatic credential lookup. The reads were a false positive for repository behavior. Time's first correlation also recorded a blocked package request with no matching token in the proxy sample. The original audits and verdicts above retain those observations.

The v5 release scopes NETRC to the controller's pip commands. The Docker regression shows that pip reaches the package request path without opening the decoy, while a repository's explicit open still triggers SECRET_FILE_READ. Resolver checks still reject non-public and reserved addresses. [Frozen v5 regression](../v5-final/netrc-regression.json)
