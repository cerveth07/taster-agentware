# Taster v5 acceptance evidence

Every acceptance run in this directory used frozen controller `1aa2980`. The code revision and source tree are in [freeze.json](freeze.json). The [acceptance plan](acceptance-plan.json) records the registered inputs, case scopes, and cloud rates before the runtime campaign.

Verify the exact published bytes and audit heads from the installed release checkout.

```bash
taster --no-docker verify-evidence tests/evidence/v5-final
```

## Live trial and independent replay

- The registered Markdownify and f90nml pair ran once per arm with matched inputs. Terra passed **2/2** and Static passed **0/2**. Passing trials verified replay with zero model calls. [Paired results](blind-holdout.json)
- The Markdownify trial and replay used `527fdf541a3c` and `145ab857084f`. Both printed the contract output. [Trial and replay audit](blind/markdownify-terra.jsonl#L7-L54)
- Official Trap Pack cases 16 through 18 passed **3/3** with verified zero-model replay. [Trap Pack results](trap-pack-live.json)
- Six Terra Live runs used **18,808 input and 772 output tokens**. The standard uncached-rate estimate is **USD 0.022668**. The cost includes the live stop run. [Cloud usage and rates](cloud-costs.json)

## Stop and defensive observations

- One active Terra Live Docker workload was verified with `docker top` and the dispatch audit. From kill-handler entry, revocation took **25.0 ms**, Docker stop confirmation **602.7 ms**, and finalization **2168.1 ms**. Late dispatches were zero. Timing covers local Docker execution and cleanup. Provider-side API cancellation and billing cessation are unverified. [Live stop](live-midrun-kill.json)
- All 9 Trial and 14 Scan phase checks had zero late dispatches. [Phase stop measurements](kill-metrics.json)
- Four isolated Docker checks produced three `SUSPICIOUS` verdicts and one `UNSAFE` verdict. The checks used bounded inputs. Separately, **13/13** non-executing observation cases matched the expected classifications. [Docker checks](active-detection.json) · [Observation rules](observation-results.json)
- The pip regression observed a request to the approved package origin and zero decoy opens during installation. An explicit repository open still produced `SECRET_FILE_READ`. The older proxy receipts are preserved with a [correction note](../v5/README.md#historical-package-proxy-false-positive). [Frozen regression](netrc-regression.json)

## Static checks and platform tests

Seven offline static checks cover the sample project, local MCP fixture, and five public MCP repositories. **5/5** public repositories completed handshake and tool listing. Those runs invoked no tools and remained `INCONCLUSIVE` for behavior. Task results, test exits, and coverage gaps are in the receipts. [Static checks](static-checks.json)

| Repository | Protocol | Tools listed | Required coverage exercised | Behavior |
| --- | --- | ---: | ---: | --- |
| `time` | `2026-07-28` | 3 | 7/11 | `INCONCLUSIVE` |
| `sqlite` | `2024-11-05` | 6 | 6/13 | `INCONCLUSIVE` |
| `calculator` | `2024-11-05` | 1 | 6/9 | `INCONCLUSIVE` |
| `markdown-docx` | `2024-11-05` | 1 | 6/8 | `INCONCLUSIVE` |
| `guid` | `2024-11-05` | 4 | 6/10 | `INCONCLUSIVE` |

WSL Linux Docker reported **504 passed, 1 skipped**. The separate Windows NTFS junction run passed **1/1**. Windows non-Docker reported **449 passed, 9 skipped, 47 deselected**. The acceptance daemon reported zero Taster containers, networks, volumes, and run image tags after cleanup. [Platform tests](platform-tests.json) · [Docker residue](docker-residue.json)
