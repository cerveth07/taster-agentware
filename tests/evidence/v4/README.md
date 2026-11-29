# Follow a v4 Live run

The `humanfriendly` task asks Taster to convert `7.125 kB` to bytes. In round two, the planner recovered from a missing console command in three requests. The static rules had the same wheelhouse and task contract. They installed the package and tried documented commands without reaching the requested conversion. [Contract](../../../fixtures/tasks/humanfriendly.yaml) · [Static audit](regression/round-2-humanfriendly-static.jsonl)

| Step | What the audit records |
| --- | --- |
| Try the requested conversion | The planner chose `humanfriendly --parse-size 7.125kB`. The console script was absent, so the command exited 127. [Proposal and result](regression/round-2-humanfriendly-live.jsonl#L11-L12) |
| Repair | The planner requested a typed install of the local project. The approved offline install succeeded. [Install action](regression/round-2-humanfriendly-live.jsonl#L16-L17) |
| Retry | The same conversion ran after the install. It exited 0 and printed `7125`. [Trial result](regression/round-2-humanfriendly-live.jsonl#L21-L22) |
| Replay | A new container installed the project and repeated the conversion. It exited 0 and printed `7125` with zero replay model requests. [Replay container](regression/round-2-humanfriendly-live.jsonl#L27) · [Replay result](regression/round-2-humanfriendly-live.jsonl#L31-L35) |
| Finish | Taster recorded `RUNS@L3`, verified cleanup, and matched all three host fingerprints. [Final audit entry](regression/round-2-humanfriendly-live.jsonl#L39) |

The contract checks exit code zero and the stdout substring `7125`. This trial does not require an output file. The audit shows the dispatched actions and returned data. It records no private model reasoning.

Verify the archived chain against the recorded head.

```bash
.venv/bin/taster --no-docker verify-audit \
  tests/evidence/v4/regression/round-2-humanfriendly-live.jsonl \
  --expected-head 0104c7256df688a64d864d27e09b5ccbbbefeff1da5273b7a88801295699469c
```

## Results to examine

- Frozen v4 passed 11 of 15 Live trials and 3 of 15 static trials on five previously used tasks. All trials are included in the [paired manifest](regression.json).
- ItsDangerous failed in all three v4 Live trials. Pytest collected no tests after the project import failed. The planner did not find a working environment within the run budget. [Round three audit](regression/round-3-itsdangerous-live.jsonl#L17-L40)
- In Pycodestyle round three, the dependency install succeeded. The planner repeatedly chose forms rejected by the command policy. The other two rounds used a permitted form and passed. [Round three audit](regression/round-3-pycodestyle-live.jsonl#L10-L24)
- The instrumented v3 Click trial recorded five provider truncations in 11 replies. Its final three replies all ended at the 512-token cap. This is a separate development run. [Diagnostic metadata](v3-click-diagnostic.json)
- Local JSON compatibility mode passed one Pycodestyle task in two model requests. The run used LM Studio on loopback with `TASTER_PLANNER_JSON_SCHEMA=0`. [Usage and audit head](local-compatible-live.json)
- The preregistered blind evaluation belongs to v3. Both enrolled v3 trials were inconclusive. [Historical blind results](../v3/blind/manifest.json)
