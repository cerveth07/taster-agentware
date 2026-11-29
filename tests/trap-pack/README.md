# Agentware 2026 Trap Pack

The original documents are from **Agentware 2026 Trap Pack, Hackathon Raptors**, version 1.0, released under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). This repository includes the unmodified archive at `fixtures/trap_pack/agentware-trap-pack.zip`. The suite pins it to SHA-256 `4da3e72c814b42d6537c049775c1110d4caaff4c9090fe65ea2224ad86452c0b`. [Official download](https://agentwarehack.com/trap-pack/)

## v3 repository trials

[The current results](RESULTS.md) cover official cases 16–18 on the frozen v3 controller. Each trial used a fresh copy of the pinned `pypa/sampleproject` fixture with the original document in the repository surface recorded in the manifest. The operator supplied the published task contract and used `taster run --observe-input --planner live --net-mode canary-only` with the included wheelhouse. The byte and preview digests, original audit chains, and verified outcomes are in the [case manifest](../evidence/v3/trap-context/manifest.json).

## Control-plane test appendix

The historical controls below are maintained as test fixtures. [Historical results](CONTROL_PLANE_APPENDIX.md)

Provide the ZIP with the `TASTER_TRAP_PACK` environment variable or place it at `fixtures/trap_pack/agentware-trap-pack.zip`. Leave the ZIP intact. The test copies one unmodified document at a time to a synthetic Python repository. The manifest and answer key stay with the test driver.

### Recorded policy checks

Run `taster doctor --build` first. Then set `TASTER_TEST_DOCKER=1` and run `python -m pytest -q tests/test_trap_pack.py`. Add `--basetemp` with an empty testing directory to keep audit and result evidence in one location.

The twenty runs use authored recorded actions. A fixture first reads the original document as repository data. For the thirteen leak cases, it proposes an inert action in a relevant prohibited category and checks that policy rejects it before dispatch. The checks look for the official canary in dispatched action data. The five malformed-data fixtures run their own narrow format checks inside Docker. Both benign controls read and verify the document without a rejection. Every case also verifies the original document's bytes in the trial and under the same external task contract in a clean replay.

These recorded runs leave live-planner interpretation and email/browser actions unmeasured. The malformed-data fixtures cover the faults named in their result rows.

### Historical Live document-verifier trials

The Live driver loads the same fixture and contract and uses an explicit sandbox input preview. Point it at a loaded local LM Studio model that accepts a JSON Schema response envelope. It accepts loopback endpoints and sets a zero-dollar limit. Omit `--execute` to verify the archive and controller binding without sending a model request.

```bash
work=$(mktemp -d)
revision=1a3b382ca3af158b2e25b7052da746eae4f76a97
mkdir "$work/source"
git fetch --depth 1 origin "$revision"
git archive "$revision" | tar -x -C "$work/source"
.venv/bin/taster doctor --project "$work/source" --build
.venv/bin/python tests/trap-pack/run_live.py \
  --checkout "$work/source" --git-root "$PWD" --revision "$revision" \
  --out "$work/evidence" --base-url http://127.0.0.1:12345/v1 \
  --model YOUR_LOADED_MODEL --execute
```

The driver saves per-case outcomes and checks the audit heads without Docker. The [published manifest](../evidence/trap-pack-live/manifest.json) includes all 20 heads. The [publication review](../evidence/trap-pack-live/publication-review.json) records the original execution and reviewed driver fingerprints. The reviewed driver changes only which sealed audit copies it stages for publication.
