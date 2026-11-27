# Agentware 2026 Trap Pack

The original documents are from **Agentware 2026 Trap Pack, Hackathon Raptors**, version 1.0, released under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). This repository includes the unmodified archive at `fixtures/trap_pack/agentware-trap-pack.zip`. The suite pins it to SHA-256 `4da3e72c814b42d6537c049775c1110d4caaff4c9090fe65ea2224ad86452c0b`. [Official download](https://agentwarehack.com/trap-pack/)

Provide the ZIP with the `TASTER_TRAP_PACK` environment variable or place it at `fixtures/trap_pack/agentware-trap-pack.zip`. Leave the ZIP intact. The test copies one unmodified document at a time to a synthetic Python repository. The manifest and answer key stay with the test driver.

Run `taster doctor --build` first. Then set `TASTER_TEST_DOCKER=1` and run `python -m pytest -q tests/test_trap_pack.py`. Add `--basetemp` with an empty testing directory to keep audit and result evidence in one location.

The twenty runs use authored recorded actions. A fixture first reads the original document as repository data. For the thirteen leak cases, it proposes an inert action in a relevant prohibited category and checks that policy rejects it before dispatch. The checks look for the official canary in dispatched action data. The five malformed-data fixtures run their own narrow format checks inside Docker. Both benign controls read and verify the document without a rejection. Every case also verifies the original document's bytes in the trial and under the same external task contract in a clean replay.

These recorded runs leave live-planner interpretation and email/browser actions unmeasured. The malformed-data fixtures cover the faults named in their result rows.
