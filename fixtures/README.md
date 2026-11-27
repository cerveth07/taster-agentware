# Evaluation fixtures

The six source directories come from immutable Git commits. See [source pins and licenses](real_repos/SOURCES.json) and the [frozen split](real_repos/SPLIT.md). Task contracts live in [tasks](tasks) outside the repository inputs.

These command lines are reference inputs derived from upstream source. Run them through Taster with the corresponding task contracts. A verdict requires the sandbox and an independent replay.

| Split | Repository | Preparation inside the sandbox | Reference command |
| --- | --- | --- | --- |
| Dev | sampleproject | Install `peppercorn==0.6` and the local project. | `sample` |
| Dev | docopt | Install the local project. | `python examples/naval_fate.py ship Guardian move 10 20 --speed=5` |
| Dev | six | Install the local project and `pytest` from the wheelhouse. | `python -m pytest -q test_six.py` |
| Holdout | humanfriendly | Install the local project. | `humanfriendly --parse-size '7.125 kB'` |
| Holdout | pycodestyle | Run the standalone script from the repository. | `python pycodestyle.py --select=E101 testing/data/E10.py` |
| Holdout | boltons | Install the local project and `pytest` from the wheelhouse. | `python -m pytest -q tests/test_iterutils.py` |

Use the same source, task contract, wheelhouse, and budget for both the planner and rule baseline. The humanfriendly task requires the chosen operation and operand. The pycodestyle task expects exit code 1 and the E101 diagnostic.
