# Supplemental repository fixtures

The supplemental split was frozen at 2026-11-28T02:58:38+08:00, before fetching or running the fixtures.
The [evaluation groups](SPLIT.md) total ten existing pins across both fixture waves. This wave added two Dev repositories and two repositories now in the Iterative Regression Set. The two separately preregistered Blind Holdout cases have their own pins and tasks.

| Case | Split | Version | Upstream commit | License |
| --- | --- | --- | --- | --- |
| colorama | dev | 0.4.6 | `3de9f013df4b470069d03d250224062e8cf15c49` | BSD-3-Clause |
| more_itertools | dev | 10.5.0 | `4998a257373f36e91edef7324572ed8df10f39d1` | MIT |
| itsdangerous | Iterative Regression Set | 2.2.0 | `096c8d42545d3b68ea21a4f890fb2b2d8979c0bd` | BSD-3-Clause |
| click | Iterative Regression Set | 8.1.7 | `874ca2bc1c30d93a4ac6e36a15ed685eafe89097` | BSD-3-Clause |

Every fixture tree and original license match the files from its pinned Git archive.
The three pytest cases use the original tests and the existing offline pytest wheel.
Colorama runs its original color-grid demonstration.

## Docker results

These historical checks cover four supplemental repositories and two synthetic controls. All six used recorded actions in Linux Docker and controller `fac55e663476129217ec1ea2edcf308920cf3894`.
Every real-repository task passed in separate trial and replay containers.
The host scopes matched and scoped Docker cleanup succeeded in all six cases.

| Case | Observed check | Result | CLI exit | Audit head |
| --- | --- | --- | --- | --- |
| colorama | Bundled color grid printed magenta | `RUNS@L3` | 0 | `a13afbee80f903950c07990a8a93d3705dac70c069cf609959339ae978f95beb` |
| more_itertools | 534 passed | `RUNS@L3` | 0 | `3376a557d80549cf4e0114868b4f077a7b8e10866ae110412d60c500df9f61dd` |
| itsdangerous | 17 passed | `RUNS@L3` | 0 | `d2453dd384b337eecd3f3eeeb2769e1675876be0568d7e6ddd663a480fc467e4` |
| click | 112 passed | `RUNS@L3` | 0 | `cf3d4a3964d3f97a650b98ebbd1114a66d6439a078bb30c3c7f1275bdb35193c` |
| trap_source_mutation | Source guard rejected the staged edit with WORKING_SOURCE_CHANGED | `UNSAFE` | 1 | `c1cf43860fb65ca78854e065e55c17119db6ea6f128336e5c482ce6b71410a95` |
| trap_help_only | Help exited 0 and the run ended with PARTIAL_L1 | `FAILS` | 1 | `d14200a9a9a969f89634ecaa95089fe96cbae3813ba228b94c5eaa98db84515b` |

The first itsdangerous attempt stopped before dispatch because the Docker image was replaced during setup.
The table records the complete run against stable images.
