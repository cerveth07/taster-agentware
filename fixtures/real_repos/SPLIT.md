# Repository evaluation groups

The ten existing pinned repositories consist of five Dev cases and five Iterative Regression Set cases.

- Dev · sampleproject, docopt, six, colorama, more_itertools
- Iterative Regression Set · humanfriendly, pycodestyle, boltons, itsdangerous, click

The first six cases were frozen before execution. Their Dev cases were sampleproject, docopt, and six. Their original holdout cases were humanfriendly, pycodestyle, and boltons. The [supplemental fixtures](SUPPLEMENTAL.md) added two Dev and two original holdout cases. All five original holdout tasks have since been used for iteration. The source manifest retains the original `holdout` split key used by `taster benchmark`.

The two [preregistered Blind Holdout cases](../blind/preregistration.json) are separate from the ten existing pins. Their revisions, task contracts, input files, and licenses were sealed before a single Live attempt per case.

License screening replaced the proposed first-round Dev candidate peppercorn with docopt before any launch. Peppercorn uses the Repoze Public License. Its wheel is a runtime dependency of sampleproject.

The first six assignments were frozen at 2026-11-28T02:14:41.1684587+08:00 before executing any fixture.
