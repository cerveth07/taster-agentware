# Evaluation split frozen before task execution

- Dev · sampleproject, docopt, six
- Holdout · humanfriendly, pycodestyle, boltons

Dev exercises packaging, dependency installation, and test discovery. The held repositories exercise CLI arguments, an expected nonzero exit, and a pure-Python test suite.

License screening replaced the proposed Dev candidate peppercorn with docopt before any launch. Peppercorn's source uses the Repoze Public License. The published peppercorn wheel is a runtime dependency of sampleproject.

Frozen at 2026-11-28T02:14:41.1684587+08:00 before executing any fixture.
