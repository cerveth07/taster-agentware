from collections import deque

import pytest

from taster.sandbox.docker_runner import (
    WORK_LIMIT,
    CommandResult,
    Docker,
    DockerError,
    ResourceAbuse,
    Sandbox,
)

VANISHED_PYC = (
    "du: cannot access '/work/venv/lib/python3.12/site-packages/pip/__pycache__/"
    "__init__.cpython-312.pyc.135038431562896': No such file or directory\n"
)


def workspace_watchdog(tmp_path, *samples):
    pending = deque(samples)
    timeouts = []

    class DockerSamples(Docker):
        def __init__(self):
            pass

        def run(self, *args, timeout, **kwargs):
            assert args[0] == "exec" and args[-4:] == ("du", "--bytes", "--summarize", "/work")
            timeouts.append(timeout)
            return pending.popleft()

    sandbox = Sandbox(
        DockerSamples(), "a" * 16, tmp_path, tmp_path, tmp_path,
        net_mode="none", image="test",
    )
    sandbox.last_size_check = -10
    return sandbox, timeouts


@pytest.mark.parametrize("size", [1234, WORK_LIMIT + 1])
def test_workspace_resamples_after_a_venv_cache_rename(tmp_path, size):
    partial = CommandResult(1, "1\t/work\n", VANISHED_PYC, 0, False)
    complete = CommandResult(0, f"{size}\t/work\n", "", 0, False)
    sandbox, timeouts = workspace_watchdog(tmp_path, partial, complete)

    if size > WORK_LIMIT:
        with pytest.raises(ResourceAbuse, match="exceeded"):
            sandbox._tick()
    else:
        sandbox._tick()

    assert sandbox.peak_work_bytes == size
    assert len(timeouts) == 2 and 0 < timeouts[1] <= timeouts[0] == 4


@pytest.mark.parametrize(
    "stderr,attempts",
    [(VANISHED_PYC, 2), (VANISHED_PYC + "du: Permission denied\n", 1)],
)
def test_workspace_stops_on_a_failed_resample_or_other_error(tmp_path, stderr, attempts):
    failed = CommandResult(1, "1\t/work\n", stderr, 0, False)
    sandbox, timeouts = workspace_watchdog(tmp_path, failed, failed)

    with pytest.raises(DockerError, match="exit 1"):
        sandbox._tick()

    assert sandbox.peak_work_bytes == 0
    assert len(timeouts) == attempts
