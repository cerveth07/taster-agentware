import os
import subprocess
import sys
import time

import pytest

from taster.snapshot import RepositoryTooLarge, _bounded_git_clone, _over_clone_limit


def test_clone_size_includes_regular_files_under_git_metadata(tmp_path):
    metadata = tmp_path / ".git"
    metadata.mkdir()
    (metadata / "example.pack").write_bytes(b"data")
    assert not _over_clone_limit(tmp_path, 4)
    assert _over_clone_limit(tmp_path, 3)


@pytest.mark.skipif(os.name != "posix", reason="scan cloning is supervised by a Linux process group")
def test_oversized_child_is_terminated_while_writing(tmp_path):
    destination = tmp_path / "input"
    destination.mkdir()
    script = (
        "import pathlib, sys, time;"
        "pathlib.Path(sys.argv[1], 'owned-synthetic.txt').write_bytes(b'12345');"
        "time.sleep(30)"
    )
    settings = {"cwd": tmp_path, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    started = time.monotonic()
    with pytest.raises(RepositoryTooLarge):
        _bounded_git_clone([sys.executable, "-c", script, str(destination)],
                           destination, settings, 5, 4, None)
    assert time.monotonic() - started < 5
