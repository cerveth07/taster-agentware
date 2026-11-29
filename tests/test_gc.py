import pytest

from taster import gc
from taster.kill_switch import RunControl, write_json


def test_gc_retains_active_runs_and_dry_run_retains_evidence(tmp_path, monkeypatch):
    class EmptyDocker:
        def resources(self, *_args):
            return []

        def clean(self, *_args):
            pass

        def release_images(self, *_args):
            pass

        def checked(self, *_args):
            return ""

    monkeypatch.setattr(gc, "Docker", EmptyDocker)
    finished = RunControl.create(tmp_path)
    write_json(finished.result_file, {"verdict": "INCONCLUSIVE"})
    active = RunControl.create(tmp_path)
    result = gc.collect(tmp_path, dry_run=True, keep_runs=0)
    assert result["remove_evidence"] == [finished.run_id]
    assert finished.directory.exists()
    result = gc.collect(tmp_path, dry_run=False, keep_runs=0)
    assert result["remove_evidence"] == [finished.run_id]
    assert not finished.directory.exists()
    assert active.directory.exists()


def test_gc_disallows_negative_retention(tmp_path):
    with pytest.raises(ValueError, match="nonnegative"):
        gc.collect(tmp_path, dry_run=True, keep_runs=-1)
