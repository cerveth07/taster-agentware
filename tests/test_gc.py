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


def test_build_cache_cleanup_is_explicit_and_dry_run_never_prunes(tmp_path, monkeypatch):
    calls = []

    class Docker:
        def checked(self, *args, **kwargs):
            calls.append((args, kwargs))
            return "reclaimed"

    monkeypatch.setattr(gc, "Docker", Docker)
    assert "build_cache" not in gc.collect(tmp_path, dry_run=False)
    assert gc.collect(tmp_path, dry_run=True, prune_build_cache=True)["build_cache"] == {"pruned": False}
    assert calls == []
    result = gc.collect(tmp_path, dry_run=False, prune_build_cache=True)
    assert result["build_cache"] == {"pruned": True, "summary": "reclaimed"}
    assert calls == [(("builder", "prune", "--force"), {"timeout": 120})]
