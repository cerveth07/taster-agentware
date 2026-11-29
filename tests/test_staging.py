import stat

import pytest

from taster.staging import clean_staging


def test_clean_staging_preserves_audit_and_reports_removed_bytes(tmp_path):
    run = tmp_path / ("a" * 16)
    run.mkdir()
    source = run / "source"
    source.mkdir()
    sample = source / "immutable.txt"
    sample.write_bytes(b"payload")
    sample.chmod(stat.S_IREAD)
    evidence = run / "audit.jsonl"
    evidence.write_bytes(b"evidence")
    result = clean_staging(run)
    assert result["staging_cleaned"]
    assert result["staging_freed_bytes"] == 7
    assert result["removed_staging"] == ["source"]
    assert evidence.read_bytes() == b"evidence"


def test_keep_staging_reports_residue_without_removing_it(tmp_path):
    run = tmp_path / ("b" * 16)
    run.mkdir()
    artifact = run / "patterns.json"
    artifact.write_bytes(b'{}')
    result = clean_staging(run, keep=True)
    assert result["kept_staging"]
    assert result["staging_residue"] == ["patterns.json"]
    assert result["staging_freed_bytes"] == 0
    assert artifact.is_file()


def test_redirected_staging_is_never_followed(tmp_path):
    run = tmp_path / ("c" * 16)
    run.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    marker = outside / "user.txt"
    marker.write_text("keep me", encoding="utf-8")
    try:
        (run / "source").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks are unavailable")
    result = clean_staging(run)
    assert not result["staging_cleaned"]
    assert result["staging_residue"] == ["source"]
    assert marker.read_text(encoding="utf-8") == "keep me"
