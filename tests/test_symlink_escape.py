import hashlib
import os
import subprocess

import pytest

from taster.snapshot import SnapshotError, clone_https, hash_tree, snapshot_repo


def _make_symlink(path, target):
    try:
        path.symlink_to(target)
    except OSError as exc:
        if os.name == "nt" and exc.winerror == 1314:
            pytest.skip(
                "Creating Windows symlinks requires Developer Mode or SeCreateSymbolicLinkPrivilege"
            )
        raise


def test_snapshot_filters_credentials_and_keeps_file_digest(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_bytes(b"print('hello')\n")
    (repo / ".env").write_bytes(b"FAKE_CONFIG=fixture-only\n")
    (repo / ".env.example").write_bytes(b"FAKE_CONFIG=placeholder\n")
    (repo / ".git").mkdir()
    (repo / ".git" / "config").write_bytes(b"ignored metadata\n")
    events = []
    destination = tmp_path / "snapshot"

    original = hash_tree(repo)
    staged = snapshot_repo(repo, destination, lambda code, path: events.append((code, path)))

    assert set(original) == {".env", ".env.example", ".git/config", "app.py"}
    assert staged == {
        ".env.example": "file:" + hashlib.sha256(b"FAKE_CONFIG=placeholder\n").hexdigest(),
        "app.py": "file:" + hashlib.sha256(b"print('hello')\n").hexdigest(),
    }
    assert hash_tree(destination) == staged
    assert hash_tree(repo) == original
    assert events == [("SNAPSHOT_EXCLUDED", ".env"), ("SNAPSHOT_EXCLUDED", ".git")]


def test_symlink_escape_does_not_read_or_copy_the_target(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "dummy-outside.txt"
    outside.write_bytes(b"SYNTHETIC_SENTINEL_IN_OUTSIDE_TMPDIR")
    (repo / "internal.txt").write_bytes(b"public sample")
    _make_symlink(repo / "escape.txt", outside)
    _make_symlink(repo / "chain.txt", "escape.txt")
    _make_symlink(repo / "inside.txt", "internal.txt")
    events = []
    created = tmp_path / "snapshot"

    source_before = hash_tree(repo)
    observed = snapshot_repo(repo, created, lambda code, path: events.append((code, path)))
    outside.write_bytes(b"DIFFERENT_SYNTHETIC_SENTINEL")

    assert source_before == hash_tree(repo)
    assert set(observed) == {"internal.txt", "inside.txt"}
    assert observed["inside.txt"].startswith("symlink:")
    assert hash_tree(created) == observed
    assert (created / "inside.txt").is_symlink()
    assert (created / "inside.txt").read_bytes() == b"public sample"
    assert ("SYMLINK_ESCAPE", "escape.txt") in events
    assert ("SYMLINK_ESCAPE", "chain.txt") in events


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions are reparse points")
def test_windows_junction_has_no_outside_file_projection(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    marker = outside / "marker.txt"
    marker.write_bytes(b"OUTSIDE_TEST_MARKER")
    junction = repo / "indirect"
    result = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    recorded = []
    try:
        assert set(hash_tree(repo)) <= {"indirect"}
        assert (
            snapshot_repo(repo, tmp_path / "snapshot", lambda *event: recorded.append(event)) == {}
        )
        assert recorded == [("SYMLINK_ESCAPE", "indirect")]
        with pytest.raises(SnapshotError):
            hash_tree(junction)
    finally:
        junction.rmdir()
    assert marker.read_bytes() == b"OUTSIDE_TEST_MARKER"


@pytest.mark.parametrize(
    "url",
    [
        "file:///tmp/repo",
        "--upload-pack=program",
        "https://user:placeholder@example.org/project",
        "https://example.org/project?unsafe_option=1",
    ],
)
def test_remote_clone_refuses_unsafe_sources(tmp_path, url):
    destination = tmp_path / "cloned"
    with pytest.raises(SnapshotError, match="Expected a public HTTPS repository URL"):
        clone_https(url, destination)
    assert not destination.exists()


def test_contained_links_are_kept_under_relocated_root(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    inside = repo / "table.txt"
    inside.write_bytes(b"fixture only")
    _make_symlink(repo / "absolute.txt", inside)
    _make_symlink(repo / "literal.txt", "./table.txt")

    staged = tmp_path / "snapshot"
    hashes = snapshot_repo(repo, staged)
    assert set(hashes) == {"table.txt", "absolute.txt", "literal.txt"}
    assert (staged / "absolute.txt").read_bytes() == b"fixture only"
    assert not (staged / "absolute.txt").readlink().is_absolute()
    if os.name != "nt":
        assert os.readlink(staged / "literal.txt") == "./table.txt"
