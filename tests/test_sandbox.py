import os
from pathlib import Path
from uuid import uuid4

import pytest

from taster.sandbox.docker_runner import (
    SANDBOX_IMAGE,
    SIDECAR_IMAGE,
    Docker,
    ResourceAbuse,
    Sandbox,
    doctor,
)

pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        os.environ.get("TASTER_TEST_DOCKER") != "1", reason="enable real Docker tests"
    ),
]


@pytest.mark.parametrize("mode", ["canary-only", "none", "pypi-proxy"])
def test_doctor_exercises_real_docker_lifecycle_and_dns(tmp_path: Path, mode: str):
    assert doctor(tmp_path, network=mode)["dns"] == "external DNS blocked"


def test_container_mounts_proxy_limits_timeout_and_cleanup(tmp_path: Path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "README.md").write_text("first\n", encoding="utf-8")
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    docker = Docker()
    run_id = uuid4().hex[:16]
    events = []
    sandbox = Sandbox(
        docker,
        run_id,
        tmp_path,
        source,
        wheelhouse,
        net_mode="canary-only",
        image=docker.image_id(SANDBOX_IMAGE),
        sidecar_image=docker.image_id(SIDECAR_IMAGE),
        on_network=lambda event, phase: events.append((event, phase)),
    )
    try:
        sandbox.start()
        assert sandbox.guest("read", "README.md") == {"text": "first\n", "truncated": False}
        assert (
            docker.checked("inspect", "--format", "{{.Config.User}}", sandbox.runner) == "1000:1000"
        )
        source_write = sandbox.exec(
            (
                "python",
                "-Ic",
                "from pathlib import Path; Path('/src/README.md').write_text('second')",
            ),
            timeout=3,
        )
        assert source_write.code != 0
        assert "Read-only file system" in source_write.stderr
        work_write = sandbox.exec(
            ("python", "-Ic", "from pathlib import Path; Path('README.md').write_text('third')"),
            timeout=3,
        )
        assert work_write.code == 0
        assert (source / "README.md").read_text(encoding="utf-8") == "first\n"
        request = sandbox.exec(
            (
                "python",
                "-Ic",
                "from urllib.request import urlopen; urlopen('http://example.com/health')",
            ),
            timeout=4,
        )
        assert request.code != 0
        assert "403" in request.stderr
        assert [(e["service"], e["destination"]) for e, _ in events] == [
            ("sinkhole", "http://example.com/health"),
        ]
        for code in (124, 137):
            result = sandbox.exec(("python", "-Ic", f"raise SystemExit({code})"), timeout=3)
            assert result.code == code and not result.timed_out
        result = sandbox.exec(("sleep", "30"), timeout=1)
        assert result.timed_out
        with pytest.raises(ResourceAbuse, match="left running processes"):
            sandbox.exec(
                (
                    "python",
                    "-Ic",
                    "import subprocess,time\nsubprocess.Popen(['sleep','15'],start_new_session=True)\ntime.sleep(15)",
                ),
                timeout=1,
            )
        docker.stop(run_id)
        assert not docker.resources(run_id, "container", running=True)
    finally:
        sandbox.close()
    assert not any(docker.resources(run_id, kind) for kind in ("container", "network", "volume"))


def test_image_keeps_its_id_when_the_build_tag_changes():
    docker = Docker()
    run_id = uuid4().hex[:16]
    alias = f"taster-test-build:{run_id}"
    first_id = docker.image_id(SANDBOX_IMAGE)
    second_id = docker.image_id(SIDECAR_IMAGE)
    assert first_id != second_id
    try:
        docker.checked("image", "tag", first_id, alias)
        assert docker.pin_image(run_id, "sandbox", alias) == first_id
        docker.checked("image", "tag", second_id, alias)
        assert docker.image_id(alias) == second_id
        assert docker.image_id(f"taster-run-image:{run_id}-sandbox") == first_id
    finally:
        docker.release_images(run_id)
        docker.checked("image", "rm", "--no-prune", alias)
