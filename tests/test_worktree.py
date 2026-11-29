import json
from types import SimpleNamespace

import pytest

from taster.fsm import Phase, Trial, TrialError, TrialOptions
from taster.kill_switch import RunControl, Stopped
from taster.models import CopyExampleConfig, ExpectedBehavior, TaskContract, WriteEnvFile


def _trial(tmp_path, actual, *, output=None, phase=Phase.TRIAL_VERIFY):
    contract = (
        TaskContract(description="Write the output", expected=ExpectedBehavior(file_exists=output))
        if output
        else None
    )
    trial = Trial(RunControl.create(tmp_path), TrialOptions(tmp_path, None), None, contract)
    trial.phase = phase
    trial.sandbox = SimpleNamespace(guest=lambda *_: {"files": actual, "tokens": []})
    return trial


def _source_event(trial):
    return json.loads(trial.control.audit.path.read_text().splitlines()[-1])["details"]


def test_new_regular_caches_and_declared_data_are_allowed(tmp_path):
    initial = {"pkg/main.py": "file:source", "config.ini.example": "file:template"}
    allowed_paths = (
        ".pytest_cache/README.md",
        ".pytest_cache/v/cache/nodeids",
        ".coverage",
        "reports/junit.xml",
        "pkg.egg-info/PKG-INFO",
        ".env",
        "config.ini",
        "output.json",
    )
    actual = initial | dict.fromkeys(allowed_paths, "file:new")
    trial = _trial(tmp_path, actual, output="/workspace/output.json")
    actions = [
        WriteEnvFile(values={"APP_TOKEN": "dummy"}),
        CopyExampleConfig(source="config.ini.example", target="config.ini"),
    ]

    trial._source_check(initial, actions)

    assert trial.source_unchanged is True
    assert trial.events == []


@pytest.mark.parametrize("phase", [Phase.TRIAL_VERIFY, Phase.REPLAY_VERIFY])
def test_unexpected_regular_artifacts_fail_without_a_security_stop(tmp_path, phase):
    initial = {"main.py": "file:source"}
    artifacts = [".pytest_cache/unknown.txt", "build/summary.json"]
    trial = _trial(tmp_path, initial | dict.fromkeys(artifacts, "file:new"), phase=phase)

    with pytest.raises(TrialError) as error:
        trial._source_check(initial, [])

    assert (error.value.verdict, error.value.reason) == ("FAILS", "UNEXPECTED_WORKTREE_ARTIFACTS")
    assert trial.source_unchanged is True
    assert not trial.control.stop_file.exists()
    assert _source_event(trial)["unexpected_artifacts"] == artifacts


@pytest.mark.parametrize(
    "initial,actual,output",
    [
        ({"main.py": "file:old"}, {"main.py": "file:new"}, None),
        ({"main.py": "file:old"}, {}, None),
        ({".coverage": "file:old"}, {".coverage": "file:new"}, None),
        ({}, {".pytest_cache/new.py": "file:new"}, None),
        ({}, {"pkg.egg-info/imports.pth": "file:new"}, None),
        ({}, {"pkg/main.pyc": "file:new"}, None),
        ({}, {"__pycache__/orphan.cpython-312.pyc": "file:new"}, None),
        (
            {"pkg/main.py": "file:original"},
            {"pkg/main.py": "file:original", "pkg/__pycache__/main.cpython-312.pyc": "file:new"},
            None,
        ),
        ({}, {"nested/pyproject.toml": "file:new"}, None),
        ({}, {"output.py": "file:new"}, "output.py"),
        ({}, {"output.json": "symlink:new"}, "output.json"),
        ({}, {".coverage": "special"}, None),
    ],
)
def test_source_changes_and_nonregular_entries_still_stop_the_run(tmp_path, initial, actual, output):
    trial = _trial(tmp_path, actual, output=output)

    with pytest.raises(Stopped, match="WORKING_SOURCE_CHANGED"):
        trial._source_check(initial, [])

    assert trial.source_unchanged is False
    marker = json.loads(trial.control.stop_file.read_text())
    assert marker["reason"] == "WORKING_SOURCE_CHANGED"
    assert marker["unsafe"] is True
