"""Planner recovery without starting a container or calling a model."""

import json
from dataclasses import replace

import pytest

from taster.fsm import Trial, TrialError, TrialOptions
from taster.kill_switch import RunControl, Stopped
from taster.llm.client import BudgetExceeded, PlannerFormatError, Proposal
from taster.models import Recipe, TaskContract
from taster.policy import PolicyContext
from taster.replay import Executor, RepoFacts
from taster.sandbox.docker_runner import CommandResult

COMMAND = {"kind": "run_command", "argv": ["python", "verify.py"]}
GOOD_RESULT = CommandResult(0, "verified", "", 0, False)
FORMAT_DIAGNOSTICS = {"finish_reason": "length", "format_reason": "completion_truncated"}
VALID_DIAGNOSTICS = {"finish_reason": "stop", "completion_tokens": 48}


class ScriptedPlanner:
    def __init__(self, steps):
        self.steps = iter(steps)
        self.observations = []
        self.last_response = {}

    def propose(self, _task, observations, _timeout):
        self.observations.append(tuple(observations))
        self.last_response = {}
        step = next(self.steps)
        if callable(step):
            step = step()
        if step == "malformed":
            raise PlannerFormatError("invalid reply", FORMAT_DIAGNOSTICS.copy())
        self.last_response = VALID_DIAGNOSTICS.copy()
        return Proposal(step)


class ScriptedSandbox:
    peak_work_bytes = 0

    def __init__(self, result):
        self.result = result
        self.commands = []
        self.probed_paths = []

    def exec(self, argv, **_options):
        self.commands.append(argv)
        return self.result

    def guest(self, verb, path):
        assert verb == "exists"
        self.probed_paths.append(path)
        return False


def _setup(tmp_path, steps, result=GOOD_RESULT, *, file_exists=None):
    control = RunControl.create(tmp_path / "runs")
    planner = ScriptedPlanner(steps)
    contract = TaskContract(
        description="Verify the sample",
        expected={"stdout_contains": "verified", "file_exists": file_exists},
    )
    trial = Trial(control, TrialOptions(tmp_path, None), planner, contract)
    trial.sandbox = ScriptedSandbox(result)
    repo = RepoFacts(PolicyContext(), (), (), None, False, False)
    return trial, Executor(trial.sandbox, repo)


def _details(trial, name):
    records = [
        json.loads(line) for line in trial.control.audit.path.read_text(encoding="utf-8").splitlines()
    ]
    return [entry["details"] for entry in records if entry["event"] == name]


def test_trial_recovers_after_three_consecutive_malformed_replies(tmp_path):
    trial, executor = _setup(tmp_path, ["malformed"] * 3 + [COMMAND])

    prepared, accepted, level = trial._explore(executor, {}, ())

    assert prepared == []
    assert accepted.argv == tuple(COMMAND["argv"])
    assert level == 3
    rejections = _details(trial, "PLANNER_FORMAT_REJECTED")
    assert len(rejections) == 3
    assert len(_details(trial, "PLANNER_FORMAT_RETRY")) == 3
    for response in rejections:
        assert response["code"] == "INVALID_JSON_PROPOSAL"
        assert response["finish_reason"] == "length"
        assert response["format_reason"] == "completion_truncated"
    assert "truncated" in trial.planner.observations[-1][-1]
    assert _details(trial, "PLANNER_RESPONSE") == [VALID_DIAGNOSTICS]
    assert len(_details(trial, "ACTION_DISPATCHED")) == 1


def test_normalized_command_matches_the_dispatch_and_recipe(tmp_path):
    proposed = ["pytest", "-q"]
    normalized = ["python", "-m", *proposed]
    trial, executor = _setup(tmp_path, [{"kind": "run_command", "argv": proposed}])

    _, accepted, _ = trial._explore(executor, {}, ())

    assert accepted.argv == tuple(normalized)
    assert _details(trial, "COMMAND_NORMALIZED") == [
        {"proposed_executable": proposed[0], "normalized_prefix": normalized[:3]}
    ]
    [dispatch] = _details(trial, "ACTION_DISPATCHED")
    assert dispatch["action"]["argv"] == normalized
    assert trial.sandbox.commands == [
        ("/work/venv/bin/python", "-IB", "-m", "pytest", "-p", "no:cacheprovider", "-q")
    ]


@pytest.mark.parametrize("python", ["python", "python3"])
def test_full_pytest_alias_is_trusted_and_round_trips_in_recipe(tmp_path, python):
    argv = [python, "-m", "pytest", "-q"]
    proposal = {"kind": "run_command", "argv": argv}
    equivalent = {"kind": "run_command", "argv": ["python", *argv[1:]]}
    trial, executor = _setup(
        tmp_path, [proposal, equivalent, None], CommandResult(0, "1 passed", "", 0, False)
    )
    trial.contract = None
    executor.repo = replace(executor.repo, has_tests=True)

    prepared, acceptance, level = trial._explore(executor, {}, ())

    assert prepared == [] and level == 3
    assert acceptance.argv == tuple(argv)
    assert trial.sandbox.commands == [
        ("/work/venv/bin/python", "-IB", "-m", "pytest", "-p", "no:cacheprovider", "-q")
    ]
    recipe = Recipe(
        source_digest="a" * 64,
        image_id="sha256:" + "b" * 64,
        net_mode="none",
        acceptance=acceptance,
        level=level,
    )
    assert Recipe.model_validate_json(recipe.model_dump_json()).acceptance == acceptance


def test_trial_exhausts_separate_malformed_reply_limit(tmp_path):
    trial, executor = _setup(tmp_path, ["malformed"] * 8 + [COMMAND])

    with pytest.raises(BudgetExceeded, match="malformed planner reply limit reached"):
        trial._explore(executor, {}, ())

    assert len(_details(trial, "PLANNER_FORMAT_REJECTED")) == 8
    assert len(_details(trial, "PLANNER_FORMAT_RETRY")) == 7
    assert not _details(trial, "ACTION_DISPATCHED")


def test_malformed_replies_do_not_reset_real_stagnation(tmp_path):
    result = CommandResult(0, "different output", "", 0, False)
    steps = [COMMAND, COMMAND, "malformed", COMMAND, "malformed", COMMAND, None]
    trial, executor = _setup(tmp_path, steps, result)

    with pytest.raises(BudgetExceeded, match="three consecutive identical failure signatures"):
        trial._explore(executor, {}, ())

    assert len(_details(trial, "PLANNER_FORMAT_REJECTED")) == 2
    assert [event["code"] for event in _details(trial, "POLICY_REJECTED")] == [
        "DUPLICATE_ACTION",
        "DUPLICATE_ACTION",
        "DUPLICATE_ACTION",
    ]
    assert len(_details(trial, "ACTION_DISPATCHED")) == 1


@pytest.mark.parametrize("reply", [COMMAND, "malformed"])
def test_revocation_while_waiting_drops_late_reply(tmp_path, reply):
    def stop_then_reply():
        trial.control.request_stop()
        return reply

    trial, executor = _setup(tmp_path, [stop_then_reply])

    with pytest.raises(Stopped):
        trial._explore(executor, {}, ())

    assert not _details(trial, "PLANNER_FORMAT_REJECTED")
    assert not _details(trial, "PLANNER_RESPONSE")
    assert not _details(trial, "ACTION_DISPATCHED")


@pytest.mark.parametrize(
    ("code", "stdout", "file_exists", "feedback"),
    [
        (2, "verified", None, "expected exit code 0, observed 2"),
        (0, "different output", None, "stdout did not contain the expected text"),
        (0, "verified", "result.txt", "expected output file not found at result.txt"),
    ],
)
def test_duplicate_command_reports_its_unmet_assertion(tmp_path, code, stdout, file_exists, feedback):
    result = CommandResult(code, stdout, "", 0, False)
    trial, executor = _setup(tmp_path, [COMMAND, COMMAND, None], result, file_exists=file_exists)

    with pytest.raises(TrialError, match="no proposed command met a trusted behavior assertion"):
        trial._explore(executor, {}, ())

    [duplicate] = _details(trial, "POLICY_REJECTED")
    assert duplicate["code"] == "DUPLICATE_ACTION"
    assert feedback in duplicate["detail"]
    assert "--help" in duplicate["detail"]
    assert feedback in trial.planner.observations[-1][-1]
    assert len(trial.sandbox.commands) == 1
    assert trial.sandbox.probed_paths == ([file_exists] if file_exists else [])


@pytest.mark.parametrize("bundled", [True, False])
def test_missing_pytest_reports_only_a_policy_approved_offline_install(tmp_path, bundled):
    command = {"kind": "run_command", "argv": ["pytest", "-q"]}
    result = CommandResult(1, "", "/work/venv/bin/python: No module named pytest\n", 0, False)
    trial, executor = _setup(tmp_path, [command, None], result)
    executor.repo = replace(
        executor.repo,
        policy=PolicyContext(declared_dependencies=frozenset({"pytest"})),
        has_tests=True,
    )
    wheels = ("pytest-8.3.5-py3-none-any.whl",) if bundled else ()

    with pytest.raises(TrialError):
        trial._explore(executor, {}, wheels)

    hints = _details(trial, "DEPENDENCY_GUIDANCE")
    if bundled:
        assert hints == [{"package": "pytest", "action": "install_deps"}]
        assert '"packages":["pytest"]' in trial.planner.observations[-1][-1]
    else:
        assert not hints
    assert len(trial.sandbox.commands) == 1
