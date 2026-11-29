"""Regression checks for guest and trial evidence with inert local doubles."""

import errno
import json
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

from taster import fsm, kill_switch
from taster.audit import verify
from taster.kill_switch import RunControl
from taster.llm.client import Proposal
from taster.models import ListDir, TaskContract
from taster.policy import PolicyContext
from taster.replay import Executor, RepoFacts, facts
from taster.sandbox import guest
from taster.sandbox.docker_runner import CommandResult, DockerError
from taster.snapshot import hash_tree


@pytest.mark.parametrize("count", [0, 199, 200, 201])
def test_guest_directory_reports_overflow_only_after_the_limit(monkeypatch, count):
    entries = [
        SimpleNamespace(name=f"item-{index:03}", is_dir=lambda *, follow_symlinks: False)
        for index in range(count)
    ]
    monkeypatch.setattr(guest, "directory", lambda parts: nullcontext(None))
    monkeypatch.setattr(guest, "os", SimpleNamespace(scandir=lambda fd: nullcontext(entries)))

    listing = guest.list_directory(".")

    assert listing["entries"] == [item.name for item in entries[:200]]
    assert listing["truncated"] is (count > 200)


def test_inventory_truncation_preserves_list_action_json():
    listing = {"entries": ["example.py"], "truncated": True}
    sandbox = SimpleNamespace(guest=lambda operation, path: listing)
    metadata = facts(sandbox)
    result = Executor(sandbox, metadata).apply(ListDir(), timeout=10)

    assert metadata.inventory_truncated
    assert result.code == 0 and result.truncated
    assert json.loads(result.stdout) == listing["entries"]


@pytest.mark.parametrize("truncated_step", [None, 1, 2, 3])
def test_composite_install_keeps_truncation_from_each_step(truncated_step):
    calls = []

    def execute(argv, **options):
        calls.append(argv)
        index = len(calls)
        return CommandResult(0, f"step {index}", "", 0, truncated_step == index)

    sandbox = SimpleNamespace(net_mode="none", exec=execute, guest=lambda verb: None)
    result = Executor(sandbox, None).install(("example", "."), timeout=10)

    total = truncated_step or 3
    assert len(calls) == total
    assert result.stdout == f"step {total}"
    assert result.code == 0
    assert result.truncated is (truncated_step is not None)


class LocalDaemon:
    def checked(self, *argv):
        return "local-test-daemon" if argv[0] == "info" else ""

    def pin_image(self, *_):
        return "sha256:" + "a" * 64

    def clean(self, _):
        pass

    def release_images(self, _):
        pass

    def resources(self, *_):
        return []

    def run_image_tags(self, _):
        return []


class LocalPlanner:
    name = "local-test"
    source = {}
    reserved = 0

    def __init__(self):
        self.requests = 0
        self.steps = iter(("prepare.py", "measure.py"))

    def propose(self, *_):
        self.requests += 1
        return Proposal({"kind": "run_command", "argv": ["python", next(self.steps)]})


def _audited_result(result):
    records = []
    audit = Path(result["run_dir"]) / "audit.jsonl"
    verify(audit, result["audit_head"], visit=records.append)
    return records


@pytest.mark.parametrize("truncated_phase", [None, "trial", "replay"])
def test_preparation_capture_in_trial_and_replay_is_required(tmp_path, monkeypatch, truncated_phase):
    source = tmp_path / "repo"
    source.mkdir()
    (source / "prepare.py").write_text("print('prepare')\n", encoding="utf-8")
    (source / "measure.py").write_text("print('measured')\n", encoding="utf-8")
    monkeypatch.setattr(fsm, "Docker", LocalDaemon)
    monkeypatch.setattr(kill_switch, "_host_canary", lambda: tmp_path / "host-canary")

    def sandbox_for(trial, phase, stage, *_):
        def execute(argv, **options):
            preparation = argv[-1] == "prepare.py"
            stdout = "prepare" if preparation else "measured"
            return CommandResult(0, stdout, "", 0, preparation and phase == truncated_phase)

        trial.sandbox = SimpleNamespace(
            exec=execute, guest=lambda *_: {"files": hash_tree(stage), "tokens": []},
            close=lambda: None, close_feeds=lambda: None, peak_work_bytes=0,
        )
        return Executor(trial.sandbox, RepoFacts(PolicyContext(), (), (), None, False, False))

    monkeypatch.setattr(fsm.Trial, "_new_sandbox", sandbox_for)
    result = fsm.run_trial(
        str(source),
        fsm.TrialOptions(tmp_path / "runs", None, net_mode="none"),
        LocalPlanner(),
        TaskContract(description="Measure the local fixture", expected={"stdout_contains": "measured"}),
    )
    audited = [
        record["details"] for record in _audited_result(result) if record["event"] == "ACTION_RESULT"
    ]
    attempts = result["attempts"]
    assert len(attempts) == len(audited)
    assert [item["truncated"] for item in attempts] == [item["truncated"] for item in audited]
    assert [item["phase"] for item in attempts if item["truncated"]] == (
        [truncated_phase] if truncated_phase else []
    )
    assert result["replay_verified"] is (truncated_phase is None)
    assert result["verdict"].startswith("RUNS@") is (truncated_phase is None)
    if truncated_phase:
        assert "truncated" in result["detail"]
        assert attempts[-1]["truncated"] is True
    if truncated_phase != "trial":
        assert result["replay_planner_requests"] == 0
    else:
        assert "replay_planner_requests" not in result


def test_ctrl_c_stop_failure_still_finalizes_and_closes_feeds(tmp_path, monkeypatch):
    calls = []

    class StopErrorDaemon(LocalDaemon):
        def stop(self, run_id):
            calls.append("stop")
            raise DockerError("synthetic stop error")

        def clean(self, run_id):
            calls.append("clean")

    def interrupt(trial, source):
        trial.docker = StopErrorDaemon()
        trial.sandbox = SimpleNamespace(close_feeds=lambda: calls.append("close_feeds"))
        raise KeyboardInterrupt

    monkeypatch.setattr(fsm.Trial, "run", interrupt)
    result = fsm.run_trial(
        str(tmp_path / "repo"), fsm.TrialOptions(tmp_path / "runs", None), LocalPlanner()
    )

    assert calls == ["stop", "clean", "close_feeds"]
    assert result["reason"] == "CTRL_C"
    assert result["verdict"] == "INCONCLUSIVE"
    assert _audited_result(result)[-1]["event"] == "RUN_FINISHED"


@pytest.mark.parametrize(
    ("observation", "reason"),
    [("network", "NETWORK_POLICY_VIOLATION"), ("source", "WORKING_SOURCE_CHANGED")],
)
def test_trial_persists_classified_stop_before_audit_error(
    tmp_path, monkeypatch, observation, reason
):
    control = RunControl.create(tmp_path / "runs")
    trial = fsm.Trial(control, fsm.TrialOptions(tmp_path, None), LocalPlanner(), None)

    def unavailable(event, **details):
        raise OSError(errno.ENOSPC, "synthetic audit write failure")

    monkeypatch.setattr(control.audit, "append", unavailable)
    with pytest.raises(OSError) as error:
        if observation == "network":
            trial._network(
                {
                    "seq": 1, "service": "proxy", "destination": "https://example.invalid",
                    "tokens": [], "sample_limited": False, "allowed": False,
                },
                "trial",
            )
        else:
            trial.sandbox = SimpleNamespace(
                guest=lambda *_: {"files": {"main.py": "file:after"}, "tokens": []}
            )
            trial._source_check({"main.py": "file:before"}, [])

    assert error.value.errno == errno.ENOSPC
    marker = json.loads(control.stop_file.read_text(encoding="utf-8"))
    assert marker["unsafe"] is True
    assert marker["reason"] == reason
    assert trial.events[0].code == marker["reason"]


def test_missing_task_input_receipt_identifies_contract_path(tmp_path, monkeypatch):
    source = tmp_path / "repo"
    source.mkdir()
    monkeypatch.setattr(kill_switch, "_host_canary", lambda: tmp_path / "host-canary")
    contract = TaskContract(
        description="Transform the sample",
        input_path="input/example.txt",
        expected={"stdout_contains": "measured"},
    )
    result = fsm.run_trial(
        str(source), fsm.TrialOptions(tmp_path / "runs", None), LocalPlanner(), contract
    )

    assert result["reason"] == "TASK_INPUT_MISSING"
    assert contract.input_path in result["detail"]
    assert result["task"]["input_path"] == contract.input_path
    assert result["task"]["description"] == contract.description
    assert result["task"]["expected"]["stdout_contains"] == "measured"
