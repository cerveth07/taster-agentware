from pathlib import Path

import pytest
from pydantic import ValidationError

from taster.models import ExpectedBehavior, load_contract


@pytest.mark.parametrize(
    "criteria",
    [
        {},
        {"exit_code": 0},
        {"exit_code": 7},
        {"exit_code": 0, "stdout_contains": ""},
        {"exit_code": 0, "stdout_contains": " \t\n "},
    ],
)
def test_task_contract_requires_a_behavior_assertion(criteria):
    with pytest.raises(ValidationError, match="behavior assertion"):
        ExpectedBehavior.model_validate(criteria)


def test_task_contract_accepts_an_output_file():
    expected = ExpectedBehavior(file_exists="/workspace/output/result.json")
    assert expected.file_exists == "/workspace/output/result.json"
    assert expected.exit_code == 0


def test_task_contract_preserves_a_meaningful_stdout_assertion():
    expected = ExpectedBehavior(exit_code=1, stdout_contains="\nconfirmed failure\n")
    assert expected.stdout_contains == "\nconfirmed failure\n"
    assert expected.exit_code == 1


def test_click_contract_binds_the_target_test_summary():
    path = Path(__file__).resolve().parents[1] / "fixtures" / "tasks" / "click.yaml"
    summary = load_contract(path).expected.stdout_contains
    assert summary in "[...] [100%]\n112 passed in 0.24s\n"
    assert summary not in "[...] [100%]\n589 passed in 0.50s\n"
    assert summary not in "[...] [100%]\n1112 passed in 0.50s\n"
