"""Deterministic baseline using declarations and literal documentation commands."""

from decimal import Decimal
from typing import ClassVar

from pydantic import ValidationError

from .llm.client import Proposal
from .models import InstallDeps, RunCommand
from .policy import PolicyViolation, evaluate
from .replay import RepoFacts, is_help


class BaselinePlanner:
    name = "baseline"
    source: ClassVar = {"model": "static repository rules"}
    requests = 0
    reserved = Decimal(0)

    def prepare(self, repo: RepoFacts):
        actions = []
        if repo.declared:
            actions.append(InstallDeps(packages=repo.declared[:32]))
        if repo.has_package:
            actions.append(InstallDeps(packages=(".",)))
        commands = dict.fromkeys(
            (*repo.commands, *((name,) for name in sorted(repo.policy.entrypoints)))
        )
        for argv in commands:
            if argv[:3] in {
                ("python", "-m", "pytest"),
                ("python3", "-m", "pytest"),
            }:
                continue
            try:
                candidate = RunCommand(argv=argv)
                if is_help(candidate):
                    continue
                evaluate(candidate, repo.policy)
            except (PolicyViolation, ValidationError):
                continue
            actions.append(candidate)
        if repo.has_tests:
            test_args = ("python", "-m", "pytest", "-q")
            if repo.has_src_layout:
                test_args += ("-o", "pythonpath=src")
            actions.extend(
                [
                    InstallDeps(packages=("pytest",)),
                    RunCommand(argv=test_args),
                ]
            )
        self.steps = iter(actions)

    def propose(self, task, observations, timeout):
        action = next(self.steps, None)
        return Proposal(action.model_dump(mode="json") if action else None)
