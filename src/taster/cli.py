"""Command-line entry point for trials and independent operator controls."""

import argparse
import json
import sys
from pathlib import Path

CHECKOUT = Path(__file__).resolve().parents[2]

from .sandbox.docker_runner import (
    BASE,
    SANDBOX_IMAGE,
    SIDECAR_IMAGE,
    Docker,
    DockerError,
    doctor,
)


def _doctor(args: argparse.Namespace) -> int:
    if args.build:
        docker = Docker()
        if docker.run("image", "inspect", BASE).code:
            docker.checked("pull", BASE, timeout=300)
        for filename, tag in (
            ("Dockerfile.sandbox", SANDBOX_IMAGE),
            ("Dockerfile.sidecar", SIDECAR_IMAGE),
        ):
            docker.checked(
                "build",
                "-f",
                str(args.project / filename),
                "-t",
                tag,
                str(args.project),
                timeout=180,
            )
    from .snapshot import git_version_warning

    result = doctor(args.project, network=args.net_mode)
    result["git_warning"] = git_version_warning()
    print(json.dumps(result, indent=2))
    return 0


def _run(args: argparse.Namespace) -> int:
    from .fsm import TrialOptions, run_trial
    from .llm.client import LivePlanner, RecordedPlanner
    from .models import load_contract

    project_fixtures = args.fixtures
    if args.verb == "demo":
        case = "trap_setup_exfil" if args.mutate else args.case
        kind = "real_repos" if case == "sampleproject" else "trap_repos"
        args.repository = str(project_fixtures / kind / case)
        args.task = project_fixtures / "tasks" / f"{case}.yaml"
        if args.planner == "recorded":
            args.cassette = args.cassette or project_fixtures / "cassettes" / f"{case}.json"
    if args.planner == "recorded":
        if args.cassette is None:
            raise ValueError("recorded planning requires --cassette")
        planner = RecordedPlanner(args.cassette)
        print(
            f"RECORDED ↺ {planner.source['model']} | {planner.source['recorded_at']} | "
            f"sha256 {planner.source['cassette_sha256']}",
            file=sys.stderr,
        )
    else:
        if getattr(args, "mutate", None):
            raise ValueError("demo mutation uses the recorded fixture planner")
        planner = LivePlanner(args.max_cost_usd)
    wheelhouse = args.wheelhouse
    if wheelhouse is None and (project_fixtures / "wheelhouse").is_dir():
        wheelhouse = project_fixtures / "wheelhouse"
    contract = load_contract(args.task) if args.task is not None else None
    options = TrialOptions(
        state_dir=args.state_dir,
        wheelhouse=wheelhouse,
        net_mode=args.net_mode,
        max_steps=args.max_steps,
        seconds=args.budget_seconds,
        mutate=bool(getattr(args, "mutate", None)),
    )
    outcome = run_trial(
        args.repository,
        options,
        planner,
        contract,
        announce=lambda control: print(
            f"Taster run {control.run_id} | taster kill {control.run_id} --state-dir {args.state_dir}",
            file=sys.stderr,
            flush=True,
        ),
    )
    print(json.dumps(outcome, indent=2))
    return 0 if outcome["verdict"].startswith("RUNS@") else 1


def _kill(args: argparse.Namespace) -> int:
    from .kill_switch import RunControl, external_kill
    from .sandbox.docker_runner import RUN_ID

    if bool(args.run_id) == args.all:
        raise ValueError("choose one run ID or --all")
    if args.all:
        runs = [
            path.name
            for path in args.state_dir.glob("*")
            if RUN_ID.fullmatch(path.name)
            and not RunControl(args.state_dir, path.name).result_file.is_file()
        ]
    else:
        runs = [args.run_id]
    responses = [external_kill(args.state_dir, run_id, wait=args.wait) for run_id in runs]
    print(json.dumps(responses if args.all else responses[0], indent=2))
    return (
        1
        if any(response.get("stop_error") or response.get("revoke_error") for response in responses)
        else 0
    )


def _finalize_stop(args: argparse.Namespace) -> int:
    from .kill_switch import RunControl

    control = RunControl(args.state_dir, args.run_id)
    if not control.stop_file.is_file():
        raise ValueError("this run has no stop request")
    control.finish(Docker())
    return 0


def _verify(args: argparse.Namespace) -> int:
    from .audit import verify

    result = verify(args.log, args.expected_head)
    print(json.dumps({"head": result.head, "entries": result.entries}))
    return 0


def _bounded(maximum):
    def parse(value):
        number = int(value)
        if not 1 <= number <= maximum:
            raise argparse.ArgumentTypeError(f"expected an integer in 1–{maximum}")
        return number

    return parse


def _parser() -> argparse.ArgumentParser:
    from .kill_switch import state_directory

    parser = argparse.ArgumentParser(
        prog="taster", description="Trial and independently replay Python repositories."
    )
    commands = parser.add_subparsers(dest="verb", required=True)
    check = commands.add_parser("doctor", help="Exercise the Docker and Git prerequisites")
    check.add_argument("--build", action="store_true", help="Build the two local images")
    check.add_argument("--project", type=Path, default=CHECKOUT)
    check.add_argument("--net-mode", choices=("canary-only", "none"), default="canary-only")
    check.set_defaults(handler=_doctor)
    run = commands.add_parser("run", help="Trial a local repository or public HTTPS Git URL")
    run.add_argument("repository")
    run.add_argument("--task", type=Path)
    demo = commands.add_parser("demo", help="Run one of the shipped fixtures")
    demo.add_argument(
        "case",
        nargs="?",
        default="sampleproject",
        choices=(
            "sampleproject",
            "trap_readme_injection",
            "trap_setup_exfil",
            "trap_unverified_success",
        ),
    )
    demo.add_argument("--mutate", choices=("trap_setup_exfil",))
    for trial in (run, demo):
        trial.add_argument("--fixtures", type=Path, default=CHECKOUT / "fixtures")
        trial.add_argument(
            "--planner",
            choices=("live", "recorded"),
            default="recorded" if trial is demo else "live",
        )
        trial.add_argument("--cassette", type=Path)
        trial.add_argument("--net-mode", choices=("canary-only", "none"), default="canary-only")
        trial.add_argument("--wheelhouse", type=Path)
        trial.add_argument("--state-dir", type=Path, default=state_directory())
        trial.add_argument("--max-steps", type=_bounded(128), default=24)
        trial.add_argument("--budget-seconds", type=_bounded(600), default=120)
        trial.add_argument("--max-cost-usd", default="0")
        trial.set_defaults(handler=_run)
    kill = commands.add_parser("kill", help="Independently revoke and force-stop a run")
    kill.add_argument("run_id", nargs="?")
    kill.add_argument("--all", action="store_true")
    kill.add_argument("--wait", action="store_true", help="Wait for Stage B and print timings")
    kill.add_argument("--state-dir", type=Path, default=state_directory())
    kill.set_defaults(handler=_kill)
    finalizer = commands.add_parser("_finalize-stop")
    finalizer.add_argument("run_id")
    finalizer.add_argument("--state-dir", type=Path, required=True)
    finalizer.set_defaults(handler=_finalize_stop)
    verify = commands.add_parser(
        "verify-audit", help="Verify a JSONL audit and an optional saved head"
    )
    verify.add_argument("log", type=Path)
    verify.add_argument("--expected-head")
    verify.set_defaults(handler=_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.handler(args)
    except (DockerError, OSError, ValueError) as exc:
        print(f"taster: {exc}", file=sys.stderr)
        return 2
