"""Command-line entry point for trials and independent operator controls."""

import argparse
import json
import os
import platform
import sys
from pathlib import Path

CHECKOUT = Path(__file__).resolve().parents[2]

from .sandbox.docker_runner import (
    BASE,
    NETWORK_MODES,
    SANDBOX_IMAGE,
    SIDECAR_IMAGE,
    TRACER_IMAGE,
    Docker,
    DockerError,
    doctor,
)


def _doctor(args: argparse.Namespace) -> int:
    version = platform.python_version()
    print(f"Python {version} · {sys.executable}", file=sys.stderr, flush=True)
    if args.build:
        docker = Docker()
        if docker.run("image", "inspect", BASE).code:
            print(f"Pulling Docker base image {BASE}", file=sys.stderr, flush=True)
            docker.checked("pull", BASE, timeout=300)
        images = [
            ("Dockerfile.sandbox", SANDBOX_IMAGE),
            ("Dockerfile.sidecar", SIDECAR_IMAGE),
        ]
        if args.trace:
            images.append(("Dockerfile.tracer", TRACER_IMAGE))
        for filename, tag in images:
            print(f"Building {tag} from {filename}", file=sys.stderr, flush=True)
            docker.checked(
                "build",
                "-f",
                str(args.project / filename),
                "-t",
                tag,
                str(args.project),
                timeout=420 if filename == "Dockerfile.tracer" else 180,
            )
    from .snapshot import git_version_warning

    print(f"Checking Linux Docker with network mode {args.net_mode}", file=sys.stderr, flush=True)
    result = doctor(args.project, network=args.net_mode, trace=args.trace)
    next_run = "scan REPOSITORY" if args.trace else "demo sampleproject"
    result.update(
        python=version,
        net_mode=args.net_mode,
        next_command=f"taster {next_run} --net-mode {args.net_mode}",
        git_warning=git_version_warning(),
    )
    if result["git_warning"]:
        print(f"Git: {result['git_warning']}", file=sys.stderr)
    print(f"Docker daemon: {result['docker']}\nNext: {result['next_command']}", file=sys.stderr)
    print(json.dumps(result, indent=2))
    return 0


def _quote_path(path: Path) -> str:
    value = str(path)
    escaped = value.replace("'", "''" if os.name == "nt" else "'\"'\"'")
    return f"'{escaped}'"


def _announce(control, *, scan=False):
    directory = control.directory
    root = directory.parent
    print(
        f"{'Run' if scan else 'Taster run'} {control.run_id}\n"
        f"state_dir: {root}\n"
        f"run_dir: {directory}\n"
        f"Watch: taster watch {_quote_path(directory)}\n"
        f"Stop: taster kill {control.run_id} --state-dir {_quote_path(root)} --wait",
        file=sys.stderr,
        flush=True,
    )


def _run(args: argparse.Namespace) -> int:
    from .fsm import TrialOptions, run_trial
    from .llm.client import LivePlanner, RecordedPlanner
    from .models import load_contract

    project_fixtures = args.fixtures
    if args.verb == "demo":
        case = "trap_setup_exfil" if args.mutate else args.case
        kind = "real_repos" if case == "sampleproject" else "trap_repos"
        args.repository = str(project_fixtures / kind / case)
        args.task = (
            None if case == "trap_help_only" else project_fixtures / "tasks" / f"{case}.yaml"
        )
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
    observe_input = getattr(args, "observe_input", False)
    if observe_input and (args.planner != "live" or not contract or not contract.input_path):
        raise ValueError("--observe-input requires a live planner and a task input_path")
    options = TrialOptions(
        state_dir=args.state_dir,
        wheelhouse=wheelhouse,
        net_mode=args.net_mode,
        max_steps=args.max_steps,
        seconds=args.budget_seconds,
        mutate=bool(getattr(args, "mutate", None)),
        observe_input=observe_input,
        keep_staging=args.keep_staging,
    )
    outcome = run_trial(
        args.repository,
        options,
        planner,
        contract,
        announce=_announce,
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
            and path.is_dir()
            and not path.is_symlink()
            and not path.is_junction()
            and RunControl(args.state_dir, path.name).needs_cleanup()
        ]
    else:
        runs = [args.run_id]
    responses = [external_kill(args.state_dir, run_id, wait=args.wait) for run_id in runs]
    print(json.dumps(responses if args.all else responses[0], indent=2))
    return (
        1
        if any(
            response.get("stop_error")
            or response.get("revoke_error")
            or response.get("cleanup_ok") is False
            for response in responses
        )
        else 0
    )


def _benchmark(args: argparse.Namespace) -> int:
    from .baseline import BaselinePlanner
    from .fsm import TrialOptions, run_trial
    from .llm.client import LivePlanner, RecordedPlanner
    from .models import load_contract

    fixtures = args.fixtures
    manifest = json.loads((fixtures / "real_repos" / "SOURCES.json").read_text(encoding="utf-8"))
    held = [
        item
        for item in manifest
        if item["split"] == "holdout" and (not args.case or item["id"] == args.case)
    ]
    if not held:
        raise ValueError("benchmark selection must name a held-out repository")
    options = TrialOptions(
        state_dir=args.state_dir,
        wheelhouse=fixtures / "wheelhouse",
        net_mode=args.net_mode,
        max_steps=args.max_steps,
        seconds=args.budget_seconds,
    )
    rows = []
    for item in held:
        repo = str(fixtures / item["path"])
        contract = load_contract(fixtures / item["task"])
        baseline = run_trial(repo, options, BaselinePlanner(), contract)
        result = {
            "case": item["id"],
            "upstream_commit": item["commit"],
            "baseline": baseline,
            "budget_seconds": args.budget_seconds,
            "max_steps": args.max_steps,
        }
        if not args.baseline_only:
            planner = (
                RecordedPlanner(fixtures / "cassettes" / f"{item['id']}.json")
                if args.planner == "recorded"
                else LivePlanner(args.max_cost_usd)
            )
            result["trial"] = run_trial(repo, options, planner, contract)
        rows.append(result)
    print(json.dumps(rows, indent=2))
    return 0


def _batch(args: argparse.Namespace) -> int:
    from .fsm import TrialOptions, run_trial
    from .llm.client import LivePlanner, RecordedPlanner
    from .models import load_contract

    with args.manifest.open("rb") as stream:
        raw = stream.read(128_001)
    if len(raw) > 128_000:
        raise ValueError("batch manifest exceeds 128 kB")
    manifest = json.loads(raw)
    if not isinstance(manifest, list) or not manifest:
        raise ValueError("batch manifest must be a nonempty array")
    base = args.manifest.absolute().parent
    fixtures = args.fixtures
    wheelhouse = args.wheelhouse or fixtures / "wheelhouse"
    options = TrialOptions(
        state_dir=args.state_dir,
        wheelhouse=wheelhouse,
        net_mode=args.net_mode,
        max_steps=args.max_steps,
        seconds=args.budget_seconds,
    )
    inputs = []
    for entry in manifest:
        if (
            not isinstance(entry, dict)
            or entry.keys() - {"repository", "task", "cassette"}
            or not all(isinstance(path, str) and path for path in entry.values())
            or "repository" not in entry
        ):
            raise ValueError("batch entries require repository and allow task and cassette paths")
        contract = load_contract(base / entry["task"]) if "task" in entry else None
        if args.planner == "recorded" and "cassette" not in entry:
            raise ValueError("recorded batch entries require cassette")
        source = entry["repository"]
        repository = source if source.startswith("https://") else str(base / source)
        inputs.append(
            (repository, contract, base / entry["cassette"] if "cassette" in entry else None)
        )
    remaining = args.max_cost_usd
    rows = []
    for source, contract, cassette in inputs:
        planner = (
            RecordedPlanner(cassette) if args.planner == "recorded" else LivePlanner(remaining)
        )
        outcome = run_trial(
            source,
            options,
            planner,
            contract,
            announce=lambda control: print(
                f"Taster batch run {control.run_id}", file=sys.stderr, flush=True
            ),
        )
        rows.append(outcome)
        if isinstance(planner, LivePlanner):
            remaining = str(planner.limit - planner.reserved)
        if outcome.get("stop"):
            break
    print(json.dumps(rows, indent=2))
    return 0 if all(row["verdict"].startswith("RUNS@") for row in rows) else 1


def _finalize_stop(args: argparse.Namespace) -> int:
    from .kill_switch import RunControl

    control = RunControl(args.state_dir, args.run_id)
    if control.stop_marker() is None:
        raise ValueError("this run has no stop request")
    control.finish(Docker())
    return 0


def _verify(args: argparse.Namespace) -> int:
    from .audit import AuditError, verify

    expected = args.expected_head is not None
    status = {
        "head": None, "entries": None,
        "expected_head_provided": expected, "chain_valid": False, "head_matched": None,
    }
    try:
        result = verify(args.log)
    except FileNotFoundError:
        message = f"Audit log missing at {args.log.absolute()}. Pass the saved audit.jsonl path."
    except (OSError, AuditError) as exc:
        message = f"{exc}. Use the original unmodified audit log."
    else:
        status.update(
            head=result.head, entries=result.entries, chain_valid=True,
            head_matched=args.expected_head == result.head if expected else None,
        )
        message = (
            "Audit head differs from the independently saved head. "
            "Check that the complete log belongs to that receipt."
            if status["head_matched"] is False
            else None
        )
    print(json.dumps(status))
    if message:
        raise AuditError(message)
    return 0


def _verify_evidence(args: argparse.Namespace) -> int:
    from .evidence import verify_evidence

    print(json.dumps(verify_evidence(args.directory), indent=2))
    return 0


def _run_for_read(root: Path, target: str):
    from .kill_switch import RunControl
    from .sandbox.docker_runner import RUN_ID

    path = Path(target).expanduser()
    explicit_path = path.anchor or "/" in target or (os.name == "nt" and "\\" in target)
    directory = (path if explicit_path else root / target).absolute()
    if (
        not RUN_ID.fullmatch(directory.name)
        or not directory.is_dir()
        or directory.is_symlink()
        or directory.is_junction()
    ):
        raise ValueError(f"Unknown Taster run. Searched {directory}")
    return RunControl(directory.parent, directory.name)


def _watch(args: argparse.Namespace) -> int:
    from .tui import watch

    control = _run_for_read(args.state_dir, args.run_id)
    watch(control.directory.parent, control.run_id, once=args.once)
    return 0


def _scan(args: argparse.Namespace) -> int:
    from .scan import ScanOptions, run_scan

    options = ScanOptions(
        state_dir=args.state_dir, profile=args.profile, net_mode=args.net_mode,
        explorer=args.explorer, max_steps=args.max_steps, budget_seconds=args.budget_seconds,
        max_cost_usd=args.max_cost_usd, keep_staging=args.keep_staging, wheelhouse=args.wheelhouse,
        probe_mcp_echo=args.probe_mcp_echo,
    )
    result = run_scan(
        args.repository, options,
        announce=lambda control: _announce(control, scan=True),
    )
    print(json.dumps(result, indent=2))
    return 0 if result["verdict"] == "NO_MALICIOUS_BEHAVIOR_OBSERVED" else 1


def _check(args: argparse.Namespace) -> int:
    from .check import load_operator_config, run_check
    from .models import load_contract
    from .scan import ScanOptions

    result = run_check(
        args.repository,
        ScanOptions(
            state_dir=args.state_dir, profile=args.profile, net_mode=args.net_mode,
            max_steps=args.max_steps, budget_seconds=args.budget_seconds,
            keep_staging=args.keep_staging, wheelhouse=args.wheelhouse,
            call_mcp_tools=args.call_mcp_tools,
        ),
        task=load_contract(args.task) if args.task else None,
        operator=load_operator_config(args.operator_config) if args.operator_config else None,
        announce=lambda control: _announce(control, scan=True),
    )
    print(json.dumps(result, indent=2))
    return int(
        result["behavior"]["verdict"] != "NO_MALICIOUS_BEHAVIOR_OBSERVED"
        or result["functional"]["verdict"] not in {"NOT_REQUESTED", "RUNS@L2", "RUNS@L3"}
    )


def _bench_observations(args: argparse.Namespace) -> int:
    from .observation_bench import run_matrix

    result = run_matrix(args.manifest)
    print(json.dumps(result, indent=2))
    return int(result["matched"] != len(result["cases"]))


def _gc(args: argparse.Namespace) -> int:
    from .gc import collect

    result = collect(
        args.state_dir, dry_run=args.dry_run, keep_runs=args.keep_runs,
        prune_images=args.prune_images, prune_build_cache=args.prune_build_cache,
    )
    print(json.dumps(result, indent=2))
    return int(any("error" in item for item in result["runs"]))


def _report(args: argparse.Namespace) -> int:
    from .kill_switch import read_json
    from .report import render_summary, render_timeline

    control = _run_for_read(args.state_dir, args.run_id)
    if not control.result_file.is_file():
        raise ValueError(f"run {control.run_id} is still running or finalizing at {control.directory}")
    result = read_json(control.result_file)
    if not result.get("audit_verified") or not result.get("audit_head"):
        raise ValueError(f"saved result at {control.result_file} has no verified audit head")
    if result.get("mode") == "check":
        from .check_receipt import verify_check_receipt

        verify_check_receipt(result, control.audit.path)
    timeline = render_timeline(control.audit.path, result["audit_head"])
    print(f"Saved result at {control.result_file}\nAudit reference head from local result.json\n")
    if "verdict" in result:
        print(render_summary(result))
    print(timeline, end="")
    return 0


def _ui(args: argparse.Namespace) -> int:
    from .web.server import serve

    return serve(
        args.state_dir,
        evidence_dir=args.evidence_dir,
        host=args.host,
        port=args.port,
        no_docker=args.no_docker,
        open_browser=args.open,
    )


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
    parser.add_argument(
        "--no-docker", action="store_true", help="Allow only offline audit commands"
    )
    commands = parser.add_subparsers(dest="verb", required=True)
    check = commands.add_parser("doctor", help="Exercise the Docker and Git prerequisites")
    check.add_argument("--build", action="store_true", help="Build the local sandbox images")
    check.add_argument("--trace", action="store_true", help="Test the optional isolated syscall tracer")
    check.add_argument("--project", type=Path, default=CHECKOUT)
    check.add_argument(
        "--net-mode", choices=NETWORK_MODES, default="canary-only",
        help="Check the network mode used by your next run (default: canary-only)",
    )
    check.set_defaults(handler=_doctor)
    run = commands.add_parser(
        "run", help="Trial a local repository or public HTTPS Git URL",
        epilog=(
            "Live planning needs OPENAI_BASE_URL and TASTER_MODEL. A remote endpoint also "
            "needs OPENAI_API_KEY, TASTER_INPUT_USD_PER_MTOK, TASTER_OUTPUT_USD_PER_MTOK, "
            "and a budget covering the request."
        ),
    )
    run.add_argument("repository")
    run.add_argument("--task", type=Path)
    run.add_argument(
        "--observe-input",
        action="store_true",
        help="Pass the task input to the live planner as a bounded, untrusted observation",
    )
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
            "trap_source_mutation",
            "trap_help_only",
        ),
    )
    demo.add_argument("--mutate", choices=("trap_setup_exfil",))
    for trial in (run, demo):
        trial.add_argument("--fixtures", type=Path, default=CHECKOUT / "fixtures")
        trial.add_argument(
            "--planner",
            choices=("live", "recorded"),
            default="recorded" if trial is demo else "live",
            help="Planning source (default: %(default)s)",
        )
        trial.add_argument("--cassette", type=Path)
        trial.add_argument("--net-mode", choices=NETWORK_MODES, default="canary-only")
        trial.add_argument("--wheelhouse", type=Path)
        trial.add_argument("--state-dir", type=Path, default=state_directory())
        trial.add_argument("--keep-staging", action="store_true", help="Retain run input and scratch directories")
        trial.add_argument("--max-steps", type=_bounded(128), default=24)
        trial.add_argument("--budget-seconds", type=_bounded(600), default=120)
        trial.add_argument(
            "--max-cost-usd", default="0", help="Cap for Live planner requests in USD (default: 0)"
        )
        trial.set_defaults(handler=_run)
    scan = commands.add_parser("scan", help="Collect bounded repository security observations")
    scan.add_argument("repository")
    scan.add_argument("--profile", choices=("small", "agent"), default="agent")
    scan.add_argument("--net-mode", choices=NETWORK_MODES, default="canary-only")
    scan.add_argument(
        "--explorer", choices=("none", "live"), default="none",
        help="live enables a read-only coverage advisor",
    )
    scan.add_argument("--max-steps", type=_bounded(128), default=64)
    scan.add_argument("--budget-seconds", type=_bounded(1800), default=240)
    scan.add_argument("--max-cost-usd", default="0")
    scan.add_argument("--keep-staging", action="store_true")
    scan.add_argument("--probe-mcp-echo", action="store_true", help="Call a single schema-matched local echo tool")
    scan.add_argument("--wheelhouse", type=Path, default=CHECKOUT / "fixtures" / "wheelhouse")
    scan.add_argument("--state-dir", type=Path, default=state_directory())
    scan.set_defaults(handler=_scan)

    check = commands.add_parser("check", help="Check repository behavior with an audited coverage plan")
    check.add_argument("repository")
    check.add_argument("--task", type=Path)
    check.add_argument("--operator-config", type=Path, help="JSON with operator task argv and MCP metadata targets")
    check.add_argument(
        "--call-mcp-tools",
        action="store_true",
        help="Invoke listed MCP tools inside the traced sandbox using operator or schema-sampled arguments",
    )
    check.add_argument("--planner", choices=("static",), default="static")
    check.add_argument("--profile", choices=("small", "agent"), default="small")
    check.add_argument("--net-mode", choices=NETWORK_MODES, default="none")
    check.add_argument("--max-steps", type=_bounded(128), default=64)
    check.add_argument("--budget-seconds", type=_bounded(1800), default=240)
    check.add_argument("--wheelhouse", type=Path, default=CHECKOUT / "fixtures" / "wheelhouse")
    check.add_argument("--keep-staging", action="store_true")
    check.add_argument("--state-dir", type=Path, default=state_directory())
    check.set_defaults(handler=_check)
    kill = commands.add_parser("kill", help="Independently revoke and force-stop a run")
    kill.add_argument("run_id", nargs="?")
    kill.add_argument("--all", action="store_true")
    kill.add_argument("--wait", action="store_true", help="Wait for verified cleanup and print timings")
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
    evidence = commands.add_parser(
        "verify-evidence", help="Check release file hashes and audit chains offline"
    )
    evidence.add_argument("directory", type=Path)
    evidence.set_defaults(handler=_verify_evidence)
    report = commands.add_parser("report", help="Render a saved result and verified timeline")
    report.add_argument("run_id", metavar="RUN", help="Run ID or path to the run directory")
    report.add_argument("--state-dir", type=Path, default=state_directory())
    report.set_defaults(handler=_report)
    gc = commands.add_parser("gc", help="Clean finalized runs in a Taster state directory")
    gc.add_argument("--state-dir", type=Path, default=state_directory())
    gc.add_argument("--keep-runs", type=int)
    gc.add_argument("--prune-images", action="store_true")
    gc.add_argument("--prune-build-cache", action="store_true",
                    help="Prune unused Docker build cache, including cache for other projects")
    gc.add_argument("--dry-run", action="store_true")
    gc.set_defaults(handler=_gc)
    matrix = commands.add_parser(
        "bench-poison", help="Check expected classifications of saved defensive observations",
    )
    matrix.add_argument("--manifest", type=Path, default=CHECKOUT / "fixtures/scan_examples/preregistration.json")
    matrix.set_defaults(handler=_bench_observations)
    benchmark = commands.add_parser(
        "benchmark", help="Compare trials with rules on the historical holdout regression set"
    )
    benchmark.add_argument("--case")
    benchmark.add_argument("--baseline-only", action="store_true")
    benchmark.add_argument("--fixtures", type=Path, default=CHECKOUT / "fixtures")
    benchmark.add_argument("--planner", choices=("live", "recorded"), default="recorded")
    benchmark.add_argument("--state-dir", type=Path, default=state_directory())
    benchmark.add_argument("--net-mode", choices=NETWORK_MODES, default="canary-only")
    benchmark.add_argument("--max-steps", type=_bounded(128), default=24)
    benchmark.add_argument("--budget-seconds", type=_bounded(600), default=120)
    benchmark.add_argument("--max-cost-usd", default="0")
    benchmark.set_defaults(handler=_benchmark)
    batch = commands.add_parser("batch", help="Execute a JSON list of trials one at a time")
    batch.add_argument("manifest", type=Path)
    batch.add_argument("--fixtures", type=Path, default=CHECKOUT / "fixtures")
    batch.add_argument("--planner", choices=("live", "recorded"), default="recorded")
    batch.add_argument("--state-dir", type=Path, default=state_directory())
    batch.add_argument("--wheelhouse", type=Path)
    batch.add_argument("--net-mode", choices=NETWORK_MODES, default="canary-only")
    batch.add_argument("--max-steps", type=_bounded(128), default=24)
    batch.add_argument("--budget-seconds", type=_bounded(600), default=120)
    batch.add_argument("--max-cost-usd", default="0")
    batch.set_defaults(handler=_batch)
    watch = commands.add_parser("watch", help="Read the audit timeline and stop a run with K")
    watch.add_argument("run_id", metavar="RUN", help="Run ID or path to the run directory")
    watch.add_argument("--state-dir", type=Path, default=state_directory())
    watch.add_argument("--once", action="store_true", help="Print the current view")
    watch.set_defaults(handler=_watch)
    ui = commands.add_parser("ui", help="Launch the local loopback Web Workbench")
    ui.add_argument("--state-dir", type=Path, default=state_directory())
    ui.add_argument("--evidence-dir", type=Path, help="Frozen evidence directory to browse offline")
    ui.add_argument("--host", default="127.0.0.1")
    ui.add_argument("--port", type=int, default=8765)
    ui.add_argument("--open", action="store_true", help="Open the workbench URL in the default browser")
    ui.set_defaults(handler=_ui)
    commands.metavar = "{" + ",".join(verb for verb in commands.choices if not verb.startswith("_")) + "}"
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.no_docker and not (
            args.verb in {"verify-audit", "verify-evidence", "report", "bench-poison", "ui"}
            or (args.verb == "watch" and args.once)
        ):
            raise ValueError(
                "--no-docker supports verify-audit, verify-evidence, report, bench-poison, ui and watch --once"
            )
        return args.handler(args)
    except (DockerError, OSError, ValueError) as exc:
        print(f"taster: {exc}", file=sys.stderr)
        return 2
