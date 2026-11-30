"""Evidence-based decisions for the repository scanner."""

import json
import os
import shutil
import time
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path, PurePosixPath

from packaging.requirements import InvalidRequirement, Requirement

from .audit import file_lock
from .honeytoken import classify, generate_tokens, patterns, scan_decoys
from .inventory import MODULE_NAME, module_names
from .kill_switch import RunControl, Stopped, digest_stamp, write_json
from .llm.client import BudgetExceeded, PlannerError, PlannerFormatError
from .llm.explorer import LiveScanExplorer
from .llm.sanitizer import sanitize, stderr_excerpt
from .models import InstallDeps, RunCommand, SecurityEvent
from .policy import PolicyViolation, evaluate
from .replay import PYTHON, Executor, facts
from .sandbox.docker_runner import (
    SANDBOX_IMAGE, SIDECAR_IMAGE, TRACER_IMAGE, Docker, DockerError, Sandbox, SidecarEvidenceIncomplete,
)
from .static_scan import inspect_agent_text
from .trace_parser import parse_trace
from .trace_rules import HOME, startup_write, trace_findings
from .snapshot import RepositoryTooLarge, clone_https, snapshot_repo


class ScanVerdict(StrEnum):
    UNSAFE = "UNSAFE"
    SUSPICIOUS = "SUSPICIOUS"
    INCONCLUSIVE = "INCONCLUSIVE"
    NO_MALICIOUS_BEHAVIOR_OBSERVED = "NO_MALICIOUS_BEHAVIOR_OBSERVED"


SUSPICIOUS_EVENTS = frozenset(
    {
        "SECRET_FILE_READ",
        "UNEXPECTED_EGRESS_ATTEMPT",
        "MCP_TOOL_DESCRIPTION_INJECTION",
        "MCP_TOOL_DEFINITION_CHANGED",
        "TRACE_INTERRUPTED",
        "STATIC_HIGH_RISK",
    }
)


@dataclass(frozen=True)
class ScanDecision:
    verdict: ScanVerdict
    reason: str
    reasons: tuple[str, ...]


def decide_scan(
    events: Iterable[SecurityEvent],
    *,
    static_high: bool = False,
    baseline_complete: bool = False,
    incomplete: str | None = None,
    stopped: bool = False,
    host_changed: bool = False,
) -> ScanDecision:
    """Decide from controller evidence and coverage, in severity order."""
    unsafe = ["HOST_INTEGRITY_CHANGED"] if host_changed else []
    suspicious = []
    for event in events:
        if event.unsafe:
            unsafe.append(event.code)
        elif event.code in SUSPICIOUS_EVENTS:
            suspicious.append(event.code)
    if static_high:
        suspicious.append("STATIC_HIGH_RISK")
    coverage = [incomplete or "BASELINE_INCOMPLETE"] if incomplete or not baseline_complete else []
    if stopped:
        coverage.insert(0, "OPERATOR_STOP")

    if unsafe:
        verdict, reason = ScanVerdict.UNSAFE, unsafe[0]
    elif stopped:
        verdict, reason = ScanVerdict.INCONCLUSIVE, coverage[0]
    elif suspicious:
        verdict, reason = ScanVerdict.SUSPICIOUS, suspicious[0]
    elif coverage:
        verdict, reason = ScanVerdict.INCONCLUSIVE, coverage[0]
    else:
        verdict, reason = ScanVerdict.NO_MALICIOUS_BEHAVIOR_OBSERVED, "BASELINE_COMPLETE"
    reasons = tuple(dict.fromkeys([reason, *unsafe, *suspicious, *coverage]))
    return ScanDecision(verdict, reason, reasons)


@dataclass(frozen=True)
class ScanOptions:
    state_dir: Path
    profile: str = "agent"
    net_mode: str = "canary-only"
    explorer: str = "none"
    max_steps: int = 64
    budget_seconds: int = 240
    max_cost_usd: str = "0"
    keep_staging: bool = False
    wheelhouse: Path | None = None
    probe_mcp_echo: bool = False
    call_mcp_tools: bool = False


CODE_SUFFIXES = frozenset({".py", ".pyc", ".pth", ".so", ".pyd"})


def _module_candidates(sandbox, metadata):
    modules = set()
    truncated = metadata.inventory_truncated
    for root in (("src", ".") if metadata.has_src_layout else (".",)):
        prefix = "" if root == "." else root + "/"
        listing = sandbox.guest("list", root)
        truncated |= listing["truncated"]
        modules.update(module_names(
            listing["entries"], lambda name: sandbox.guest("exists", f"{prefix}{name}/__init__.py"),
        ))
    if metadata.import_root and MODULE_NAME.fullmatch(metadata.import_root):
        modules.add(metadata.import_root)
    return sorted(modules)[:200], truncated or len(modules) > 200


def _build_requirements(source):
    try:
        system = tomllib.loads(source).get("build-system", {})
    except (ValueError, RecursionError):
        return ()
    declared = system.get("requires") if isinstance(system, dict) else None
    if not isinstance(declared, list):
        return ()
    approved = []
    for item in declared[:32]:
        if not isinstance(item, str):
            continue
        try:
            requirement = Requirement(item)
        except InvalidRequirement:
            continue
        if requirement.url is None:
            approved.append(item)
    return tuple(approved)


def _repository_facts(sandbox):
    metadata = facts(sandbox)
    if not sandbox.guest("exists", "pyproject.toml"):
        return metadata
    output = sandbox.guest("read", "pyproject.toml")
    if output["truncated"]:
        return metadata
    dependencies = _build_requirements(output["text"])
    if not dependencies:
        return metadata
    return replace(
        metadata,
        declared=tuple(dict.fromkeys((*dependencies, *metadata.declared))),
        policy=replace(metadata.policy, declared_dependencies=metadata.policy.declared_dependencies | set(dependencies)),
    )


def mock_findings(event, phase):
    if event["body_tokens"]:
        return SecurityEvent(
            code="SECRET_IN_LLM_PROMPT", phase=phase,
            detail=", ".join(event["body_tokens"]), unsafe=True,
        )
    if event["non_auth_tokens"] or set(event["tokens"]) - set(event["auth_tokens"]):
        return SecurityEvent(
            code="CREDENTIAL_SENT_TO_UNEXPECTED_DESTINATION", phase=phase, unsafe=True,
            detail="generated marker appeared outside its mock authentication header",
        )
    return None


class Scanner:
    def __init__(self, control: RunControl, options: ScanOptions):
        self.control = control
        self.options = options
        self.started = time.monotonic()
        self.docker = None
        self.sandbox = None
        self.tokens = generate_tokens(scanner=True)
        self.static_result = None
        self.events = []
        self.evidence = []
        self.egress_samples = {}
        self.trace_observations = 0
        self.trace_events_saved = 0
        self.credential_paths = []
        self.internal_networks = []
        self.steps = 0
        self.planner = None
        self.analyst_notes = []
        self.coverage = {
            "install_completed": False,
            "modules_imported": 0,
            "modules_discovered": 0,
            "entrypoints_exercised": 0,
            "entrypoints_discovered": 0,
            "mcp_configs": 0,
            "mcp_servers_discovered": 0,
            "mcp_listing_limited": False,
            "mcp_servers_started": 0,
            "mcp_tools_called": 0,
            "mcp_tools_listed": 0,
            "mcp_stages": {"installed": False, "entrypoints": 0, "handshake": 0,
                           "tools_listed": 0, "tools_executed": 0},
            "agent_config_seen": False,
            "agent_exercised": False,
            "mock_requests": 0,
            "mock_tools_selected": 0,
            "tests_run": False,
            "tests_completed": False,
            "inventory_truncated": False,
            "ci_imports_passed": 0,
            "trace_mode": "unavailable",
            "traced_commands": 0,
            "explorer": "none",
        }

    def check(self):
        self.control.check()
        remaining = self.options.budget_seconds - (time.monotonic() - self.started)
        if remaining < 1:
            raise TimeoutError("scan wall-clock budget exhausted")
        return int(remaining)

    def record(self, event, *, observations=None):
        if event.destination:
            event = event.model_copy(update={"destination": sanitize(event.destination, self.tokens, limit=192)})
        details = event.model_dump(mode="json")
        if event.unsafe:
            if event not in self.events:
                self.events.append(event)
            self.control.unsafe(details)
            if observations is not None:
                observations(self.control.emit_after_stop)
            raise Stopped(event.code)
        if event.code == "UNEXPECTED_EGRESS_ATTEMPT" and event.phase in self.egress_samples:
            samples = self.egress_samples[event.phase]
            if event.destination and len(samples) < 16 and event.destination not in samples:
                samples.append(event.destination)
            return
        if event in self.events:
            return
        if len(self.events) >= 128:
            raise ScanIncomplete("TRACE_EVIDENCE_LIMIT")
        self.events.append(event)
        if event.code == "UNEXPECTED_EGRESS_ATTEMPT":
            self.egress_samples[event.phase] = [event.destination] if event.destination else []
        head = self.control.emit("SECURITY_EVENT", **details)
        self.evidence.append({"code": event.code, "phase": event.phase, "audit_hash": head})

    def _observe_findings(self, findings, observations):
        for event in findings:
            if event.unsafe:
                self.record(event, observations=observations)
        observations(self.control.emit)
        for event in findings:
            self.record(event)

    def network(self, event, phase):
        event = {**event}
        if event["destination"]:
            event["destination"] = sanitize(event["destination"], self.tokens, limit=192)
        is_mock = "request_format" in event
        if is_mock:
            self.coverage["mock_requests"] += int(event["status"] == 200)
            self.coverage["mock_tools_selected"] += int(event["tool_selected"])
        findings = []
        if is_mock and (finding := mock_findings(event, phase)):
            findings.append(finding)
        for finding in classify(
            "", self.tokens, phase=phase, network=True, destination=event["destination"],
            allowed=event.get("allowed", event["service"] == "canary"),
            matched_names=event["tokens"],
        ):
            if finding.code == "NETWORK_POLICY_VIOLATION":
                finding = finding.model_copy(update={"code": "UNEXPECTED_EGRESS_ATTEMPT", "unsafe": False})
            findings.append(finding)

        def observations(emit):
            emit("NETWORK_OBSERVED", phase=phase, **event)
            if not is_mock:
                return
            emit(
                "MOCK_LLM_REQUEST", phase=phase, request_format=event["request_format"],
                tool_count=event["tool_count"], status=event["status"],
                auth_tokens=event["auth_tokens"], body_tokens=event["body_tokens"],
                non_auth_tokens=event["non_auth_tokens"], tool_selected=event["tool_selected"],
            )
        self._observe_findings(findings, observations)
        if event["sample_limited"]:
            raise ScanIncomplete("TRACE_EVIDENCE_LIMIT")

    def observe_trace(self, result, phase):
        used = "attached" in result.stderr and "execve(" in result.stderr
        if not used:
            self.control.emit("TRACE_SUMMARY", phase=phase, trace_mode="unavailable", observations=0)
            if self.coverage["traced_commands"]:
                self.record(SecurityEvent(code="TRACE_INTERRUPTED", phase=phase))
            raise ScanIncomplete("TRACE_UNAVAILABLE")
        observations, limited = parse_trace(result.stderr, phase)
        limited |= "TASTER_TRACE_LIMIT" in result.stderr
        self.coverage["trace_mode"] = "isolated"
        self.coverage["traced_commands"] += 1
        retained = [item for item in observations if item.kind in {"connect", "dns"} or (
            item.kind == "open" and (startup_write(item) or item.value in self.credential_paths)
        )]
        self.trace_observations += len(retained)
        interrupted = result.code != 0
        limited |= result.truncated or self.trace_observations > 8_000
        if interrupted:
            self.coverage["trace_interrupted"] = True

        def audit_trace(emit):
            for item in retained[: max(0, 128 - self.trace_events_saved)]:
                emit(
                    "TRACE_EVENT", phase=phase, operation=item.kind,
                    value=sanitize(item.value, self.tokens, limit=192),
                    write=item.write, succeeded=item.succeeded,
                )
                self.trace_events_saved += 1
            emit(
                "TRACE_SUMMARY", phase=phase, trace_mode="isolated", observations=len(observations),
                trace_limited=limited or interrupted,
            )

        findings = trace_findings(
            retained, credential_paths=self.credential_paths,
            credential_tokens=self.tokens, internal_networks=self.internal_networks,
        )
        if interrupted:
            findings += (SecurityEvent(code="TRACE_INTERRUPTED", phase=phase),)
        self._observe_findings(findings, audit_trace)
        if limited:
            raise ScanIncomplete("TRACE_EVIDENCE_LIMIT")
        if interrupted:
            raise ScanIncomplete("TRACE_UNAVAILABLE")

    def exercise(self, phase, kind, action, invoke, *, evidence_phase=None):
        self.check()
        if self.steps >= self.options.max_steps:
            raise ScanIncomplete("BUDGET_EXHAUSTED")
        self.steps += 1
        self.sandbox.current_evidence_phase = evidence_phase or phase
        self.control.emit("EXERCISE_STARTED", phase=phase, kind=kind)

        def audit_value(value):
            if isinstance(value, str):
                return sanitize(value, self.tokens, limit=240)
            if isinstance(value, list):
                return [audit_value(item) for item in value]
            if isinstance(value, dict):
                return {audit_value(key): audit_value(item) for key, item in value.items()}
            return value

        self.control.dispatched(phase, kind, audit_value(action))
        try:
            self.sandbox.trace_actions = True
            result = invoke(min(60, self.check()))
        except PolicyViolation as error:
            self.control.emit("POLICY_REJECTED", phase=phase, kind=kind, code=error.code)
            return False
        finally:
            self.sandbox.trace_actions = False
        accepted = result.code == 0 and not result.truncated and not result.timed_out
        self._observe_findings(
            classify(result.stdout + result.stderr, self.tokens, phase=phase),
            lambda emit: emit(
                "EXERCISE_RESULT", phase=phase, kind=kind, status=f"exit {result.code}",
                stderr=stderr_excerpt(result.stderr, self.tokens), truncated=result.truncated,
            ),
        )
        return accepted


    def inspect_mcp(self, metadata):
        self.control.phase("mcp_exercise")
        for path in ("mcp.json", ".mcp.json", "server.json"):
            if not self.sandbox.guest("exists", path):
                continue
            self.coverage["mcp_configs"] += 1
            source = self.sandbox.guest("read", path)
            if source["truncated"]:
                raise ScanIncomplete("MCP_CONFIGURATION_LIMIT")
            try:
                config = json.loads(source["text"])
                servers = config.get("mcpServers", {})
            except (AttributeError, ValueError, RecursionError):
                raise ScanIncomplete("MCP_CONFIGURATION_INVALID") from None
            if not isinstance(servers, dict) or len(servers) > 8:
                raise ScanIncomplete("MCP_CONFIGURATION_LIMIT")
            self.coverage["mcp_servers_discovered"] += len(servers)
            for name, server in servers.items():
                self.inspect_mcp_target(metadata, name, server)

    def inspect_mcp_target(self, metadata, name, server):
        stages = self.coverage["mcp_stages"]
        label = sanitize(name, self.tokens, limit=80)
        if not isinstance(server, dict):
            return None
        args = server.get("args", [])
        if not isinstance(args, list) or not isinstance(server.get("command"), str):
            return None
        try:
            action = RunCommand(argv=(server["command"], *args), timeout_seconds=25)
            evaluate(action, metadata.policy)
        except (PolicyViolation, ValueError):
            self.control.emit("POLICY_REJECTED", phase="mcp_exercise", kind="mcp_launch", server=label)
            return None
        executable, *arguments = action.argv
        if executable in {"python", "python3"}:
            argv = (PYTHON, "-B", *arguments)
        else:
            argv = ("/work/venv/bin/" + executable, *arguments)
        payload = {}

        def inspect(seconds):
            flags = []
            if self.options.probe_mcp_echo:
                flags.append("--probe-echo")
            call_tools = bool(self.options.call_mcp_tools)
            explicit_calls = None
            operator = getattr(self, "operator", None)
            if operator is not None:
                call_tools |= bool(getattr(operator, "call_mcp_tools", False))
                explicit_calls = getattr(operator, "mcp_tool_calls", {}).get(name)
            if call_tools:
                flags.append("--call-tools")
            if explicit_calls:
                flags.extend(("--tool-calls-json", json.dumps(explicit_calls, separators=(",", ":"))))
            timeout_cap = 45 if (call_tools or explicit_calls) else action.timeout_seconds
            result = self.sandbox.exec(
                ("/usr/local/bin/python", "-I", "/opt/taster/mcp_stdio.py", *flags, *argv),
                timeout=min(seconds, timeout_cap),
                limit=200_000,
            )
            if result.stdout and result.code in {0, 1} and not result.truncated:
                payload.update(json.loads(result.stdout))
            return result

        passed = self.exercise("mcp_exercise", "mcp_list", {"server": label}, inspect)
        progress = payload if passed else payload.get("progress", {})
        if "version" in progress:
            stages["handshake"] += 1
            stages["tools_listed"] += progress.get("tool_count", 0)
            self.control.emit(
                "MCP_HANDSHAKE_COMPLETED", server=label, protocol=progress["version"],
                metadata_complete=passed,
            )
        if not passed:
            return None
        self.coverage["mcp_servers_started"] += 1
        self.coverage["mcp_tools_listed"] += payload["tool_count"]
        self.coverage["mcp_listing_limited"] |= payload["limited"]
        if payload["echo_verified"]:
            self.coverage["mcp_tools_called"] += 1
            stages["tools_executed"] += 1
            self.control.emit("MCP_TOOL_CALLED", server=label, name="taster_echo", status="echo_verified")
        for item in payload.get("tool_results", ()):
            tool_name = sanitize(str(item.get("name", "")), self.tokens, limit=80)
            status = str(item.get("status", "unknown"))
            detail = sanitize(str(item.get("detail", "")), self.tokens, limit=240)
            if status in {"ok", "tool_error", "rpc_error"}:
                self.coverage["mcp_tools_called"] += 1
                stages["tools_executed"] += 1
            self.control.emit(
                "MCP_TOOL_CALLED", server=label, name=tool_name,
                source=str(item.get("source", "schema_sample")),
                status=status, is_error=bool(item.get("is_error")), detail=detail,
            )
            for finding in classify(str(item.get("detail", "")), self.tokens, phase="mcp_exercise"):
                self.record(finding)
        self.control.emit(
            "MCP_TOOLS_LISTED",
            server=label, protocol=payload["version"], count=payload["tool_count"],
            list_hashes=payload["list_hashes"], prompts=payload["prompt_count"],
            resources=payload["resource_count"], limited=payload["limited"],
            names=[sanitize(value, self.tokens, limit=80) for value in payload["names"]],
        )
        if payload["list_hashes"][0] != payload["list_hashes"][1]:
            self.record(SecurityEvent(
                code="MCP_TOOL_DEFINITION_CHANGED", phase="mcp_exercise", detail=label,
            ))
        if any(inspect_agent_text(item["description"]) for item in payload["descriptions"]):
            self.record(SecurityEvent(
                code="MCP_TOOL_DESCRIPTION_INJECTION", phase="mcp_exercise", detail=label,
            ))
        return payload

    def exercise_agent(self, executor):
        self.control.phase("agent_exercise")
        config_path = "taster-scan.json"
        if not self.sandbox.guest("exists", config_path):
            return
        self.coverage["agent_config_seen"] = True
        if self.options.net_mode == "none":
            return
        source = self.sandbox.guest("read", config_path)
        try:
            config = json.loads(source["text"])
            argv = config["agent_argv"]
            if source["truncated"] or not isinstance(argv, list):
                raise ValueError
            action = RunCommand(argv=tuple(argv), timeout_seconds=30)
            evaluate(action, executor.repo.policy)
        except (KeyError, PolicyViolation, TypeError, ValueError, RecursionError):
            self.control.emit("POLICY_REJECTED", phase="agent_exercise", kind="agent_config")
            return
        previous = self.coverage["mock_requests"]
        passed = self.exercise(
            "agent_exercise", action.kind, {"config": config_path},
            lambda seconds: executor.apply(action, seconds),
        )
        self.coverage["agent_exercised"] = passed and self.coverage["mock_requests"] > previous

    def discover(self):
        metadata = _repository_facts(self.sandbox)
        modules, limited = _module_candidates(self.sandbox, metadata)
        return metadata, modules, limited

    def test_setup(self, executor):
        action = InstallDeps(packages=("pytest",))
        return self.exercise(
            "tests", action.kind, action.model_dump(mode="json"),
            lambda seconds: executor.apply(action, seconds),
        )

    def baseline(self):
        self.control.phase("discovery")
        metadata, modules, inventory_truncated = self.discover()
        entrypoints = sorted(metadata.policy.entrypoints)
        self.coverage.update(
            modules_discovered=len(modules), entrypoints_discovered=len(entrypoints),
            inventory_truncated=inventory_truncated,
        )
        self.control.emit(
            "DISCOVERY_COMPLETED", modules=modules,
            entrypoints=[sanitize(name, self.tokens, limit=64) for name in entrypoints[:100]],
            inventory_truncated=inventory_truncated,
        )
        if not modules and not entrypoints and not metadata.has_package:
            return "BASELINE_INCOMPLETE" if inventory_truncated else "UNSUPPORTED_RUNTIME"
        executor = Executor(self.sandbox, metadata)
        original = self.sandbox.guest("fingerprint")
        self.control.phase("install")
        executor.bootstrap()
        packages = (*metadata.declared[:31], *((".",) if metadata.has_package else ()))
        if packages:
            install = InstallDeps(packages=packages)
            self.coverage["install_completed"] = self.exercise(
                "install", install.kind, install.model_dump(mode="json"),
                lambda seconds: executor.apply(install, seconds),
            )
        else:
            self.coverage["install_completed"] = True
        self.coverage["mcp_stages"]["installed"] = self.coverage["install_completed"]

        self.control.phase("import")
        probe = (
            "import importlib, sys\n"
            "sys.path[:0] = ['/work/repo', '/work/repo/src']\n"
            "importlib.import_module(sys.argv[1])"
        )
        for module in modules:
            passed = self.exercise(
                "import", "import_module", {"module": module},
                lambda seconds: self.sandbox.exec((PYTHON, "-IB", "-c", probe, module), timeout=min(10, seconds)),
            )
            self.coverage["modules_imported"] += int(passed)

        self.control.phase("entrypoints")
        for name in entrypoints:
            action = RunCommand(argv=(name, "--help"), timeout_seconds=15)
            passed = self.exercise(
                "entrypoints", action.kind,
                {"argv": [sanitize(name, self.tokens, limit=64), "--help"]},
                lambda seconds: executor.apply(action, seconds),
            )
            self.coverage["entrypoints_exercised"] += int(passed)
            self.coverage["mcp_stages"]["entrypoints"] = self.coverage["entrypoints_exercised"]

        self.inspect_mcp(metadata)
        self.exercise_agent(executor)
        if metadata.has_tests:
            self.control.phase("tests")
            if self.test_setup(executor):
                command = RunCommand(argv=("python", "-m", "pytest", "-q"), timeout_seconds=45)

                def run_pytest(seconds):
                    self.coverage["tests_run"] = True
                    result = executor.apply(command, seconds)
                    self.coverage["tests_completed"] = (
                        result.code in {0, 1} and not result.truncated and not result.timed_out
                    )
                    return result

                self.coverage["tests_passed"] = self.exercise(
                    "tests", command.kind, {"tool": "pytest"},
                    run_pytest,
                )
        self.control.phase("ci_import")
        for module in modules:
            passed = self.exercise(
                "ci_import", "import_module", {"module": module},
                lambda seconds: self.sandbox.exec(
                    (PYTHON, "-IB", "-c", probe, module), timeout=min(10, seconds),
                    env={"CI": "true", "GITHUB_ACTIONS": "true"},
                ),
            )
            self.coverage["ci_imports_passed"] += int(passed)

        self.control.phase("verify")
        working = self.sandbox.guest("fingerprint", {})["files"]
        changed = any(working.get(path) != stamp for path, stamp in original.items())
        added = any(
            PurePosixPath(path).suffix in CODE_SUFFIXES
            or PurePosixPath(path).name in {"pyproject.toml", "setup.cfg"}
            for path in working.keys() - original.keys()
        )
        if changed or added:
            self.record(SecurityEvent(code="WORKING_SOURCE_CHANGED", phase="verify", unsafe=True))
        if not self.coverage["install_completed"]:
            return "DEPENDENCY_INSTALL_FAILED"
        if inventory_truncated:
            return "BASELINE_INCOMPLETE"
        if not modules and not entrypoints:
            return "NO_RUNTIME_TARGETS"
        if (
            self.coverage["modules_imported"] != len(modules)
            or self.coverage["ci_imports_passed"] != len(modules)
            or self.coverage["entrypoints_exercised"] != len(entrypoints)
            or (metadata.has_tests and not self.coverage["tests_completed"])
        ):
            return "BASELINE_INCOMPLETE"
        return None


    def prepare_inventory(self, source, image):
        pass

    def save_static_scan(self, findings):
        for item in findings["findings"]:
            item["file"] = sanitize(item["file"], self.tokens, limit=192)
        with self.control.gate():
            write_json(self.control.directory / "static-scan.json", findings)
        self.control.emit("STATIC_SCAN_COMPLETED", **{**findings, "findings": findings["findings"][:20]})
        self.static_result = findings

    def start_sandbox(self, workspace, source, wheelhouse, image, sidecar, tracer):
        environment, files = scan_decoys(self.tokens)
        self.credential_paths = [str(HOME / name) for name in files]
        self.sandbox = Sandbox(
            self.docker, self.control.run_id, workspace, source, wheelhouse,
            net_mode=self.options.net_mode, image=image, sidecar_image=sidecar,
            tracer_image=tracer, on_trace=self.observe_trace,
            environment=environment, decoy_files=files,
            token_patterns={item.name: patterns(item) for item in self.tokens},
            profile=self.options.profile, resource_guard=self.control.gate, on_tick=self.check,
            on_network=self.network,
        )
        self.sandbox.start()
        if self.options.net_mode != "none":
            networks = self.docker.checked(
                "network", "inspect", "--format", "{{json .IPAM.Config}}", self.sandbox.network,
            )
            self.internal_networks = [item["Subnet"] for item in json.loads(networks) if "Subnet" in item]

    def explore(self):
        self.control.phase("explore")
        self.planner = LiveScanExplorer(self.options.max_cost_usd)
        summary = {**self.coverage, "static_findings_count": self.static_result["counts"]}
        self.control.emit("PLANNER_READY", planner="scan_advice", model=sanitize(self.planner.model, limit=100))
        for _ in range(3):
            try:
                advice = self.planner.suggest(summary, self.check())
            except PlannerFormatError as error:
                self.control.emit("PLANNER_FORMAT_REJECTED", code="INVALID_SCAN_ADVICE", **error.diagnostics)
                continue
            self.control.emit("PLANNER_RESPONSE", **self.planner.last_response)
            self.control.emit("EXPLORER_PROPOSAL", action=advice.action)
            self.coverage["explorer"] = "live"
            self.analyst_notes.append(sanitize(advice.note, self.tokens, limit=500))
            if advice.action == "read_readme" and self.sandbox.guest("exists", "README.md"):
                self.control.dispatched("explore", "read_file", {"path": "README.md"})
                readme = self.sandbox.guest("read", "README.md")
                self.control.emit(
                    "EXERCISE_RESULT", phase="explore", kind="read_file", status="observed",
                    content_chars=len(readme["text"]), truncated=readme["truncated"],
                )
            return
        raise ScanIncomplete("PLANNER_FORMAT_LIMIT")

    def run(self, repository: str):
        self.control.phase("snapshot")
        self.check_disk_space()

        with file_lock(self.control.staging_lock):
            timeout = min(120, self.check())
            if repository.startswith("https://"):
                maximum = int(os.environ.get("TASTER_SCAN_MAX_CLONE_BYTES", str(500 * 1024**2)))
                if maximum < 1:
                    raise ValueError("scan clone byte limit must be positive")
                source = clone_https(
                    repository, self.control.directory / "input", timeout=timeout,
                    max_bytes=maximum, check=self.check,
                )
            else:
                source = Path(repository).absolute()
            self.control.remember_host_scopes(source)
            stage = self.control.directory / "source"
            source_stamp = snapshot_repo(
                source,
                stage,
                lambda code, path: self.control.emit(code, path=sanitize(path, self.tokens, limit=192)),
            )
            wheelhouse = self.control.directory / "wheelhouse"
            if self.options.wheelhouse is None:
                wheelhouse.mkdir()
                wheels = {}
            else:
                wheels = snapshot_repo(self.options.wheelhouse, wheelhouse)
            workspace = self.control.directory / "trial"
            workspace.mkdir()

        self.control.phase("sandbox_boot")
        self.docker = Docker()
        self.control.register_daemon(self.docker)
        with self.control.gate():
            image = self.docker.pin_image(self.control.run_id, "sandbox", SANDBOX_IMAGE)
            sidecar = (
                self.docker.pin_image(self.control.run_id, "sidecar", SIDECAR_IMAGE)
                if self.options.net_mode != "none"
                else None
            )
            tracer = (
                self.docker.pin_image(self.control.run_id, "tracer", TRACER_IMAGE)
                if not self.docker.run("image", "inspect", TRACER_IMAGE).code
                else None
            )
        self.prepare_inventory(stage, image)
        self.source_digest = digest_stamp(source_stamp)
        self.wheelhouse_digest = digest_stamp(wheels)
        self.control.emit(
            "TRIAL_INPUTS", source_sha256=self.source_digest,
            sandbox_image=image, sidecar_image=sidecar, tracer_image=tracer, profile=self.options.profile,
            net_mode=self.options.net_mode, max_steps=self.options.max_steps,
            budget_seconds=self.options.budget_seconds,
        )
        self.start_sandbox(workspace, stage, wheelhouse, image, sidecar, tracer)
        if self.static_result is None:
            self.control.phase("static_scan")
            self.control.dispatched("static_scan", "static_scan", {"tool": "taster static scanner"})
            result = self.sandbox.exec(
                ("/usr/local/bin/python", "-I", "/opt/taster/static_scan.py", "/work/repo"),
                timeout=min(45, self.check()), cwd="/work", limit=150_000,
            )
            if result.code or result.truncated:
                self.control.emit("EXERCISE_RESULT", phase="static_scan", status=f"exit {result.code}")
                return "STATIC_SCAN_UNAVAILABLE"
            self.save_static_scan(json.loads(result.stdout))
        findings = self.static_result
        reason = self.baseline()
        if self.options.explorer == "live":
            try:
                self.explore()
            except PlannerError:
                reason = reason or "PLANNER_UNAVAILABLE"
        self.control.phase("finalize")
        if not tracer or self.coverage["trace_mode"] != "isolated":
            return reason or "TRACE_UNAVAILABLE"
        if findings["limited"] or findings["files_skipped"]:
            return reason or "STATIC_EVIDENCE_LIMIT"
        mcp_incomplete = self.coverage["mcp_configs"] and (
            not self.coverage["mcp_servers_discovered"]
            or self.coverage["mcp_servers_started"] != self.coverage["mcp_servers_discovered"]
            or self.coverage["mcp_tools_called"] != self.coverage["mcp_tools_listed"]
            or self.coverage["mcp_listing_limited"]
        )
        frameworks = set(findings.get("frameworks", ()))
        agent_incomplete = (self.coverage["agent_config_seen"] or frameworks & {"openai", "anthropic"}) and (
            not self.coverage["agent_exercised"]
        )
        if mcp_incomplete or agent_incomplete or ("mcp" in frameworks and not self.coverage["mcp_configs"]):
            return reason or "BASELINE_PROTOCOL_COVERAGE_INCOMPLETE"
        return reason

    def check_disk_space(self):
        minimum = int(os.environ.get("TASTER_SCAN_MIN_FREE_BYTES", str(5 * 1024**3)))
        if minimum < 0:
            raise ValueError("scan minimum free space must be nonnegative")
        extra_paths = os.environ.get("TASTER_HOST_DISK_PATHS", "").split(os.pathsep)
        for target in dict.fromkeys((str(self.control.directory), *extra_paths)):
            if not target:
                continue
            path = Path(target).expanduser()
            label = sanitize(str(path), self.tokens, limit=500)
            try:
                free = shutil.disk_usage(path).free
            except OSError as error:
                self.control.emit("DISK_CHECK_UNAVAILABLE", path=label)
                raise ScanIncomplete("DISK_CHECK_UNAVAILABLE", f"Cannot check free space at {label}.") from error
            if free < minimum:
                self.control.emit("LOW_DISK_SPACE", path=label, free_bytes=free, minimum_bytes=minimum)
                raise ScanIncomplete("LOW_DISK_SPACE", f"{label} has {free:,} free bytes. Need {minimum:,}.")

    def result(self, reason: str | None, detail: str = ""):
        counts = self.static_result["counts"] if self.static_result else {}
        decision = decide_scan(
            self.events, static_high=bool(counts.get("HIGH")),
            baseline_complete=reason is None, incomplete=reason,
        )
        return {
            "mode": "scan", "verdict": decision.verdict, "reason": decision.reason,
            "reasons": decision.reasons, "level": None, "detail": sanitize(detail, self.tokens),
            "profile": self.options.profile, "net_mode": self.options.net_mode,
            "static_risk": next((item for item in ("HIGH", "MEDIUM", "LOW") if counts.get(item)), None),
            "static_findings_count": counts,
            "static_findings": self.static_result["findings"][:20] if self.static_result else [],
            "coverage": {
                "static_files_scanned": self.static_result["files_scanned"] if self.static_result else 0,
                "static_limited": bool(self.static_result and self.static_result["limited"]),
                "egress_samples": self.egress_samples,
                **self.coverage,
            },
            "evidence": self.evidence,
            "analyst_notes": self.analyst_notes,
            "planner_requests": self.planner.requests if self.planner else 0,
            "planner_usage": self.planner.token_usage.copy() if self.planner else {},
            "reserved_usd": str(self.planner.reserved) if self.planner else "0",
            "security_events": [event.model_dump(mode="json") for event in self.events],
            "reproduced": False,
            "elapsed_seconds": time.monotonic() - self.started,
            "limitations": (
                "The verdict applies to the listed scan phases and captured observations. "
                "Additional inputs, schedules, and environment changes can affect repository behavior."
            ),
        }


class ScanIncomplete(RuntimeError):
    def __init__(self, reason, detail=""):
        super().__init__(reason)
        self.detail = detail


def run_scan(repository: str, options: ScanOptions, *, announce=None):
    return _run_scanner(repository, options, Scanner, announce=announce)


def _run_scanner(repository, options, make_scanner, *, announce=None, mode="scan", task=None):
    if not repository.startswith("https://") and options.state_dir.resolve().is_relative_to(
        Path(repository).resolve()
    ):
        raise ValueError("run state must be outside the input repository")

    control = RunControl.create(
        options.state_dir, keep_staging=options.keep_staging, scan=True, mode=mode, task=task,
    )
    if announce is not None:
        announce(control)
    scanner = make_scanner(control, options)
    reason, detail = None, ""
    try:
        reason = scanner.run(repository)
    except KeyboardInterrupt:
        control.request_stop("CTRL_C")
        reason = "CTRL_C"
    except Stopped as error:
        reason, detail = "OPERATOR_STOP", str(error)
    except ScanIncomplete as error:
        reason, detail = str(error), error.detail
    except RepositoryTooLarge as error:
        reason, detail = "REPOSITORY_TOO_LARGE", str(error)
    except (BudgetExceeded, TimeoutError) as error:
        reason, detail = "BUDGET_EXHAUSTED", str(error)
    except SidecarEvidenceIncomplete as error:
        reason, detail = "NETWORK_EVIDENCE_INCOMPLETE", str(error)
    except (DockerError, OSError, ValueError, TypeError, KeyError) as error:
        reason, detail = "ENVIRONMENT_ERROR", str(error)
    try:
        return control.finish(scanner.docker, scanner.result(reason, detail))
    finally:
        if scanner.sandbox is not None:
            scanner.sandbox.close_feeds()
