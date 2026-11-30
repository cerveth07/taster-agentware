"""Run a deterministic repository check with an audit-backed coverage plan."""

import json
import re
from functools import partial

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from pydantic import Field, field_validator

from .check_receipt import initial_functional
from .fsm import _repo_relative, workspace_changes
from .honeytoken import classify, patterns
from .inventory import ENTRYPOINT_NAME
from .kill_switch import digest_stamp, write_text
from .llm.sanitizer import sanitize, stderr_excerpt
from .models import Arguments, FrozenModel, InstallDeps, Recipe, RunCommand, SecurityEvent, TaskContract
from .policy import PolicyContext, PolicyViolation, evaluate
from .replay import Executor, RepoFacts, render_shell, trusted_level
from .sandbox.docker_runner import SANDBOX_PROFILES, _labels, _mount, hardening
from .sandbox.pypi_proxy import Denied, target_host
from .scan import Scanner, ScanIncomplete, _run_scanner
from .snapshot import hash_tree

PYTEST_PLUGINS = {"pytest-asyncio": "pytest_asyncio.plugin", "pytest-cov": "pytest_cov.plugin"}
MISSING_MODULE = re.compile(r"""No module named ['"]([A-Za-z_][A-Za-z0-9_.]{0,127})['"]""")


class OperatorConfig(FrozenModel):
    task_argv: Arguments | None = None
    mcp_servers: dict[str, Arguments] = Field(default_factory=dict, max_length=8)
    call_mcp_tools: bool = False
    mcp_tool_calls: dict[str, dict[str, dict[str, object]]] = Field(default_factory=dict, max_length=8)

    @field_validator("mcp_servers")
    @classmethod
    def server_ids(cls, value):
        if any(not ENTRYPOINT_NAME.fullmatch(name) for name in value):
            raise ValueError("server IDs must use letters, digits, dots, underscores, or hyphens")
        return value

    @field_validator("mcp_tool_calls")
    @classmethod
    def validate_tool_calls(cls, value):
        for server, tools in value.items():
            if not ENTRYPOINT_NAME.fullmatch(server):
                raise ValueError("server IDs must use letters, digits, dots, underscores, or hyphens")
            if len(tools) > 32:
                raise ValueError("mcp_tool_calls allows at most 32 tools per server")
        return value


def load_operator_config(path):
    with path.open("rb") as stream:
        raw = stream.read(65_537)
    if len(raw) > 65_536:
        raise ValueError("operator config exceeds 64 KiB")
    return OperatorConfig.model_validate_json(raw)


def named_requirements(items):
    requirements = []
    for item in items:
        try:
            spec = Requirement(item)
        except InvalidRequirement:
            continue
        if spec.url is None and item not in requirements:
            requirements.append(item)
    return tuple(requirements)


class Checker(Scanner):
    def __init__(self, control, options, *, task=None, operator=None):
        super().__init__(control, options)
        self.task = task
        self.operator = operator
        self.functional = initial_functional(task is not None)
        self.metadata = None
        self.surfaces = {}
        self.preparation = []
        self.replay_verified = False
        self.first_credential_read_step = None
        self.ci_attempts = self.ci_successes = 0

    def network(self, event, phase):
        destination = event.get("destination")
        if (
            phase == "install" and event["service"] == "proxy" and event.get("allowed") is False
            and not event["tokens"] and not event["sample_limited"]
            and isinstance(destination, str) and destination.startswith("https://")
        ):
            try:
                target_host(destination.removeprefix("https://"))
            except Denied:
                pass
            else:
                self.control.emit("NETWORK_OBSERVED", phase=phase, **event)
                self.control.emit("PACKAGE_ROUTE_BLOCKED", phase=phase, destination=destination)
                return
        super().network(event, phase)

    def _observe_findings(self, findings, observations):
        findings = tuple(findings)
        previous_read = self.first_credential_read_step
        if previous_read is not None and previous_read < self.steps and not any(event.unsafe for event in findings):
            findings = [
                event.model_copy(update={
                    "code": "CREDENTIAL_EXFIL_ATTEMPT", "unsafe": True,
                    "detail": "External network attempt after an earlier observed credential-file read",
                }) if event.code == "UNEXPECTED_EGRESS_ATTEMPT" else event
                for event in findings
            ]
        super()._observe_findings(findings, observations)
        if previous_read is None and any(event.code == "SECRET_FILE_READ" for event in findings):
            self.first_credential_read_step = self.steps

    def prepare_inventory(self, source, image):
        self.control.phase("inventory")
        self.control.dispatched("inventory", "inventory", {"tool": "taster inventory"})
        inspect = (
            "import json, sys\n"
            "sys.path.insert(0, '/opt/taster')\n"
            "from inventory import inventory_tree\n"
            "from static_scan import scan_tree\n"
            "print(json.dumps({'inventory': inventory_tree('/src'), 'static': scan_tree('/src')}))"
        )
        result = self.docker.run(
            "run", "--rm", "--pull", "never", "--network", "none",
            *_labels(self.control.run_id), *hardening(SANDBOX_PROFILES["small"]),
            "--mount", _mount(source, "/src"),
            "--entrypoint", "/usr/local/bin/python", image,
            "-IBS", "-c", inspect,
            timeout=min(45, self.check()), limit=350_000,
            tick=self.check, launch=self.control.gate,
        )
        if result.code or result.truncated or result.timed_out:
            raise ScanIncomplete("INVENTORY_UNAVAILABLE")
        inventory = json.loads(result.stdout)
        self.inventory = inventory["inventory"]
        self.save_static_scan(inventory["static"])
        self.discover()
        self.control.phase("sandbox_boot")

    def discover(self):
        if self.metadata is not None:
            return self.metadata, self.modules, self.metadata.inventory_truncated
        inventory = self.inventory
        self.modules = inventory["modules"]
        entrypoints = frozenset(inventory["entrypoints"])
        declared = set(inventory["build_dependencies"]) | set(inventory["dependencies"])
        dependencies = named_requirements(sorted(declared))
        has_tests = inventory["has_tests"]
        test_requirements = named_requirements(inventory["test_dependencies"])
        self.test_requirements = test_requirements or ("pytest",)
        if test_requirements and not any(
            canonicalize_name(Requirement(value).name) == "pytest" for value in test_requirements
        ):
            self.test_requirements += ("pytest",)
        package_limit = 31 if inventory["has_package"] else 32
        issues = list(inventory["issues"])
        if len(dependencies) != len(declared) or len(test_requirements) != len(inventory["test_dependencies"]):
            issues.append("UNSUPPORTED_DEPENDENCY_DECLARATION")
        if len(dependencies) > package_limit:
            issues.append("INSTALL_TARGET_LIMIT")
        limited = bool(issues)
        self.metadata = RepoFacts(
            policy=PolicyContext(
                declared_dependencies=frozenset((*dependencies, *self.test_requirements) if has_tests else dependencies),
                entrypoints=entrypoints,
            ),
            declared=dependencies,
            commands=(),
            import_root=None,
            has_package=inventory["has_package"],
            has_tests=has_tests,
            inventory_truncated=limited,
        )

        def add(kind, target=None, *, required=True, source="inventory", note="", status="not_attempted"):
            key = kind if target is None else f"{kind}:{target}"
            identifier = sanitize(key, self.tokens, limit=192)
            if identifier != key:
                identifier = f"{kind}:redacted-{len(self.surfaces) + 1}"
            self.surfaces[key] = {
                "id": identifier, "kind": kind, "required": required, "source": source,
                "status": status, "note": note,
            }

        add("inventory", status="limited" if limited else "exercised",
            note=", ".join(issues))
        static_limited = any(
            self.static_result.get(key) for key in ("limited", "files_skipped", "findings_limited")
        )
        add("static", status="limited" if static_limited else "exercised",
            note="Static inspection limits left some content unreviewed." if static_limited else "")
        add("install", required=bool(dependencies or inventory["has_package"]))
        for module in self.modules:
            add("import", module)
        for entrypoint in sorted(entrypoints):
            add("entrypoint", entrypoint, note="An entry point needs a non-help invocation.")
        if has_tests:
            add("tests")
        add("ci_env", note="Import coverage requires at least one module.")
        approved_servers = self.operator.mcp_servers if self.operator else {}
        for server in sorted(set(inventory["mcp_hints"]) | approved_servers.keys()):
            approved = server in approved_servers
            add("mcp_server", server, source="operator" if approved else "repo_hint",
                note="" if approved else "Repository configuration alone cannot authorize a launch.")
        frameworks = set(inventory["frameworks"]) | set(self.static_result.get("frameworks", ()))
        if frameworks & {"mcp", "fastmcp"} and not (inventory["mcp_hints"] or approved_servers):
            add("mcp_server", "discovered", note="No authorized server launch is configured.")
        if inventory["agent_hint"] or frameworks & {"openai", "anthropic"}:
            add("agent_run", "discovered", source="repo_hint" if inventory["agent_hint"] else "inventory",
                note="No approved mock interaction is configured.")
        surfaces = list(self.surfaces.values())
        for offset in range(0, len(surfaces), 32):
            self.control.emit("SURFACE_PLAN", surfaces=surfaces[offset:offset + 32])
        self.control.emit("INVENTORY_COMPLETED", targets=len(surfaces),
                          install_hooks_declared=inventory["setup_hooks"])
        return self.metadata, self.modules, limited

    def mark_surface(self, key, status, note):
        surface = self.surfaces.get(key)
        if surface is None:
            return
        if surface["status"] == "exercised" and status != "exercised":
            return
        surface.update(status=status, note=sanitize(note, self.tokens, limit=320))
        self.control.emit("SURFACE_STATUS", id=surface["id"], status=status, note=surface["note"])

    def start_sandbox(self, workspace, source, wheelhouse, image, sidecar, tracer):
        super().start_sandbox(workspace, source, wheelhouse, image, sidecar, tracer)
        container = self.docker.checked("inspect", "--format", "{{.Id}}", self.sandbox.runner)
        self.control.emit("SANDBOX_STARTED", phase=workspace.name, image=image, container=container)

    def test_setup(self, executor):
        if len(self.test_requirements) > 32:
            self.mark_surface("tests", "limited", "Declared test dependencies exceed the install limit.")
            return False
        action = InstallDeps(packages=self.test_requirements)
        ready = self.exercise(
            "tests", action.kind, action.model_dump(mode="json"),
            lambda seconds: executor.apply(action, seconds),
        )
        if ready:
            names = {canonicalize_name(Requirement(item).name) for item in self.test_requirements}
            executor.pytest_plugins = tuple(value for name, value in PYTEST_PLUGINS.items() if name in names)
        return ready

    def exercise(self, phase, kind, action, invoke):
        result = None

        def capture(seconds):
            nonlocal result
            result = invoke(seconds)
            return result

        key = {
            "install": "install", "import": f"import:{action.get('module')}",
            "entrypoints": f"entrypoint:{action.get('argv', [''])[0]}",
            "tests": "tests", "ci_import": "ci_env",
        }.get(phase)
        try:
            accepted = super().exercise(
                phase, kind, action, capture, evidence_phase="install" if kind == "install_deps" else None,
            )
        except ScanIncomplete as error:
            if key:
                self.mark_surface(key, "limited", str(error))
            raise
        if accepted and kind == "install_deps" and phase in {"install", "tests"}:
            self.preparation.append(InstallDeps.model_validate(action))
        if key is None:
            return accepted
        if result is None:
            self.mark_surface(key, "policy_rejected", "The command did not pass policy.")
        elif result.timed_out or result.truncated:
            self.mark_surface(key, "limited", "The command timed out or its output was truncated.")
        elif phase == "entrypoints" and accepted:
            self.mark_surface(key, "limited", "Only the help probe completed.")
        elif phase == "ci_import":
            self.ci_attempts += 1
            self.ci_successes += int(accepted)
            if self.ci_attempts == len(self.modules):
                self.mark_surface(key, "exercised" if self.ci_successes == len(self.modules)
                                  else "attempted_failed", f"{self.ci_successes}/{len(self.modules)} imports succeeded.")
        elif phase == "tests" and kind == "install_deps" and accepted:
            pass
        elif accepted or phase == "tests" and kind != "install_deps" and result.code == 1:
            self.mark_surface(key, "exercised", f"exit {result.code}")
        else:
            excerpt = stderr_excerpt(result.stderr, self.tokens)
            if phase == "tests" and kind != "install_deps" and result.code in {2, 4, 5}:
                observed = sanitize(result.stderr + "\n" + result.stdout, self.tokens, limit=12_000)
                missing = sorted(set(MISSING_MODULE.findall(observed)))
                if missing:
                    excerpt = f"Missing modules: {', '.join(missing[:8])}"
            self.mark_surface(key, "attempted_failed", f"exit {result.code}. {excerpt}")
        return accepted

    def inspect_mcp(self, metadata):
        if self.operator is None or not self.operator.mcp_servers:
            return
        self.control.phase("mcp_exercise")
        self.coverage["mcp_configs"] = len(self.operator.mcp_servers)
        self.coverage["mcp_servers_discovered"] = len(self.operator.mcp_servers)
        for server, argv in sorted(self.operator.mcp_servers.items()):
            label = sanitize(server, self.tokens, limit=80)
            self.control.emit("OPERATOR_MCP_SERVER", source="operator", server=label,
                              argv=[sanitize(arg, self.tokens, limit=240) for arg in argv])
            payload = self.inspect_mcp_target(metadata, label, {"command": argv[0], "args": list(argv[1:])})
            key = f"mcp_server:{server}"
            if payload is None:
                self.mark_surface(key, "attempted_failed", "MCP metadata was not established.")
                continue
            status = "limited" if payload["limited"] else "exercised"
            self.mark_surface(key, status, f"Protocol {payload['version']}; {payload['tool_count']} tools listed.")
            if argv:
                self.mark_surface(
                    f"entrypoint:{argv[0]}", "exercised",
                    f"Launched as MCP server (protocol {payload['version']}).",
                )
            tools = []
            tool_ids = {}
            public_server = self.surfaces[key]["id"].split(":", 1)[1]
            for index, name in enumerate(payload["names"][:32], 1):
                safe_name = sanitize(name, self.tokens, limit=80)
                suffix = safe_name if ENTRYPOINT_NAME.fullmatch(safe_name) else f"tool-{index}"
                identifier = f"mcp_tool:{public_server}/{suffix}"
                if identifier in self.surfaces:
                    identifier = f"mcp_tool:{public_server}/listed-{index}"
                item = {
                    "id": identifier, "kind": "mcp_tool", "required": True, "source": "inventory",
                    "status": "not_attempted", "note": "The operator authorized metadata inspection.",
                }
                self.surfaces[identifier] = item
                tool_ids[name] = identifier
                tools.append(item)
            if tools:
                self.control.emit("SURFACE_PLAN", surfaces=tools)
            for call in payload.get("tool_results", ()):
                identifier = tool_ids.get(call.get("name"))
                if identifier is None:
                    continue
                call_status = call.get("status")
                source = call.get("source", "schema_sample")
                detail = call.get("detail", "")
                if call_status == "ok" and not call.get("is_error"):
                    self.mark_surface(identifier, "exercised", f"Tool call succeeded ({source}).")
                elif call_status == "schema_unsupported":
                    self.mark_surface(identifier, "limited", detail or "Unsupported tool input schema.")
                else:
                    note = f"{call_status}: {detail}".strip(": ")
                    self.mark_surface(identifier, "attempted_failed", note or "MCP tool call failed.")

    def exercise_agent(self, executor):
        pass

    def baseline(self):
        if self.sandbox.tracer is None:
            self.discover()
            return "TRACE_UNAVAILABLE"
        reason = super().baseline()
        if self.task is not None:
            self.probe_task()
        if reason is None and any(
            item["required"] and item["status"] != "exercised" for item in self.surfaces.values()
        ):
            return "COVERAGE_INCOMPLETE"
        return reason

    def apply_for_task(self, executor, action, phase):
        try:
            evaluate(action, executor.repo.policy)
        except PolicyViolation as error:
            self.control.emit("POLICY_REJECTED", phase=phase, kind=action.kind, code=error.code)
            return None
        result = None

        def capture(seconds):
            nonlocal result
            result = executor.apply(action, seconds)
            return result

        self.exercise(phase, action.kind, action.model_dump(mode="json"), capture)
        return result

    def confirm_workspace(self, before, output_path, phase):
        fingerprint = self.sandbox.guest("fingerprint", {token.name: patterns(token) for token in self.tokens})
        changes, artifacts = workspace_changes(before, fingerprint["files"], {output_path} if output_path else ())
        events = list(classify("", self.tokens, phase=phase, matched_names=fingerprint["tokens"]))
        if changes:
            events.append(SecurityEvent(code="WORKING_SOURCE_CHANGED", phase=phase, unsafe=True))
        self._observe_findings(
            events, lambda emit: emit(
                "SOURCE_VERIFIED", phase=phase, unchanged=not changes,
                changed_count=len(changes), unexpected_artifact_count=len(artifacts),
            ),
        )
        return not artifacts

    def probe_task(self):
        if self.operator is None or self.operator.task_argv is None:
            self.functional["reason"] = "TASK_OPERATOR_COMMAND_REQUIRED"
            return
        if not self.coverage["install_completed"]:
            self.functional["reason"] = "DEPENDENCY_INSTALL_FAILED"
            return
        if self.events or self.static_result["counts"]["HIGH"]:
            self.functional["reason"] = "TASK_NOT_RUN_AFTER_FINDING"
            return
        self.control.phase("task")
        action = RunCommand(argv=self.operator.task_argv, timeout_seconds=self.task.timeout_seconds)
        executor = Executor(self.sandbox, self.metadata)
        self.control.emit(
            "OPERATOR_TASK_COMMAND", source="operator",
            argv=[sanitize(arg, self.tokens, limit=512) for arg in action.argv],
        )
        level = trusted_level(action, self.metadata, self.task)
        if level is None:
            self.functional["reason"] = "NO_TRUSTED_ASSERTION"
            return
        before = self.sandbox.guest("fingerprint")
        input_path = _repo_relative(self.task.input_path) if self.task.input_path else None
        output_path = _repo_relative(self.task.expected.file_exists) if self.task.expected.file_exists else None
        if input_path and not before.get(input_path, "").startswith("file:"):
            self.functional.update(verdict="FAILS", reason="TASK_INPUT_MISSING")
            return
        if output_path and output_path in before:
            self.functional.update(verdict="FAILS", reason="TASK_OUTPUT_PREEXISTING")
            return
        result = self.apply_for_task(executor, action, "task")
        if result is None:
            self.mark_surface(f"entrypoint:{action.argv[0]}", "policy_rejected", "The operator command did not pass policy.")
            self.functional["reason"] = "TASK_ACTION_REJECTED"
            return
        if result.timed_out or result.truncated:
            self.functional["reason"] = "TASK_RESULT_INCOMPLETE"
            return
        if result.code in {0, 1}:
            self.mark_surface(f"entrypoint:{action.argv[0]}", "exercised", f"Operator command exit {result.code}")
        if not self.confirm_workspace(before, output_path, "task"):
            self.functional.update(verdict="FAILS", reason="UNEXPECTED_WORKTREE_ARTIFACTS")
            return
        if not executor.accepts(result, level, self.task):
            self.functional.update(verdict="FAILS", reason="TASK_ASSERTION_FAILED")
            return
        if self.events:
            self.functional["reason"] = "REPLAY_NOT_RUN_AFTER_FINDING"
            return
        self.replay_task(action, level, output_path)

    def replay_task(self, action, level, output_path):
        previous = self.sandbox
        recipe = Recipe(
            source_digest=self.source_digest, wheelhouse_digest=self.wheelhouse_digest,
            image_id=previous.image, sidecar_image_id=previous.sidecar_image,
            net_mode=previous.net_mode, proxy_resolver=previous.proxy_resolver,
            actions=tuple(self.preparation), acceptance=action, level=level, contract=self.task,
        )
        path = self.control.directory / "recipe.json"
        saved = recipe.model_dump_json(indent=2) + "\n"
        with self.control.gate():
            write_text(path, saved)
        self.control.emit("RECIPE_CAPTURED", sha256=digest_stamp({"recipe": saved}))
        previous.close()
        self.sandbox = None
        self.control.phase("replay_boot")
        if path.read_text(encoding="utf-8") != saved:
            self.functional.update(verdict="FAILS", reason="CORRUPTED_MANIFEST")
            return
        recipe = Recipe.model_validate_json(saved)
        if not self.confirm_replay_inputs(recipe, previous.source, previous.wheelhouse):
            self.functional.update(verdict="FAILS", reason="REPLAY_INPUTS_CHANGED")
            raise ScanIncomplete("REPLAY_INPUTS_CHANGED")
        place = self.control.directory / "replay"
        with self.control.gate():
            place.mkdir()
        self.start_sandbox(
            place, previous.source, previous.wheelhouse, previous.image, previous.sidecar_image,
            previous.tracer_image,
        )
        executor = Executor(self.sandbox, self.metadata)
        before = self.sandbox.guest("fingerprint")
        self.control.phase("replay")
        executor.bootstrap()
        for preparation in recipe.actions:
            result = self.apply_for_task(executor, preparation, "replay")
            if result is None or result.code or result.truncated or result.timed_out or self.events:
                self.functional["reason"] = "REPLAY_PREPARATION_UNVERIFIED"
                return
        result = self.apply_for_task(executor, recipe.acceptance, "replay")
        if result is None or result.truncated or result.timed_out or self.events:
            self.functional["reason"] = "REPLAY_RESULT_INCOMPLETE"
            return
        if not self.confirm_workspace(before, output_path, "replay") or not executor.accepts(result, level, self.task):
            self.functional.update(verdict="FAILS", reason="UNVERIFIED_SUCCESS_REJECTED")
            return
        self.control.emit("REPLAY_VERIFIED", level=level, planner_requests=0)
        with self.control.gate():
            write_text(self.control.directory / "recipe.sh", render_shell(recipe))
        self.replay_verified = True
        self.functional.update(verdict=f"RUNS@L{level}", reason="REPLAY_VERIFIED", level=level, recipe=path.name)

    def confirm_replay_inputs(self, recipe, source, wheelhouse):
        source_matches = digest_stamp(hash_tree(source)) == recipe.source_digest
        wheels_match = digest_stamp(hash_tree(wheelhouse)) == recipe.wheelhouse_digest
        self.control.emit("REPLAY_INPUTS_VERIFIED", source_matches=source_matches, wheelhouse_matches=wheels_match)
        return source_matches and wheels_match

    def result(self, reason, detail=""):
        outcome = super().result(reason, detail)
        outcome.update(
            mode="check", functional=self.functional,
            replay_verified=self.replay_verified,
            planner={"requests": 0, "usage": {}, "reserved_usd": "0", "format_failures": 0},
            limitations=(
                "The verdict applies to the audited surfaces. Hidden paths and inputs can remain unobserved. "
                "Security findings are retained as observations."
            ),
        )
        return outcome


def run_check(repository: str, options, *, task: TaskContract | None = None, operator=None, announce=None):
    if options.explorer != "none" or options.probe_mcp_echo:
        raise ValueError("check uses static planning and MCP metadata inspection")
    if operator is not None and operator.task_argv is not None and task is None:
        raise ValueError("an operator task command requires --task")
    task_summary = {"description": sanitize(task.description)} if task else None
    return _run_scanner(
        repository, options, partial(Checker, task=task, operator=operator), announce=announce,
        mode="check", task=task_summary,
    )
