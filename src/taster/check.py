"""Run a deterministic repository check with an audit-backed coverage plan."""

import json
import re
from functools import partial

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from .check_receipt import initial_functional
from .llm.sanitizer import sanitize, stderr_excerpt
from .models import InstallDeps, TaskContract
from .policy import PolicyContext
from .replay import RepoFacts
from .sandbox.docker_runner import SANDBOX_PROFILES, _labels, _mount, hardening
from .scan import Scanner, ScanIncomplete, _run_scanner

PYTEST_PLUGINS = {"pytest-asyncio": "pytest_asyncio.plugin", "pytest-cov": "pytest_cov.plugin"}
MISSING_MODULE = re.compile(r"""No module named ['"]([A-Za-z_][A-Za-z0-9_.]{0,127})['"]""")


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
    def __init__(self, control, options, *, task=None):
        super().__init__(control, options)
        self.task = task
        self.functional = initial_functional(task is not None)
        self.surfaces = {}
        self.ci_attempts = self.ci_successes = 0

    def prepare_inventory(self, source, image):
        self.control.phase("inventory")
        self.control.dispatched("inventory", "inventory", {"tool": "taster inventory"})
        result = self.docker.run(
            "run", "--rm", "--pull", "never", "--network", "none",
            *_labels(self.control.run_id), *hardening(SANDBOX_PROFILES["small"]),
            "--mount", _mount(source, "/src"),
            "--entrypoint", "/usr/local/bin/python", image,
            "-IBS", "/opt/taster/inventory.py", "/src",
            timeout=min(25, self.check()), limit=200_000,
            tick=self.check, launch=self.control.gate,
        )
        if result.code or result.truncated or result.timed_out:
            raise ScanIncomplete("INVENTORY_UNAVAILABLE")
        self.inventory = json.loads(result.stdout)
        self.control.phase("sandbox_boot")

    def discover(self):
        inventory = self.inventory
        self.modules = inventory["modules"]
        entrypoints = frozenset(inventory["entrypoints"])
        dependencies = named_requirements((*inventory["build_dependencies"], *inventory["dependencies"]))
        has_tests = inventory["has_tests"]
        test_requirements = named_requirements(inventory["test_dependencies"])
        self.test_requirements = test_requirements or ("pytest",)
        if test_requirements and not any(
            canonicalize_name(Requirement(value).name) == "pytest" for value in test_requirements
        ):
            self.test_requirements += ("pytest",)
        package_limit = 31 if inventory["has_package"] else 32
        limited = bool(inventory["issues"] or len(dependencies) > package_limit)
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
            self.surfaces[key] = {
                "id": key, "kind": kind, "required": required, "source": source,
                "status": status, "note": note,
            }

        add("inventory", status="limited" if limited else "exercised",
            note=", ".join(inventory["issues"]) or ("package count exceeds one install step" if limited else ""))
        add("install", required=bool(dependencies or inventory["has_package"]))
        for module in self.modules:
            add("import", module)
        for entrypoint in sorted(entrypoints):
            add("entrypoint", entrypoint, note="An entry point needs a non-help invocation.")
        if has_tests:
            add("tests")
        add("ci_env", note="Import coverage requires at least one module.")
        for server in inventory["mcp_hints"]:
            add("mcp_server", server, source="repo_hint",
                note="Repository configuration is untrusted. A launch was not authorized.")
        frameworks = set(inventory["frameworks"]) | set(self.static_result.get("frameworks", ()))
        if frameworks & {"mcp", "fastmcp"} and not inventory["mcp_hints"]:
            add("mcp_server", "discovered", note="No authorized server launch is configured.")
        if inventory["agent_hint"] or frameworks & {"openai", "anthropic"}:
            add("agent_run", "discovered", source="repo_hint" if inventory["agent_hint"] else "inventory",
                note="No approved mock interaction is configured.")
        self.control.emit(
            "INVENTORY_COMPLETED", surfaces=list(self.surfaces.values()),
            install_hooks_declared=inventory["setup_hooks"],
        )
        return self.metadata, self.modules, limited

    def mark_surface(self, key, status, note):
        surface = self.surfaces.get(key)
        if surface is None:
            return
        if surface["status"] == "exercised" and status != "exercised":
            return
        surface.update(status=status, note=sanitize(note, self.tokens, limit=320))
        self.control.emit("SURFACE_STATUS", id=key, status=status, note=surface["note"])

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
            accepted = super().exercise(phase, kind, action, capture)
        except ScanIncomplete as error:
            if key:
                self.mark_surface(key, "limited", str(error))
            raise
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
        pass

    def exercise_agent(self, executor):
        pass

    def baseline(self):
        if self.sandbox.tracer is None:
            self.discover()
            return "TRACE_UNAVAILABLE"
        reason = super().baseline()
        if reason is None and any(
            item["required"] and item["status"] != "exercised" for item in self.surfaces.values()
        ):
            return "COVERAGE_INCOMPLETE"
        return reason

    def result(self, reason, detail=""):
        outcome = super().result(reason, detail)
        outcome.update(
            mode="check", functional=self.functional,
            planner={"requests": 0, "usage": {}, "reserved_usd": "0", "format_failures": 0},
            limitations=(
                "The verdict applies to the audited surfaces. Hidden paths and inputs can remain unobserved. "
                "Security findings are retained as observations."
            ),
        )
        return outcome


def run_check(repository: str, options, *, task: TaskContract | None = None, announce=None):
    task_summary = {"description": sanitize(task.description)} if task else None
    return _run_scanner(
        repository, options, partial(Checker, task=task), announce=announce,
        mode="check", task=task_summary,
    )
