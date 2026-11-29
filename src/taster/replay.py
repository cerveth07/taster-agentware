"""Policy-checked action execution and deterministic acceptance in either sandbox."""

import ast
import json
import re
import shlex
import tomllib
from configparser import ConfigParser, Error as ConfigError
from dataclasses import dataclass

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from .models import (
    Command,
    CopyExampleConfig,
    InstallDeps,
    ListDir,
    ReadFile,
    Recipe,
    RunCommand,
    TaskContract,
    WriteEnvFile,
    is_full_pytest_suite,
)
from .policy import PolicyContext, evaluate
from .sandbox.docker_runner import CommandResult, DockerError, Sandbox

SYSTEM_PYTHON = "/usr/local/bin/python"
PYTHON = "/work/venv/bin/python"
PIP = (
    PYTHON,
    "-IB",
    "-m",
    "pip",
    "--isolated",
    "install",
    "--no-index",
    "--find-links",
    "/wheelhouse",
    "--only-binary",
    ":all:",
    "--no-cache-dir",
    "--disable-pip-version-check",
)
PATH = "/work/venv/bin:/usr/local/bin:/usr/bin:/bin"
HELP = frozenset({"--help", "-h", "--version", "-V", "-VV"})


def _pip_argv(net_mode):
    if net_mode == "pypi-proxy":
        index = PIP.index("--no-index")
        return (*PIP[:index], "--index-url", "https://pypi.org/simple", *PIP[index + 1 :])
    return PIP


@dataclass(frozen=True)
class RepoFacts:
    policy: PolicyContext
    declared: tuple[str, ...]
    commands: tuple[tuple[str, ...], ...]
    import_root: str | None
    has_package: bool
    has_tests: bool
    documented_options: tuple[str, ...] = ()
    has_src_layout: bool = False
    root_scripts: tuple[str, ...] = ()
    inventory_truncated: bool = False


def _setup_keywords(source):
    try:
        tree = ast.parse(source)
    except (SyntaxError, RecursionError):
        return {}
    result = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
        if name != "setup":
            continue
        for keyword in node.keywords:
            if keyword.arg not in {"entry_points", "install_requires", "name"}:
                continue
            try:
                value = keyword.value
                if (
                    isinstance(value, ast.Call)
                    and isinstance(value.func, ast.Name)
                    and value.func.id == "dict"
                    and not value.args
                    and all(item.arg is not None for item in value.keywords)
                ):
                    result[keyword.arg] = {
                        item.arg: ast.literal_eval(item.value) for item in value.keywords
                    }
                else:
                    result[keyword.arg] = ast.literal_eval(value)
            except (ValueError, TypeError, RecursionError):
                continue
    return result


def _setup_cfg_metadata(source):
    config = ConfigParser(interpolation=None)
    try:
        config.read_string(source)
        return (
            config.get("metadata", "name", fallback=None),
            config.get("options.entry_points", "console_scripts", fallback=""),
        )
    except ConfigError:
        return None, ""


def facts(sandbox: Sandbox) -> RepoFacts:
    listing = sandbox.guest("list", ".")
    root = set(listing["entries"])

    def text(path):
        if path not in root or not sandbox.guest("exists", path):
            return ""
        data = sandbox.guest("read", path)
        return data["text"] if not data["truncated"] else ""

    try:
        parsed = tomllib.loads(text("pyproject.toml"))
    except tomllib.TOMLDecodeError:
        parsed = {}
    project = parsed.get("project", {})
    if not isinstance(project, dict):
        project = {}
    deps = project.get("dependencies", ())
    requirements = list(deps) if isinstance(deps, list) else []
    scripts = project.get("scripts", {})
    entrypoints = set(scripts) if isinstance(scripts, dict) else set()
    setup = _setup_keywords(text("setup.py"))
    if isinstance(setup.get("install_requires"), (list, tuple)):
        requirements.extend(setup["install_requires"])
    setup_entries = setup.get("entry_points")
    console = setup_entries.get("console_scripts") if isinstance(setup_entries, dict) else None
    if isinstance(console, str):
        console = console.splitlines()
    cfg_name, cfg_console = _setup_cfg_metadata(text("setup.cfg"))
    setup_console = console if isinstance(console, (list, tuple)) else ()
    entrypoints.update(
        line.split("=", 1)[0].strip()
        for line in (*setup_console, *cfg_console.splitlines())
        if isinstance(line, str) and "=" in line
    )
    requirements.extend(
        line.split("#")[0].strip() for line in text("requirements.txt").splitlines()
    )
    readme = next(
        (
            path
            for path in sorted(root)
            if path.lower()
            in {
                "readme",
                "readme.md",
                "readme.rst",
                "readme.txt",
            }
        ),
        "",
    )
    document = text(readme)
    options = tuple(
        dict.fromkeys(re.findall(r"(?<![\w-])--[A-Za-z][A-Za-z0-9-]{1,47}\b", document))
    )
    commands = []
    for line in document.splitlines():
        line = line.strip().removeprefix("$ ").strip()
        if not line or not line.startswith(("python ", "python3 ", "pytest", "pip ", *entrypoints)):
            continue
        try:
            argv = shlex.split(line, comments=True)
        except ValueError:
            continue
        if argv[:2] == ["pip", "install"]:
            requirements.extend(argv[2:])
        elif argv:
            commands.append(("python", "-m", *argv) if argv[0] == "pytest" else tuple(argv))

    has_package = "setup.py" in root or "pyproject.toml" in root
    name = project.get("name")
    distribution = name or setup.get("name") or cfg_name
    own_package = (
        canonicalize_name(distribution) if has_package and isinstance(distribution, str) else None
    )
    declared = []
    for value in requirements:
        if not isinstance(value, str) or not value:
            continue
        try:
            requirement = Requirement(value)
        except InvalidRequirement:
            continue
        if (
            requirement.url is None
            and canonicalize_name(requirement.name) != own_package
            and value not in declared
        ):
            declared.append(value)
    has_tests = "tests/" in root or any(
        name.startswith("test_") and name.endswith(".py") for name in root
    )
    allowed = frozenset(declared) | ({"pytest"} if has_tests else set())
    policy = PolicyContext(declared_dependencies=allowed, entrypoints=frozenset(entrypoints - {""}))
    import_root = name.replace("-", "_") if isinstance(name, str) else None
    if import_root is not None and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", import_root):
        import_root = None
    return RepoFacts(
        policy,
        tuple(declared),
        tuple(commands),
        import_root,
        has_package,
        has_tests,
        options[:48],
        "src/" in root,
        tuple(sorted(name for name in root if name.endswith(".py")))[:24],
        inventory_truncated=listing["truncated"],
    )


def is_help(command: Command) -> bool:
    return bool(HELP.intersection(command.argv))


def trusted_level(command: RunCommand, repo: RepoFacts, contract: TaskContract | None):
    if is_help(command):
        return None
    if contract is not None:
        return 3
    if is_full_pytest_suite(command.argv) and repo.has_tests:
        return 3
    if command.argv[0] in repo.policy.entrypoints or command.argv in repo.commands:
        return 2
    return None


class Executor:
    def __init__(self, sandbox: Sandbox, repo: RepoFacts):
        self.sandbox = sandbox
        self.repo = repo

    def bootstrap(self):
        result = self.sandbox.exec(
            (SYSTEM_PYTHON, "-IB", "-m", "venv", "/work/venv"), timeout=20, cwd="/work"
        )
        if result.code:
            raise DockerError("sandbox Python virtual environment could not be initialized")

    def installed_packages(self, timeout: int) -> str | None:
        source = """import json, os, sysconfig
site = sysconfig.get_path('purelib', vars={'base': '/work/venv'})
with os.scandir(site) as entries:
    names = [entry.name for entry in entries if entry.name.endswith('.dist-info')
             and entry.is_dir(follow_symlinks=False)]
print(json.dumps(sorted(names)))
"""
        result = self.sandbox.exec(
            (SYSTEM_PYTHON, "-IS", "-c", source),
            timeout=min(timeout, 5),
            cwd="/work",
            observe=False,
        )
        return result.stdout if result.code == 0 and not result.truncated else None

    def apply(self, action, timeout: int):
        evaluate(action, self.repo.policy)
        if isinstance(action, (ReadFile, ListDir, WriteEnvFile, CopyExampleConfig)):
            verb, args = {
                "read_file": ("read", ("path",)),
                "list_dir": ("list", ("path",)),
                "write_env_file": ("write-env", ("values",)),
                "copy_example_config": ("copy", ("source", "target")),
            }[action.kind]
            try:
                value = self.sandbox.guest(verb, *(getattr(action, key) for key in args))
            except DockerError as exc:
                return CommandResult(1, "", str(exc), 0, False)
            if isinstance(action, ReadFile):
                return CommandResult(0, value["text"], "", 0, value["truncated"])
            if isinstance(action, ListDir):
                return CommandResult(0, json.dumps(value["entries"]), "", 0, value["truncated"])
            return CommandResult(0, json.dumps(value), "", 0, False)
        if isinstance(action, InstallDeps):
            return self.install(action.packages, timeout)
        return self.command(action, timeout)

    def install(self, packages, timeout):
        pip = _pip_argv(self.sandbox.net_mode)
        names = tuple(item for item in packages if item != ".")
        if names:
            result = self.sandbox.exec((*pip, *names), timeout=timeout, cwd="/work")
            if result.code or result.truncated or "." not in packages:
                return result
        tools = self.sandbox.exec((*pip, "setuptools", "wheel"), timeout=timeout, cwd="/work")
        if tools.code or tools.truncated:
            return tools
        self.sandbox.guest("prepare-build")
        return self.sandbox.exec(
            (*pip, "--no-deps", "--no-build-isolation", "/work/build"), timeout=timeout, cwd="/work"
        )

    def command(self, action: Command, timeout: int):
        executable, *args = action.argv
        env = {"PATH": PATH, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", **action.env_overrides}
        if executable in {"python", "python3"}:
            if args[:2] == ["-m", "pytest"]:
                argv = (PYTHON, "-IB", *args[:2], "-p", "no:cacheprovider", *args[2:])
            elif args[:1] == ["-m"]:
                argv = (PYTHON, "-IB", *args)
            else:
                argv = (PYTHON, "-B", *args)
        else:
            argv = ("/work/venv/bin/" + executable, *args)
        return self.sandbox.exec(argv, timeout=min(timeout, action.timeout_seconds), env=env)

    def import_probe(self):
        if self.repo.import_root is None:
            return False
        source = "import importlib, sys\nimportlib.import_module(sys.argv[1])"
        return (
            self.sandbox.exec(
                (PYTHON, "-B", "-c", source, self.repo.import_root),
                timeout=5,
            ).code
            == 0
        )

    def accepts(self, result: CommandResult, level: int, contract: TaskContract | None):
        if result.timed_out or result.truncated:
            return False
        if contract is not None:
            rule = contract.expected
            return (
                result.code == rule.exit_code
                and rule.stdout_contains in result.stdout
                and (rule.file_exists is None or self.sandbox.guest("exists", rule.file_exists))
            )
        combined = result.stdout + "\n" + result.stderr
        if (
            result.code != 0
            or not combined.strip()
            or re.search(r"(?m)^\s*(?:Traceback\b|Error:)", combined)
        ):
            return False
        return level == 2 or re.search(r"\b[1-9][0-9]* passed\b", combined) is not None


def _render_command(command):
    executable, *args = command.argv
    if executable in {"python", "python3"}:
        if args[:2] == ["-m", "pytest"]:
            argv = (PYTHON, "-IB", *args[:2], "-p", "no:cacheprovider", *args[2:])
        else:
            argv = (PYTHON, "-IB" if args[:1] == ["-m"] else "-B", *args)
    else:
        argv = ("/work/venv/bin/" + executable, *args)
    env = ("PATH=" + PATH, "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1")
    env += tuple(f"{key}={value}" for key, value in sorted(command.env_overrides.items()))
    return shlex.join(
        (
            "timeout",
            "--signal=KILL",
            "--kill-after=2",
            str(command.timeout_seconds),
            "env",
            *env,
            *argv,
        )
    )


def render_shell(recipe: Recipe) -> str:
    pip = _pip_argv(recipe.net_mode)
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "# Inspection rendering for the Taster guest and its read-only mounts.",
        "# The verifier consumes recipe.json using the guarded Docker backend.",
        '[[ -f /.dockerenv && "$PWD" == /work/repo && -r /opt/taster/guest.py ]] || exit 2',
        shlex.join((SYSTEM_PYTHON, "-IB", "-m", "venv", "/work/venv")),
    ]
    for action in recipe.actions:
        if isinstance(action, InstallDeps):
            names = tuple(item for item in action.packages if item != ".")
            if names:
                lines.append(shlex.join((*pip, *names)))
            if "." in action.packages:
                lines.extend(
                    [
                        shlex.join((*pip, "setuptools", "wheel")),
                        shlex.join(
                            (SYSTEM_PYTHON, "-I", "/opt/taster/guest.py", "prepare-build", "[]")
                        ),
                        shlex.join((*pip, "--no-deps", "--no-build-isolation", "/work/build")),
                    ]
                )
        elif isinstance(action, (WriteEnvFile, CopyExampleConfig)):
            verb = "write-env" if isinstance(action, WriteEnvFile) else "copy"
            values = (
                [action.values]
                if isinstance(action, WriteEnvFile)
                else [action.source, action.target]
            )
            lines.append(
                shlex.join((SYSTEM_PYTHON, "-I", "/opt/taster/guest.py", verb, json.dumps(values)))
            )
        elif isinstance(action, RunCommand):
            lines.append(_render_command(action))
    allowed = recipe.contract.expected.exit_code if recipe.contract else 0
    if allowed:
        lines.extend(
            [
                "status=0",
                _render_command(recipe.acceptance) + " || status=$?",
                f'[[ "$status" == {allowed} ]]',
            ]
        )
    else:
        lines.append(_render_command(recipe.acceptance))
    return "\n".join(lines) + "\n"
