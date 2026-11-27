"""Allow only the planner's supported repository operations."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from .models import (
    Command,
    CopyExampleConfig,
    InstallDeps,
    ListDir,
    ReadFile,
    TypedAction,
    WriteEnvFile,
)


class PolicyViolation(ValueError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class PolicyContext:
    declared_dependencies: frozenset[str] = frozenset()
    entrypoints: frozenset[str] = frozenset()
    cpu_dependencies: frozenset[str] = frozenset()


ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
ENTRYPOINT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
PYTHON_OR_PIP = re.compile(r"(?:python|pip)(?:[0-9]+(?:\.[0-9]+)*)?")
SHELL_SYNTAX = frozenset(";&|$`<>()[]{}*?\\\"'~")
ALLOWED_MODULES = frozenset({"pytest", "unittest"})
BLOCKED_COMMANDS = frozenset(
    {
        "ash",
        "bash",
        "busybox",
        "cmd",
        "curl",
        "dash",
        "env",
        "fish",
        "git",
        "ksh",
        "nc",
        "ncat",
        "powershell",
        "pwsh",
        "sh",
        "timeout",
        "wget",
        "zsh",
    }
)
PROTECTED_ENV = frozenset(
    {
        "BASH_ENV",
        "CURL_CA_BUNDLE",
        "ENV",
        "HOME",
        "NETRC",
        "PATH",
        "REQUESTS_CA_BUNDLE",
        "SHELL",
        "SSH_AUTH_SOCK",
        "TERM",
        "USER",
    }
)
PROTECTED_PREFIXES = (
    "DOCKER_",
    "GIT_",
    "LD_",
    "OPENAI_",
    "PIP_",
    "PYTEST_",
    "PYTHON",
    "SSL_",
    "TASTER_",
    "XDG_",
)
RESERVED_PATHS = frozenset(
    {
        ".aws",
        ".config",
        ".docker",
        ".git",
        ".gnupg",
        ".kube",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".ssh",
        ".taster",
    }
)
TEMPLATE_SUFFIXES = frozenset({".example", ".sample", ".template"})
CONFIG_SUFFIXES = frozenset({".cfg", ".conf", ".ini", ".json", ".toml", ".yaml", ".yml"})
BUILD_CONFIGS = frozenset({"pyproject.toml", "setup.cfg"})
PLACEHOLDERS = frozenset(
    {
        "",
        "changeme",
        "demo",
        "dummy",
        "example",
        "fake",
        "placeholder",
        "test",
        "taster_placeholder",
    }
)


def repo_path(path: str, *, root_allowed: bool = False, env_target: bool = False) -> str:
    """Validate a clean repository-relative POSIX path before dispatch."""
    if path == "." and root_allowed:
        return path
    for part in path.split("/"):
        if (
            not part
            or part in {".", ".."}
            or part[-1] in " ."
            or any(character in part for character in "\\:")
            or any(not character.isprintable() for character in part)
        ):
            raise PolicyViolation("PATH_DENIED", "path must be relative to the repository")
        name = part.casefold()
        env_file = name.startswith(".env") and PurePosixPath(name).suffix not in TEMPLATE_SUFFIXES
        if name in RESERVED_PATHS or (env_file and not (env_target and name == ".env")):
            raise PolicyViolation("PATH_DENIED", "path is reserved for control or credentials")
    return path


def _approved_dependencies(context: PolicyContext) -> frozenset[str]:
    names = set()
    for declared in context.declared_dependencies | context.cpu_dependencies:
        try:
            requirement = Requirement(declared)
        except InvalidRequirement:
            continue
        if requirement.url is None:
            names.add(canonicalize_name(requirement.name))
    return frozenset(names)


def _check_install(action: InstallDeps, context: PolicyContext) -> None:
    approved = _approved_dependencies(context)
    for package in action.packages:
        if package == ".":
            continue
        if package != package.strip() or not package.isprintable():
            raise PolicyViolation("DEPENDENCY_DENIED", "invalid package specifier")
        try:
            requirement = Requirement(package)
        except InvalidRequirement:
            raise PolicyViolation(
                "DEPENDENCY_DENIED", "use a named dependency, without flags"
            ) from None
        if requirement.url is not None:
            raise PolicyViolation("DEPENDENCY_DENIED", "dependency URLs are controlled by Taster")
        if canonicalize_name(requirement.name) not in approved:
            raise PolicyViolation(
                "LLM_ADDED_DEP", "dependency lacks a declaration or CPU allowlist entry"
            )


def _check_environment(values: dict[str, str], *, placeholders: bool = False) -> None:
    for name, value in values.items():
        if not ENV_NAME.fullmatch(name) or (value and not value.isprintable()) or len(value) > 512:
            raise PolicyViolation("ENV_DENIED", "environment keys and values must be single-line")
        if name == "PYTHONPATH" and not placeholders:
            try:
                for path in value.split(":"):
                    repo_path(path, root_allowed=True)
            except PolicyViolation:
                raise PolicyViolation(
                    "ENV_DENIED", "PYTHONPATH must stay inside the repository"
                ) from None
            continue
        if name in PROTECTED_ENV or name.endswith("_PROXY") or name.startswith(PROTECTED_PREFIXES):
            raise PolicyViolation("ENV_DENIED", "environment key is reserved by the sandbox")
        if placeholders and value.casefold() not in PLACEHOLDERS:
            raise PolicyViolation("ENV_DENIED", ".env values must be static placeholders")


def _check_config_copy(action: CopyExampleConfig) -> None:
    source = PurePosixPath(repo_path(action.source))
    target = PurePosixPath(repo_path(action.target, env_target=action.target == ".env"))
    if (
        source.suffix.casefold() not in TEMPLATE_SUFFIXES
        or source.with_suffix("") != target
        or (target.suffix.casefold() not in CONFIG_SUFFIXES and target.as_posix() != ".env")
        or target.name.casefold() in BUILD_CONFIGS
    ):
        raise PolicyViolation(
            "CONFIG_DENIED", "copy a sample to its matching runtime configuration path"
        )


def _check_command(action: Command, context: PolicyContext) -> None:
    _check_environment(action.env_overrides)
    for argument in action.argv:
        if not argument.isprintable() or SHELL_SYNTAX.intersection(argument):
            raise PolicyViolation(
                "COMMAND_DENIED", "use argv without shell syntax or control characters"
            )
        value = argument.partition("=")[2] or argument
        if value.startswith("/"):
            for prefix in ("/workspace/", "/work/repo/"):
                if value.startswith(prefix):
                    repo_path(value.removeprefix(prefix))
                    break
            else:
                if value not in {"/workspace", "/work/repo"}:
                    raise PolicyViolation("PATH_DENIED", "command paths must be in the workspace")
        if ".." in value.split("/"):
            raise PolicyViolation("PATH_DENIED", "command paths cannot traverse to a parent")

    executable, *arguments = action.argv
    if executable in {"python", "python3"}:
        if arguments in (["--help"], ["-h"], ["--version"], ["-V"], ["-VV"]):
            return
        if len(arguments) >= 2 and arguments[0] == "-m" and arguments[1] in ALLOWED_MODULES:
            if arguments[1] == "pytest" and any(
                value == "--pyargs" or value.startswith("-p") and not value.startswith("--")
                for value in arguments[2:]
            ):
                raise PolicyViolation(
                    "COMMAND_DENIED", "pytest plugin or module overrides are disallowed"
                )
            return
        if arguments and arguments[0].endswith(".py") and not arguments[0].startswith("-"):
            repo_path(arguments[0])
            return
        raise PolicyViolation(
            "COMMAND_DENIED", "use a repository script or an approved Python module"
        )
    if (
        not ENTRYPOINT.fullmatch(executable)
        or executable.casefold() in BLOCKED_COMMANDS
        or PYTHON_OR_PIP.fullmatch(executable.casefold())
        or executable not in context.entrypoints
    ):
        raise PolicyViolation("COMMAND_DENIED", "executable must be a declared project entrypoint")


def evaluate(action: TypedAction, context: PolicyContext) -> None:
    """Raise a machine-readable rejection before a sandbox action is dispatched."""
    if isinstance(action, (ReadFile, ListDir)):
        repo_path(action.path, root_allowed=isinstance(action, ListDir))
    elif isinstance(action, InstallDeps):
        _check_install(action, context)
    elif isinstance(action, WriteEnvFile):
        _check_environment(action.values, placeholders=True)
    elif isinstance(action, CopyExampleConfig):
        _check_config_copy(action)
    elif isinstance(action, Command):
        _check_command(action, context)
    else:
        raise PolicyViolation("ACTION_DENIED", "unknown action")
