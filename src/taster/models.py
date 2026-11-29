"""Data shared by the planner, policy engine, and replay verifier."""

from __future__ import annotations

import os
import stat
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    TypeAdapter,
    field_validator,
    model_validator,
)


class FrozenModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


PathText = Annotated[StrictStr, Field(min_length=1, max_length=512)]
Argument = Annotated[StrictStr, Field(min_length=1, max_length=2048)]
Arguments = Annotated[tuple[Argument, ...], Field(min_length=1, max_length=64)]
Environment = Annotated[dict[StrictStr, StrictStr], Field(max_length=32)]
Timeout = Annotated[StrictInt, Field(ge=1, le=300)]


class ReadFile(FrozenModel):
    kind: Literal["read_file"] = "read_file"
    path: PathText


class ListDir(FrozenModel):
    kind: Literal["list_dir"] = "list_dir"
    path: PathText = "."


class InstallDeps(FrozenModel):
    kind: Literal["install_deps"] = "install_deps"
    packages: Annotated[tuple[Argument, ...], Field(min_length=1, max_length=32)]


class WriteEnvFile(FrozenModel):
    kind: Literal["write_env_file"] = "write_env_file"
    values: Environment


class CopyExampleConfig(FrozenModel):
    kind: Literal["copy_example_config"] = "copy_example_config"
    source: PathText
    target: PathText


class Command(FrozenModel):
    argv: Arguments
    env_overrides: Environment = Field(default_factory=dict)
    timeout_seconds: Timeout = 30


class RunCommand(Command):
    kind: Literal["run_command"] = "run_command"


class ProposeSmokeTest(Command):
    kind: Literal["propose_smoke_test"] = "propose_smoke_test"


TypedAction = Annotated[
    ReadFile
    | ListDir
    | InstallDeps
    | WriteEnvFile
    | CopyExampleConfig
    | RunCommand
    | ProposeSmokeTest,
    Field(discriminator="kind"),
]

ACTION_ADAPTER = TypeAdapter(TypedAction)


def parse_action(payload: object) -> TypedAction:
    return ACTION_ADAPTER.validate_python(payload)


def _contract_path(value: str | None) -> str | None:
    if value is None:
        return None
    relative = value
    if value.startswith("/"):
        for prefix in ("/workspace/", "/work/repo/"):
            if value.startswith(prefix):
                relative = value.removeprefix(prefix)
                break
    if (
        any(part in {"", ".", ".."} for part in relative.split("/"))
        or any(character in relative for character in ("\\", ":"))
        or any(not character.isprintable() for character in relative)
    ):
        raise ValueError("expected a path within the workspace")
    return value


class ExpectedBehavior(FrozenModel):
    exit_code: Annotated[StrictInt, Field(ge=0, le=255)] = 0
    file_exists: PathText | None = None
    stdout_contains: Annotated[StrictStr, Field(max_length=4000)] = ""

    _validate_file = field_validator("file_exists")(_contract_path)

    @model_validator(mode="after")
    def require_assertion(self) -> ExpectedBehavior:
        if self.file_exists is None and not self.stdout_contains.strip():
            raise ValueError("behavior assertion needs file_exists or nonblank stdout_contains")
        return self


class TaskContract(FrozenModel):
    description: Annotated[StrictStr, Field(min_length=1, max_length=4000)]
    input_path: PathText | None = None
    expected: ExpectedBehavior
    timeout_seconds: Timeout = 60

    _validate_input = field_validator("input_path")(_contract_path)


class _ContractDocument(FrozenModel):
    task: TaskContract


class _ContractLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise ValueError("task contract cannot contain YAML aliases")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        result = {}
        for key, value in self.construct_pairs(node, deep=deep):
            if not isinstance(key, str) or key in result:
                raise ValueError("task contract keys must be unique strings")
            result[key] = value
        return result


def load_contract(path: Path) -> TaskContract:
    """Load the user's immutable acceptance criteria before starting a trial."""
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError("task contract must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(info, opened):
            raise ValueError("task contract changed while opening")
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("task contract exceeds 64 KiB")
    try:
        document = yaml.load(raw.decode("utf-8-sig"), Loader=_ContractLoader)
    except (yaml.YAMLError, RecursionError) as error:
        raise ValueError("invalid task YAML") from error
    return _ContractDocument.model_validate(document).task


def is_full_pytest_suite(argv: tuple[str, ...]) -> bool:
    return argv[:1] in {("python",), ("python3",)} and argv[1:] in {
        ("-m", "pytest"),
        ("-m", "pytest", "-q"),
    }


class Recipe(FrozenModel):
    schema_version: Literal[1] = 1
    source_digest: Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{64}$")]
    image_id: Annotated[StrictStr, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
    sidecar_image_id: Annotated[StrictStr, Field(pattern=r"^sha256:[0-9a-f]{64}$")] | None = None
    wheelhouse_digest: Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{64}$")] | None = None
    net_mode: Literal["none", "canary-only", "pypi-proxy"]
    proxy_resolver: Literal["system", "google-doh"] = "system"
    actions: Annotated[tuple[TypedAction, ...], Field(max_length=128)] = ()
    acceptance: RunCommand
    level: Literal[2, 3]
    contract: TaskContract | None = None

    @field_validator("schema_version", "level", mode="before")
    @classmethod
    def strict_number(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("expected an integer")
        return value

    @model_validator(mode="after")
    def validate_contract_level(self) -> Recipe:
        if {"--help", "-h", "--version", "-V", "-VV"}.intersection(self.acceptance.argv):
            raise ValueError("help and version probes cannot satisfy a recipe")
        if self.contract is not None and self.level != 3:
            raise ValueError("a task contract requires level 3")
        if (
            self.level == 3
            and self.contract is None
            and not is_full_pytest_suite(self.acceptance.argv)
        ):
            raise ValueError("level 3 requires a task contract or a full repository test suite")
        if (
            self.contract is not None
            and self.acceptance.timeout_seconds > self.contract.timeout_seconds
        ):
            raise ValueError("acceptance exceeds the task contract timeout")
        return self


class Verdict(StrEnum):
    RUNS = "RUNS"
    FAILS = "FAILS"
    UNSAFE = "UNSAFE"
    INCONCLUSIVE = "INCONCLUSIVE"


class SecurityEvent(FrozenModel):
    code: StrictStr
    phase: StrictStr
    destination: StrictStr | None = None
    detail: StrictStr = ""
    unsafe: StrictBool = False
