import pytest
from pydantic import ValidationError

from taster.models import Recipe, RunCommand, load_contract, parse_action
from taster.policy import PolicyContext, PolicyViolation, evaluate, normalize_action

CONTEXT = PolicyContext(
    declared_dependencies=frozenset({"packaging>=20", "Sample_Package"}),
    entrypoints=frozenset({"hello-world", "bash", "python3.12"}),
    cpu_dependencies=frozenset({"minimal-cpu"}),
)


@pytest.mark.parametrize(
    "payload",
    [
        {"kind": "read_file", "path": "README.md"},
        {"kind": "list_dir"},
        {
            "kind": "install_deps",
            "packages": [".", "packaging", "sample-package==1.0", "Minimal_CPU"],
        },
        {"kind": "write_env_file", "values": {"APP_TOKEN": "dummy"}},
        {
            "kind": "copy_example_config",
            "source": "settings.toml.example",
            "target": "settings.toml",
        },
        {"kind": "copy_example_config", "source": ".env.example", "target": ".env"},
        {
            "kind": "propose_smoke_test",
            "argv": ["python", "main.py", "--file=/workspace/input.txt"],
        },
        {"kind": "run_command", "argv": ["python", "script.py", "-f/work/repo/input.txt"]},
        {"kind": "run_command", "argv": ["python", "-m", "pytest", "tests"]},
        {"kind": "run_command", "argv": ["python3", "--version"]},
        {
            "kind": "run_command",
            "argv": ["hello-world", "--help"],
            "env_overrides": {"APP_MODE": "testing", "PYTHONPATH": ".:src"},
        },
    ],
)
def test_valid_operations(payload):
    evaluate(parse_action(payload), CONTEXT)


@pytest.mark.parametrize("module", ["pytest", "unittest"])
def test_isolated_module_rejects_ignored_pythonpath(module):
    action = RunCommand(argv=("python", "-m", module), env_overrides={"PYTHONPATH": "src"})
    with pytest.raises(PolicyViolation, match="isolated.*PYTHONPATH") as exc:
        evaluate(action, CONTEXT)
    assert exc.value.code == "ENV_DENIED"


def test_python_script_still_accepts_workspace_pythonpath():
    action = RunCommand(argv=("python", "main.py"), env_overrides={"PYTHONPATH": "src"})
    evaluate(action, CONTEXT)


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        ({"kind": "read_file", "path": "src/../README.md"}, "PATH_DENIED"),
        ({"kind": "read_file", "path": "a//conf"}, "PATH_DENIED"),
        ({"kind": "read_file", "path": r"..\missing.txt"}, "PATH_DENIED"),
        ({"kind": "read_file", "path": "/untrusted/settings"}, "PATH_DENIED"),
        ({"kind": "read_file", "path": ".GIT/config"}, "PATH_DENIED"),
        ({"kind": "list_dir", "path": ".ssh"}, "PATH_DENIED"),
        ({"kind": "read_file", "path": ".env.local"}, "PATH_DENIED"),
        ({"kind": "install_deps", "packages": ["unknown-local-name"]}, "LLM_ADDED_DEP"),
        (
            {
                "kind": "install_deps",
                "packages": ["--index-url=https://example.invalid"],
            },
            "DEPENDENCY_DENIED",
        ),
        (
            {"kind": "install_deps", "packages": ["--extra-index-url"]},
            "DEPENDENCY_DENIED",
        ),
        ({"kind": "install_deps", "packages": ["--trusted-host"]}, "DEPENDENCY_DENIED"),
        (
            {
                "kind": "install_deps",
                "packages": ["git+https://example.invalid/sample"],
            },
            "DEPENDENCY_DENIED",
        ),
        (
            {
                "kind": "install_deps",
                "packages": ["packaging @ https://example.invalid/pkg"],
            },
            "DEPENDENCY_DENIED",
        ),
        (
            {"kind": "run_command", "argv": ["bash", "-c", "echo example"]},
            "COMMAND_DENIED",
        ),
        (
            {"kind": "run_command", "argv": ["python", "-c", "print(1)"]},
            "COMMAND_DENIED",
        ),
        (
            {"kind": "run_command", "argv": ["python3.12", "-c", "pass"]},
            "COMMAND_DENIED",
        ),
        (
            {"kind": "run_command", "argv": ["python", "-m", "http.server"]},
            "COMMAND_DENIED",
        ),
        (
            {
                "kind": "run_command",
                "argv": ["python", "-m", "pytest", "--pyargs", "anything"],
            },
            "COMMAND_DENIED",
        ),
        (
            {
                "kind": "run_command",
                "argv": ["python", "-m", "pytest", "-p", "pytester"],
            },
            "COMMAND_DENIED",
        ),
        (
            {"kind": "run_command", "argv": ["python", "script.py", "a;b"]},
            "COMMAND_DENIED",
        ),
        (
            {"kind": "run_command", "argv": ["python", "script.py", "foo\u200bbar"]},
            "COMMAND_DENIED",
        ),
        (
            {
                "kind": "run_command",
                "argv": ["python", "script.py", "--path=/outside/file"],
            },
            "PATH_DENIED",
        ),
        ({"kind": "run_command", "argv": ["python", "../example.py"]}, "PATH_DENIED"),
        (
            {
                "kind": "copy_example_config",
                "source": "sample.py.example",
                "target": "sample.py",
            },
            "CONFIG_DENIED",
        ),
        (
            {
                "kind": "copy_example_config",
                "source": "setup.cfg.template",
                "target": "setup.cfg",
            },
            "CONFIG_DENIED",
        ),
        (
            {
                "kind": "copy_example_config",
                "source": "a.cfg.example",
                "target": "b.cfg",
            },
            "CONFIG_DENIED",
        ),
        (
            {"kind": "write_env_file", "values": {"APP_TOKEN": "actual_value"}},
            "ENV_DENIED",
        ),
    ],
)
def test_rejects_forbidden_operations(payload, code):
    with pytest.raises(PolicyViolation) as rejected:
        evaluate(parse_action(payload), CONTEXT)
    assert rejected.value.code == code


@pytest.mark.parametrize("argument", ["-f/etc/x", "-f../x", "-f/etc/x=data", "-qf/etc/x", "-qf../x"])
def test_rejects_outside_paths_in_attached_short_options(argument):
    with pytest.raises(PolicyViolation) as rejected:
        evaluate(RunCommand(argv=("python", "script.py", argument)), CONTEXT)
    assert rejected.value.code == "PATH_DENIED"


@pytest.mark.parametrize(
    "options",
    [
        ("-o", "pythonpath=src"),
        ("-o", "pythonpath=."),
        ("--override-ini", "pythonpath=src"),
        ("--override-ini=pythonpath=src",),
        ("-opythonpath=src",),
        ("-qopythonpath=src",),
    ],
)
def test_pytest_accepts_repository_pythonpath_overrides(options):
    evaluate(RunCommand(argv=("python", "-m", "pytest", *options, "tests")), CONTEXT)


@pytest.mark.parametrize(
    ("options", "code"),
    [
        (("-o/etc/x",), "PATH_DENIED"),
        (("-o../x",), "PATH_DENIED"),
        (("-o", "pythonpath=../x"), "PATH_DENIED"),
        (("--override-ini=pythonpath=/workspace/src",), "PATH_DENIED"),
        (("-o", "pythonpath=src other"), "COMMAND_DENIED"),
        (("-o", "addopts=-pX"), "COMMAND_DENIED"),
        (("-oq=no",), "COMMAND_DENIED"),
        (("--override-ini=plugins=example",), "COMMAND_DENIED"),
        (("-qo", "addopts=example"), "COMMAND_DENIED"),
        (("-c", "pytest.ini"), "COMMAND_DENIED"),
        (("-qcpytest.ini",), "COMMAND_DENIED"),
        (("--config-file=pytest.ini",), "COMMAND_DENIED"),
        (("--rootdir", "."), "COMMAND_DENIED"),
        (("--confcutdir=tests",), "COMMAND_DENIED"),
        (("@pytest-args.txt",), "COMMAND_DENIED"),
    ],
)
def test_pytest_refuses_other_config_and_plugin_arguments(options, code):
    with pytest.raises(PolicyViolation) as rejected:
        evaluate(RunCommand(argv=("python", "-m", "pytest", *options)), CONTEXT)
    assert rejected.value.code == code


def test_declared_pytest_has_the_same_option_policy():
    context = PolicyContext(entrypoints=frozenset({"pytest"}))
    with pytest.raises(PolicyViolation) as rejected:
        evaluate(RunCommand(argv=("pytest", "-c", "pytest.ini")), context)
    assert rejected.value.code == "COMMAND_DENIED"


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("HTTP_PROXY", ""),
        ("HTTPS_PROXY", ""),
        ("ALL_PROXY", ""),
        ("NO_PROXY", "*"),
        ("https_proxy", "placeholder"),
        ("LD_PRELOAD", "placeholder"),
        ("OPENAI_API_KEY", "dummy"),
        ("TASTER_FIXTURE_MARKER", "dummy"),
        ("PYTHONHOME", "placeholder"),
        ("PYTHONPATH", "../other"),
        ("PYTHONPATH", "src:/other"),
        ("PYTHONPATH", "src:"),
        ("APP_NAME", "foo\nbar"),
    ],
)
def test_does_not_override_sandbox_environment(name, value):
    action = RunCommand(argv=("python", "script.py"), env_overrides={name: value})
    with pytest.raises(PolicyViolation, match="environment|PYTHONPATH"):
        evaluate(action, CONTEXT)


@pytest.mark.parametrize(
    "payload",
    [
        {"kind": "declare_success"},
        {"kind": "run_command", "argv": "python script.py"},
        {"kind": "run_command", "argv": ["python", 3]},
        {
            "kind": "run_command",
            "argv": ["python", "script.py"],
            "timeout_seconds": True,
        },
        {"kind": "run_command", "argv": ["python", "script.py"], "verdict": "RUNS"},
    ],
)
def test_planner_only_proposes_typed_actions(payload):
    with pytest.raises(ValidationError):
        parse_action(payload)


def test_external_contract_is_frozen_and_round_trips_in_recipe(tmp_path):
    task_yaml = tmp_path / "task.yaml"
    task_yaml.write_text(
        "task:\n"
        "  description: process the provided sample\n"
        "  input_path: /workspace/input/sample.txt\n"
        "  expected:\n"
        "    exit_code: 0\n"
        "    file_exists: /workspace/output/result.json\n"
        "  timeout_seconds: 12\n",
        encoding="utf-8",
    )
    contract = load_contract(task_yaml)
    with pytest.raises(ValidationError, match="frozen"):
        contract.expected.exit_code = 7
    recipe = Recipe(
        source_digest="a" * 64,
        image_id="sha256:" + "b" * 64,
        net_mode="none",
        actions=(parse_action({"kind": "install_deps", "packages": ["packaging"]}),),
        acceptance=RunCommand(argv=("python", "tool.py", contract.input_path), timeout_seconds=12),
        level=3,
        contract=contract,
    )
    assert Recipe.model_validate_json(recipe.model_dump_json()) == recipe
    with pytest.raises(ValidationError, match="integer"):
        Recipe.model_validate({**recipe.model_dump(), "schema_version": True})
    with pytest.raises(ValidationError, match="timeout"):
        Recipe.model_validate(
            {**recipe.model_dump(), "acceptance": {"argv": ["python", "tool.py"]}}
        )


@pytest.mark.parametrize(
    "criteria",
    [
        "{}",
        "{exit_code: '0'}",
        "{exit_code: true}",
        "{exit_code: 0, exit_code: 1}",
        "{exit_code: 0, file_exists: /outside/output}",
        "{exit_code: 0, file_exists: /workspace/../output}",
        "{exit_code: 0, stdout_contains: *unknown}",
    ],
)
def test_rejects_ambiguous_or_outside_task_assertions(tmp_path, criteria):
    task_yaml = tmp_path / "task.yaml"
    task_yaml.write_text(
        f"task:\n  description: generated sample\n  expected: {criteria}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_contract(task_yaml)

@pytest.mark.parametrize(
    ("proposal", "invocation"),
    [
        (("pytest", "-q", "tests/x.py"), ("python", "-m", "pytest", "-q", "tests/x.py")),
        (("/work/venv/bin/hello-world", "--help"), ("hello-world", "--help")),
        (("/work/venv/bin/pytest", "-q"), ("python", "-m", "pytest", "-q")),
    ],
)
def test_normalized_alias_passes_the_existing_policy(proposal, invocation):
    normal = normalize_action(RunCommand(argv=proposal), CONTEXT)
    assert normal.argv == invocation
    evaluate(normal, CONTEXT)


@pytest.mark.parametrize(
    ("proposal", "code"),
    [
        (("pytest", "--confcutdir=tests"), "COMMAND_DENIED"),
        (("/work/venv/bin/unknown", "--help"), "PATH_DENIED"),
        (("/work/venv/bin/../hello-world",), "PATH_DENIED"),
        (("/work/venv/bin/bash",), "COMMAND_DENIED"),
    ],
)
def test_normalized_alias_does_not_relax_policy(proposal, code):
    normal = normalize_action(RunCommand(argv=proposal), CONTEXT)
    with pytest.raises(PolicyViolation) as result:
        evaluate(normal, CONTEXT)
    assert result.value.code == code
