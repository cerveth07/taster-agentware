"""Read bounded Python repository metadata without importing the repository."""

import ast
import json
import re
import stat
import sys
import tomllib
from configparser import ConfigParser, Error as ConfigError
from itertools import islice
from pathlib import Path

MAX_FILE_BYTES = 128 * 1024
MAX_ENTRIES = 256
MAX_ITEMS = 128
MODULE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,79}\Z")
ENTRYPOINT_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}\Z")
FENCED_JSON = re.compile(r"(?ms)^\x60{3}(?:json)?[ \t]*\r?\n(\{.*?)(?=^\x60{3})")
NON_PACKAGE_MODULES = frozenset({"__init__", "__main__", "setup", "conftest", "tests"})
TEST_GROUPS = frozenset({"test", "tests", "testing"})
DEV_GROUPS = frozenset({"dev", "development"})
TEST_PACKAGES = frozenset({
    "coverage", "freezegun", "hypothesis", "mock", "parameterized", "pytest",
    "requests-mock", "responses", "respx", "time-machine",
})
MCP_CONFIGS = frozenset({"mcp.json", ".mcp.json", "server.json"})


def _table(value):
    return value if isinstance(value, dict) else {}


def _strings(value):
    if not isinstance(value, (list, tuple)):
        return []
    return [
        item.strip() for item in value
        if isinstance(item, str) and 0 < len(item.strip()) <= 512 and item.strip().isprintable()
    ]


def _package_name(requirement):
    match = re.match(r"[A-Za-z0-9_.-]+", requirement)
    return re.sub(r"[-_.]+", "-", match[0].casefold()) if match else ""


def testing_dependency(requirement):
    name = _package_name(requirement)
    return name in TEST_PACKAGES or name.startswith("pytest-")


def _requirement_lines(text):
    return _strings([line.partition(" #")[0] for line in text.splitlines()
                     if line.strip() and not line.lstrip().startswith(("#", "-"))])


def _script_names(value):
    if isinstance(value, str):
        value = value.splitlines()
    return [line.split("=", 1)[0].strip() for line in _strings(value) if "=" in line]


def setup_keywords(source):
    """Read literal setup() arguments and record whether cmdclass is present."""
    tree = ast.parse(source)
    result = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if (getattr(node.func, "id", None) or getattr(node.func, "attr", None)) != "setup":
            continue
        for keyword in node.keywords:
            if keyword.arg == "cmdclass":
                result["cmdclass"] = True
            elif keyword.arg in {"entry_points", "install_requires", "name", "extras_require"}:
                value = keyword.value
                try:
                    if (isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
                            and value.func.id == "dict" and not value.args
                            and all(item.arg is not None for item in value.keywords)):
                        result[keyword.arg] = {
                            item.arg: ast.literal_eval(item.value) for item in value.keywords
                        }
                    else:
                        result[keyword.arg] = ast.literal_eval(value)
                except (ValueError, TypeError, RecursionError):
                    continue
    return result


def module_names(entries, has_initializer):
    result = set()
    for entry in entries:
        if not entry.endswith(("/", ".py")):
            continue
        name = entry.removesuffix("/") if entry.endswith("/") else entry.removesuffix(".py")
        if (MODULE_NAME.fullmatch(name) and name not in NON_PACKAGE_MODULES
                and not name.startswith("test_")
                and (entry.endswith(".py") or has_initializer(name))):
            result.add(name)
    return result


def inventory_tree(root):
    root = Path(root)
    issues = set()

    def list_children(path):
        try:
            if path.is_symlink() or path.is_junction():
                issues.add("LINKED_INVENTORY_DIRECTORY")
                return {}
            entries = list(islice(path.iterdir(), MAX_ENTRIES + 1))
        except OSError:
            issues.add("INVENTORY_DIRECTORY_UNREADABLE")
            return {}
        if len(entries) > MAX_ENTRIES:
            issues.add("INVENTORY_ENTRY_LIMIT")
        return {item.name: item for item in sorted(entries)[:MAX_ENTRIES]}

    def read(path):
        try:
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or path.is_junction()
                    or info.st_size > MAX_FILE_BYTES):
                issues.add("INVENTORY_FILE_LIMIT")
                return ""
            with path.open("rb") as stream:
                raw = stream.read(MAX_FILE_BYTES + 1)
            if len(raw) > MAX_FILE_BYTES:
                issues.add("INVENTORY_FILE_LIMIT")
                return ""
            return raw.decode("utf-8-sig")
        except (OSError, UnicodeError):
            issues.add("INVENTORY_FILE_UNREADABLE")
            return ""

    def bounded(values):
        items = sorted(set(values))
        if len(items) > MAX_ITEMS:
            issues.add("INVENTORY_TARGET_LIMIT")
        return items[:MAX_ITEMS]

    def read_toml(path):
        try:
            return tomllib.loads(read(path))
        except (ValueError, RecursionError):
            issues.add("INVALID_PYPROJECT")
            return {}

    def mcp_names(source, *, config=False):
        try:
            raw = json.loads(source)
        except (ValueError, RecursionError):
            if config:
                issues.add("INVALID_MCP_HINT")
            return []
        return [name for name in _table(_table(raw).get("mcpServers")) if ENTRYPOINT_NAME.fullmatch(name)]

    def extras(groups):
        return [
            item for group, values in _table(groups).items()
            for item in (_requirement_lines(values) if isinstance(values, str) else _strings(values))
            if group.casefold() in TEST_GROUPS
            or (group.casefold() in DEV_GROUPS and testing_dependency(item))
        ]

    def included_group(groups, name, visited, stack=()):
        values = groups.get(name)
        if name in stack or len(stack) >= 12 or not isinstance(values, list):
            issues.add("INVALID_DEPENDENCY_GROUP")
            return []
        if name in visited:
            return []
        visited.add(name)
        if len(values) > MAX_ITEMS:
            issues.add("INVENTORY_TARGET_LIMIT")
        return _strings(values[:MAX_ITEMS]) + [
            item
            for value in values[:MAX_ITEMS]
            if isinstance(value, dict) and isinstance(include := value.get("include-group"), str)
            for item in included_group(groups, include, visited, (*stack, name))
        ]

    entries = list_children(root)
    cfg = ConfigParser(interpolation=None)
    if "setup.cfg" in entries:
        try:
            cfg.read_string(read(entries["setup.cfg"]))
        except ConfigError:
            issues.add("INVALID_SETUP_CFG")
            cfg = ConfigParser(interpolation=None)
    setup = {}
    if "setup.py" in entries:
        try:
            setup = setup_keywords(read(entries["setup.py"]))
        except (SyntaxError, RecursionError):
            issues.add("INVALID_SETUP_PY")

    pyproject = read_toml(entries["pyproject.toml"]) if "pyproject.toml" in entries else {}
    project = _table(pyproject.get("project"))
    if set(_strings(project.get("dynamic"))) & {"dependencies", "optional-dependencies", "scripts", "entry-points"}:
        issues.add("DYNAMIC_PROJECT_METADATA")
    tool = _table(pyproject.get("tool"))
    uv = _table(tool.get("uv"))
    entrypoints = [
        *_table(project.get("scripts")), *_table(project.get("gui-scripts")),
        *_table(_table(project.get("entry-points")).get("console_scripts")),
        *_script_names(_table(setup.get("entry_points")).get("console_scripts")),
        *_script_names(cfg.get("options.entry_points", "console_scripts", fallback="")),
    ]
    groups = _table(pyproject.get("dependency-groups"))
    group_tests = []
    for group in groups:
        if group.casefold() in TEST_GROUPS | DEV_GROUPS:
            group_tests.extend(item for item in included_group(groups, group, set())
                               if group.casefold() in TEST_GROUPS or testing_dependency(item))
    test_dependencies = [
        *extras(project.get("optional-dependencies")), *extras(setup.get("extras_require")),
        *extras(dict(cfg.items("options.extras_require")) if cfg.has_section("options.extras_require") else {}),
        *group_tests, *(item for item in _strings(uv.get("dev-dependencies")) if testing_dependency(item)),
    ]
    dependencies = [
        *_strings(project.get("dependencies")), *_strings(setup.get("install_requires")),
        *_requirement_lines(cfg.get("options", "install_requires", fallback="")),
    ]
    for name, path in entries.items():
        low = name.casefold()
        if not (low.startswith("requirements") and low.endswith(".txt")):
            continue
        text = read(path)
        if any(line.lstrip().startswith("-") for line in text.splitlines()):
            issues.add("REQUIREMENTS_DIRECTIVE")
        declared = _requirement_lines(text)
        if low in {"requirements.txt", "requirements-base.txt", "requirements-prod.txt"}:
            dependencies.extend(declared)
        elif "test" in low:
            test_dependencies.extend(declared)
        elif "dev" in low:
            test_dependencies.extend(item for item in declared if testing_dependency(item))

    modules = set()
    for contents in (entries, list_children(entries["src"]) if "src" in entries else {}):
        listing = (
            name + "/" if path.is_dir() and not (path.is_symlink() or path.is_junction()) else name
            for name, path in contents.items() if not (path.is_symlink() or path.is_junction())
        )
        modules.update(module_names(listing, lambda name: (contents[name] / "__init__.py").is_file()))

    servers = [name for path in MCP_CONFIGS.intersection(entries)
               for name in mcp_names(read(entries[path]), config=True)]
    for name, path in entries.items():
        if name.casefold() in {"readme", "readme.md", "readme.rst", "readme.txt"}:
            servers.extend(server for match in FENCED_JSON.finditer(read(path))
                           for server in mcp_names(match[1]))
    dependency_names = {_package_name(value) for value in dependencies}
    frameworks = dependency_names & {"anthropic", "openai", "mcp", "fastmcp"}
    has_tests = (
        isinstance(_table(tool.get("pytest")).get("ini_options"), dict)
        or cfg.has_section("tool:pytest") or "pytest.ini" in entries
        or any(name in entries and entries[name].is_dir() for name in ("test", "tests"))
        or any(name.startswith("test_") and name.endswith(".py") for name in entries)
    )
    output = {
        "dependencies": bounded(dependencies),
        "build_dependencies": bounded(_strings(_table(pyproject.get("build-system")).get("requires"))),
        "test_dependencies": bounded(test_dependencies),
        "modules": bounded(modules),
        "entrypoints": bounded(name for name in entrypoints if ENTRYPOINT_NAME.fullmatch(name)),
        "has_package": bool({"pyproject.toml", "setup.py", "setup.cfg"}.intersection(entries)),
        "has_tests": has_tests,
        "setup_hooks": bool(setup.get("cmdclass")),
        "mcp_hints": bounded(servers),
        "agent_hint": "taster-scan.json" in entries,
        "frameworks": sorted(frameworks),
    }
    return {**output, "issues": sorted(issues)}


if __name__ == "__main__":
    print(json.dumps(inventory_tree(sys.argv[1]), ensure_ascii=True, separators=(",", ":")))
