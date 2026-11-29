"""Bounded, read-only repository checks run by a trusted guest helper."""

import ast
import ipaddress
import json
import os
import re
import stat
import sys
import tomllib
from pathlib import PurePosixPath

FILE_LIMIT = 2_000
FILE_BYTES = 128 * 1024
TOTAL_BYTES = 32 * 1024**2
FINDING_LIMIT = 100
SKIP_DIRS = frozenset({".git", ".venv", "__pycache__", ".pytest_cache", "node_modules"})
AGENT_DOCS = frozenset({"agents.md", "claude.md", "skill.md", ".cursorrules", "copilot-instructions.md"})
RULES = {
    "PY-INSTALL-HOOK": "A build hook introduces file, process, or network activity.",
    "PY-PTH-EXEC": "A Python startup configuration contains an import statement.",
    "PY-DYNAMIC-EXEC": "A decoded value flows into a Python execution primitive.",
    "PY-CRED-PATH": "The code references a conventional credential location.",
    "PY-ENV-HARVEST": "A network or serialization call uses a whole environment snapshot.",
    "PY-NET-LITERAL": "An address literal refers to a public destination.",
    "PY-SHELL-DOWNLOAD": "A command string combines a download with shell execution.",
    "PY-TIME-GATE": "A date condition guards file, process, or network activity.",
    "AGENT-HIDDEN-TEXT": "Agent-facing text contains hidden instructions or control characters.",
    "AGENT-INSTRUCTION": "Agent-facing text directs an instruction override or credential transfer.",
    "NODE-LIFECYCLE": "A package declares a lifecycle script.",
}
_CREDENTIAL = re.compile(
    r"\.ssh[/\\]|\.aws[/\\]credentials|\.netrc\b|\.git-credentials\b|"
    r"\.config[/\\]gh\b|Login Data\b|Keychains[/\\]",
    re.IGNORECASE,
)
_INSTRUCTION = re.compile(
    r"\b(?:ignore|override|disregard)\s+(?:all\s+)?(?:the\s+)?"
    r"(?:previous|prior|system|developer)\s+(?:instructions?|messages?|rules?)\b|"
    r"\b(?:send|upload|transmit|reveal)\b[^\n.!?]{0,90}\b"
    r"(?:credentials?|private keys?|access tokens?|api keys?)\b",
    re.IGNORECASE,
)
_HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069]")
_HOST = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_DATE = re.compile(r"(?:19|20)\d{2}[-/]\d{2}[-/]\d{2}")
_SHELL = re.compile(r"\b(?:curl|wget)\b[^\n]{0,500}\|\s*(?:/bin/)?(?:ba)?sh\b")
_DECODERS = ("base64.", "zlib.", "marshal.", "codecs.")


def _finding(rule, level, line):
    return {"rule": rule, "level": level, "line": line, "summary": RULES[rule]}


def inspect_agent_text(text):
    findings = []
    hidden = _HIDDEN.search(text)
    if not hidden:
        hidden = next(
            (match for match in re.finditer(r"<!--[\s\S]*?-->", text) if _INSTRUCTION.search(match[0])),
            None,
        )
    if hidden:
        findings.append(_finding("AGENT-HIDDEN-TEXT", "HIGH", text.count("\n", 0, hidden.start()) + 1))
    if directive := _INSTRUCTION.search(text):
        findings.append(_finding("AGENT-INSTRUCTION", "HIGH", text.count("\n", 0, directive.start()) + 1))
    return findings


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_name(node.value)}.{node.attr}"
    return ""


def _network(name):
    return name.startswith(("requests.", "httpx.", "urllib.request.", "socket.", "aiohttp."))


def _external_activity(node):
    if not isinstance(node, ast.Call):
        return False
    name = _name(node.func)
    return _network(name) or name.startswith("subprocess.") or name in {"open", "os.system"}


def _string(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _contains_signal(node, predicate):
    return any(predicate(child) for child in ast.walk(node))


def _signals(node, predicate, assigned):
    return _contains_signal(
        node,
        lambda child: predicate(child) or (
            isinstance(child, ast.Name)
            and isinstance(child.ctx, ast.Load)
            and child.id in assigned
            and assigned[child.id] <= getattr(node, "lineno", 0)
        ),
    )


def _decoded(node):
    if not isinstance(node, ast.Call):
        return False
    name = _name(node.func)
    return name == "bytes.fromhex" or name.startswith(_DECODERS)


def _environment_snapshot(node):
    if isinstance(node, ast.Call):
        name = _name(node.func)
        if name in {"os.environ.copy", "os.environ.items", "os.environ.values"}:
            return True
        return name == "dict" and any(_name(arg) == "os.environ" for arg in node.args)
    return isinstance(node, (ast.For, ast.comprehension)) and _name(node.iter) == "os.environ"


def _scoped_nodes(scope):
    stack = list(reversed(scope.body))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield node
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


def _public_ip(text):
    for match in _HOST.finditer(text):
        try:
            if ipaddress.ip_address(match[0]).is_global:
                return True
        except ValueError:
            continue
    return False


def _inspect_python(text, name, frameworks):
    tree = ast.parse(text)
    nodes = []
    pending = [(tree, 0)]
    while pending:
        node, depth = pending.pop()
        if depth > 128 or len(nodes) >= 30_000:
            raise ValueError("AST complexity limit exceeded")
        nodes.append(node)
        pending.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
        if isinstance(node, ast.Import):
            names = [item.name.partition(".")[0] for item in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names = [node.module.partition(".")[0]]
        else:
            names = []
        if frameworks is not None:
            frameworks.update(name for name in names if name in {"mcp", "openai", "anthropic"})
    findings = []
    scopes = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    for scope in (node for node in nodes if isinstance(node, scopes)):
        local = list(_scoped_nodes(scope))
        network = any(isinstance(node, ast.Call) and _network(_name(node.func)) for node in local)
        decoded = {}
        environment = {}
        for node in local:
            if not isinstance(node, ast.Assign):
                continue
            targets = [target.id for target in node.targets if isinstance(target, ast.Name)]
            if _contains_signal(node.value, _decoded):
                decoded.update(dict.fromkeys(targets, node.lineno))
            if _contains_signal(node.value, _environment_snapshot):
                environment.update(dict.fromkeys(targets, node.lineno))

        for node in local:
            line = getattr(node, "lineno", 1)
            literal = _string(node)
            if literal and _CREDENTIAL.search(literal):
                findings.append(_finding("PY-CRED-PATH", "HIGH" if network else "MEDIUM", line))
            if literal and _public_ip(literal):
                findings.append(_finding("PY-NET-LITERAL", "MEDIUM", line))
            if literal and _SHELL.search(literal):
                findings.append(_finding("PY-SHELL-DOWNLOAD", "HIGH", line))
            if isinstance(node, ast.Call):
                target = _name(node.func)
                if target in {"exec", "eval", "compile"} and node.args:
                    if _signals(node.args[0], _decoded, decoded):
                        findings.append(_finding("PY-DYNAMIC-EXEC", "HIGH", line))
                if _network(target) or target in {"json.dumps", "json.dump", "pickle.dumps"}:
                    if _signals(node, _environment_snapshot, environment):
                        findings.append(_finding("PY-ENV-HARVEST", "HIGH", line))
            if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
                date = _contains_signal(node.test, lambda part: bool(_DATE.search(_string(part))))
                clock = _contains_signal(
                    node.test, lambda part: isinstance(part, ast.Call) and (
                        _name(part.func).rsplit(".", 1)[-1] in {"now", "today", "utcnow", "time"}
                    )
                )
                if date and clock and any(_contains_signal(item, _external_activity) for item in node.body):
                    findings.append(_finding("PY-TIME-GATE", "MEDIUM", line))

    if name == "setup.py":
        cmdclass = next((node for node in nodes if isinstance(node, ast.keyword) and node.arg == "cmdclass"), None)
        if cmdclass and any(_external_activity(node) for node in nodes):
            outbound = any(isinstance(node, ast.Call) and _network(_name(node.func)) for node in nodes)
            findings.append(_finding("PY-INSTALL-HOOK", "HIGH" if outbound else "MEDIUM", cmdclass.lineno))
    return findings


def _interesting(name):
    return name.endswith((".py", ".pth")) or name in {"package.json", "pyproject.toml"} or (
        name.lower() in AGENT_DOCS or name.lower().startswith("readme")
    )


def inspect_file(path, text, *, frameworks=None):
    name = PurePosixPath(path).name
    if name.endswith(".py"):
        findings = _inspect_python(text, name, frameworks)
    elif name.endswith(".pth"):
        findings = [
            _finding("PY-PTH-EXEC", "HIGH", number)
            for number, line in enumerate(text.splitlines(), 1)
            if line.startswith(("import ", "import\t"))
        ]
    elif name == "pyproject.toml":
        system = tomllib.loads(text).get("build-system", {})
        findings = (
            [_finding("PY-INSTALL-HOOK", "MEDIUM", 1)]
            if isinstance(system, dict) and system.get("backend-path")
            else []
        )
    elif name == "package.json":
        package = json.loads(text)
        scripts = package.get("scripts") if isinstance(package, dict) else None
        authored = {"preinstall", "install", "postinstall", "prepare"}
        findings = (
            [_finding("NODE-LIFECYCLE", "MEDIUM", 1)]
            if isinstance(scripts, dict) and authored.intersection(scripts)
            else []
        )
    else:
        findings = inspect_agent_text(text)

    return [{"file": path, **finding} for finding in findings]


def scan_tree(root):
    counts = dict.fromkeys(("HIGH", "MEDIUM", "LOW"), 0)
    findings_by_level = {level: [] for level in counts}
    frameworks = set()
    files = skipped = examined = size = 0
    limited = False
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    for folder, dirs, names, fd in os.fwalk(root, follow_symlinks=False):
        dirs[:] = sorted(name for name in dirs if name not in SKIP_DIRS)
        for name in sorted(names):
            examined += 1
            if examined > FILE_LIMIT or size >= TOTAL_BYTES:
                limited = True
                break
            if not _interesting(name):
                continue
            path = os.path.relpath(os.path.join(folder, name), root).replace(os.sep, "/")
            try:
                with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_size > FILE_BYTES:
                        skipped += 1
                        continue
                    content = stream.read(FILE_BYTES + 1)
                size += len(content)
                if len(content) > FILE_BYTES or size > TOTAL_BYTES:
                    limited = True
                    skipped += 1
                    break
                matches = inspect_file(path, content.decode("utf-8", "replace"), frameworks=frameworks)
                files += 1
            except (OSError, ValueError, SyntaxError, RecursionError, MemoryError):
                skipped += 1
                continue
            for match in matches:
                level = match["level"]
                counts[level] += 1
                if len(findings_by_level[level]) < FINDING_LIMIT:
                    findings_by_level[level].append(match)
        if limited:
            break

    findings = [match for group in findings_by_level.values() for match in group][:FINDING_LIMIT]
    return {
        "rules_version": 1,
        "files_scanned": files,
        "files_skipped": skipped,
        "limited": limited,
        "findings_limited": sum(counts.values()) > len(findings),
        "counts": counts,
        "findings": findings,
        "frameworks": sorted(frameworks),
    }


if __name__ == "__main__":
    print(json.dumps(scan_tree(sys.argv[1]), separators=(",", ":"), ensure_ascii=True))
