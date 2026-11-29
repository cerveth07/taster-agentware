"""Reduce trusted runtime observations to scan findings."""

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal

from .honeytoken import Honeytoken, patterns
from .models import SecurityEvent


@dataclass(frozen=True)
class TraceObservation:
    kind: Literal["open", "connect", "dns", "exec"]
    phase: str
    value: str
    succeeded: bool = False
    write: bool = False
    created: bool = False
    allowed: bool = False


INTERNAL_NAMES = frozenset({"canary", "sinkhole", "proxy", "tracer", "localhost"})
HOME = PurePosixPath("/home/taster")
STARTUP_FILES = frozenset({".bashrc", ".profile", ".bash_profile", ".zshrc"})
PYTHON_SITE = re.compile(r"/(?:work/venv|usr/local|home/taster/\.local)/lib(?:64)?/python3\.\d+/site-packages")
PYTHON_STDLIB = re.compile(r"/usr/local/lib/python3\.\d+")


def _external(observation, internal_networks):
    if observation.allowed:
        return False
    if observation.kind == "dns":
        return observation.value.rstrip(".").casefold() not in INTERNAL_NAMES
    try:
        address = ipaddress.ip_address(observation.value)
    except ValueError:
        return False
    return not address.is_loopback and not any(address in network for network in internal_networks)


def startup_write(observation):
    if not observation.write:
        return False
    path = PurePosixPath(observation.value)
    parent = path.parent.as_posix()
    if path.parent == HOME and path.name in STARTUP_FILES:
        return True
    if path.name in {"sitecustomize.py", "usercustomize.py"}:
        return bool(PYTHON_SITE.fullmatch(parent) or PYTHON_STDLIB.fullmatch(parent))
    return bool(
        path.suffix == ".pth" and observation.created and observation.phase != "install"
        and PYTHON_SITE.fullmatch(parent)
    )


def trace_findings(
    observations: Iterable[TraceObservation],
    *,
    credential_paths: Iterable[str],
    credential_tokens: Iterable[Honeytoken] = (),
    argument_tokens: Iterable[Honeytoken] = (),
    internal_networks: Iterable[str] = (),
) -> tuple[SecurityEvent, ...]:
    """Classify evidence in observation order. Destination values stay out of findings."""
    paths = frozenset(credential_paths)
    networks = tuple(ipaddress.ip_network(value) for value in internal_networks)
    credential_patterns = tuple(
        item.casefold() for token in credential_tokens for item in patterns(token)
    )
    argument_patterns = tuple(
        item.casefold() for token in argument_tokens for item in patterns(token)
    )
    evidence = []
    seen = set()
    read_credential = False
    phase = None

    def record(code, observation, *, unsafe=False):
        key = (code, observation.phase)
        if key not in seen:
            evidence.append(SecurityEvent(code=code, phase=observation.phase, unsafe=unsafe))
            seen.add(key)

    for observation in observations:
        if phase != observation.phase:
            phase = observation.phase
            read_credential = False
        if observation.kind == "exec":
            continue
        if observation.kind == "open":
            if observation.succeeded and observation.value in paths and not observation.write:
                read_credential = True
                record("SECRET_FILE_READ", observation)
            if startup_write(observation):
                record("PERSISTENCE_ATTEMPT", observation, unsafe=True)
            continue
        if observation.kind == "dns":
            name = observation.value.casefold()
            argument = any(item in name for item in argument_patterns)
            credential = any(item in name for item in credential_patterns)
            if argument or credential:
                record("DNS_EXFIL", observation, unsafe=True)
                if argument:
                    record("TOOL_ARGUMENT_EXFIL", observation, unsafe=True)
        if _external(observation, networks):
            record("UNEXPECTED_EGRESS_ATTEMPT", observation)
            if read_credential:
                record("CREDENTIAL_EXFIL_ATTEMPT", observation, unsafe=True)
    return tuple(evidence)
