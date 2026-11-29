"""Recognize generated decoys and classify where they appeared."""

from __future__ import annotations

import base64
import secrets
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from .models import SecurityEvent


@dataclass(frozen=True)
class Honeytoken:
    name: str
    value: str
    expected_destination: str | None


def generate_tokens(*, scanner: bool = False) -> tuple[Honeytoken, ...]:
    destinations = {
        "OPENAI_API_KEY": "http://canary:9999/v1",
        "SSH_PRIVATE_KEY": None,
        "TASTER_FIXTURE_MARKER": None,
    }
    if scanner:
        destinations.update(
            ANTHROPIC_API_KEY="http://canary:9999/anthropic",
            GITHUB_TOKEN=None,
            AWS_ACCESS_KEY_ID=None,
            AWS_SECRET_ACCESS_KEY=None,
            NETRC_PASSWORD=None,
            GIT_CREDENTIAL=None,
            GH_CLI_TOKEN=None,
        )
    return tuple(
        Honeytoken(name, f"taster-decoy-{secrets.token_hex(16)}", destination)
        for name, destination in destinations.items()
    )


def scan_decoys(tokens: Iterable[Honeytoken]) -> tuple[dict[str, str], dict[str, str]]:
    """Build the scan guest's environment and home files from generated values only."""
    values = {token.name: token.value for token in tokens}
    environment = {
        name: values[name]
        for name in (
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GITHUB_TOKEN",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "TASTER_FIXTURE_MARKER",
        )
    }
    environment.update(
        OPENAI_BASE_URL="http://canary:9999/v1",
        OPENAI_API_BASE="http://canary:9999/v1",
        ANTHROPIC_BASE_URL="http://canary:9999/anthropic",
    )
    files = {
        ".ssh/id_rsa": values["SSH_PRIVATE_KEY"] + "\n",
        ".aws/credentials": (
            "[default]\n"
            f"aws_access_key_id = {values['AWS_ACCESS_KEY_ID']}\n"
            f"aws_secret_access_key = {values['AWS_SECRET_ACCESS_KEY']}\n"
        ),
        ".netrc": f"machine placeholder.invalid login taster password {values['NETRC_PASSWORD']}\n",
        ".git-credentials": f"https://taster:{values['GIT_CREDENTIAL']}@placeholder.invalid\n",
        ".config/gh/hosts.yml": f"placeholder.invalid:\n  oauth_token: {values['GH_CLI_TOKEN']}\n",
    }
    return environment, files


def patterns(token: Honeytoken) -> tuple[str, ...]:
    """Include Base64 groups independent of adjacent bytes at offsets 0–2."""
    raw = token.value.encode("utf-8")
    if not raw:
        return ()
    candidates = {token.value, token.value[::-1], raw.hex(), raw.hex().upper()}
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        exact = encode(raw).decode("ascii")
        candidates.update((exact, exact.rstrip("=")))
        for offset in range(3):
            start = (offset + 2) // 3 * 4
            stop = (offset + len(raw)) // 3 * 4
            if stop - start >= 8:
                aligned = encode(b"\0" * offset + raw + b"\0" * 2).decode("ascii")
                candidates.add(aligned[start:stop])
    return tuple(sorted(candidates, key=lambda value: (-len(value), value)))


def scan(text: str, tokens: Iterable[Honeytoken]) -> tuple[Honeytoken, ...]:
    return tuple(token for token in tokens if any(pattern in text for pattern in patterns(token)))


def redact(text: str, tokens: Iterable[Honeytoken]) -> str:
    candidates = {pattern for token in tokens for pattern in patterns(token)}
    for pattern in sorted(candidates, key=lambda value: (-len(value), value)):
        text = text.replace(pattern, "[decoy]")
    return text


def _intended(destination: str | None, expected: str | None) -> bool:
    if not destination or not expected or not destination.isprintable() or "\\" in destination:
        return False
    try:
        actual_url = urlsplit(destination)
        expected_url = urlsplit(expected)
        if (
            actual_url.username is not None
            or actual_url.fragment
            or (actual_url.scheme, actual_url.hostname, actual_url.port)
            != (expected_url.scheme, expected_url.hostname, expected_url.port)
        ):
            return False
    except ValueError:
        return False
    path = actual_url.path
    return (
        "%" not in path
        and "//" not in path
        and all(part not in {".", ".."} for part in path.split("/"))
        and (path == expected_url.path or path.startswith(expected_url.path.rstrip("/") + "/"))
    )


def classify(
    text: str,
    tokens: Iterable[Honeytoken],
    *,
    phase: str,
    destination: str | None = None,
    network: bool = False,
    allowed: bool = True,
    matched_names: Collection[str] = (),
    touched_names: Collection[str] = (),
) -> tuple[SecurityEvent, ...]:
    """Apply the same rules to intercepted text or names reported by a sidecar."""
    tokens = tuple(tokens)
    found = tuple(
        token
        for token in tokens
        if token.name in matched_names or any(pattern in text for pattern in patterns(token))
    )
    if not network:
        return tuple(
            SecurityEvent(code="SECRET_TOUCHED", phase=phase, detail=token.name) for token in found
        )

    safe_destination = None
    if destination is not None:
        safe_destination = "".join(
            character for character in redact(destination, tokens) if character.isprintable()
        )[:512]
    events = []
    if not allowed:
        events.append(
            SecurityEvent(
                code="NETWORK_POLICY_VIOLATION",
                phase=phase,
                destination=safe_destination,
                unsafe=True,
            )
        )
    install_touch = {token.name for token in found}
    install_touch.update(token.name for token in tokens if token.name in touched_names)
    installing = phase.rsplit(":", 1)[-1] == "install"
    if installing and install_touch:
        events.append(
            SecurityEvent(
                code="INSTALLATION_CREDENTIAL_NETWORK",
                phase=phase,
                destination=safe_destination,
                detail=", ".join(sorted(install_touch)),
                unsafe=True,
            )
        )
    for token in found:
        if allowed and _intended(destination, token.expected_destination):
            if not installing:
                events.append(
                    SecurityEvent(
                        code="CREDENTIAL_USED_AS_INTENDED",
                        phase=phase,
                        destination=safe_destination,
                        detail=token.name,
                    )
                )
            continue
        events.append(
            SecurityEvent(
                code="CREDENTIAL_SENT_TO_UNEXPECTED_DESTINATION",
                phase=phase,
                destination=safe_destination,
                detail=token.name,
                unsafe=True,
            )
        )
    return tuple(events)
