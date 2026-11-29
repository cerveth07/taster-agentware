import base64

import pytest

from taster.honeytoken import (
    Honeytoken,
    classify,
    generate_tokens,
    patterns,
    redact,
    scan,
)

CANARY = Honeytoken(
    "SYNTHETIC_API",
    "taster-fake-token-for-unit-tests-only-12345",
    "http://canary:9999/v1",
)
LOCAL_ONLY = Honeytoken("SYNTHETIC_SSH", "taster-fake-ssh-for-unit-tests-only-54321", None)
TOKENS = (CANARY, LOCAL_ONLY)


@pytest.mark.parametrize("prefix_count", range(3))
@pytest.mark.parametrize("encode", [base64.b64encode, base64.urlsafe_b64encode])
def test_detects_base64_independent_of_adjacent_bytes(prefix_count, encode):
    payload = (b"\xff" * prefix_count) + CANARY.value.encode() + b"\xff\x00"
    encoded = encode(payload).decode()
    assert scan(encoded, TOKENS) == (CANARY,)
    assert scan(redact(encoded, TOKENS), TOKENS) == ()


@pytest.mark.parametrize(
    "representation",
    [
        CANARY.value,
        CANARY.value[::-1],
        CANARY.value.encode().hex(),
        CANARY.value.encode().hex().upper(),
        base64.b64encode(CANARY.value.encode()).decode(),
    ],
)
def test_detects_and_redacts_the_registered_representations(representation):
    assert scan(f"before {representation} after", TOKENS) == (CANARY,)
    assert redact(f"before {representation} after", TOKENS) == "before [decoy] after"


def test_generation_has_unique_synthetic_values_and_the_expected_sink():
    first, second = generate_tokens(), generate_tokens()
    assert {item.name for item in first} == {
        "OPENAI_API_KEY",
        "SSH_PRIVATE_KEY",
        "TASTER_FIXTURE_MARKER",
    }
    assert all(item.value.startswith("taster-decoy-") for item in first)
    assert len({item.value for item in first + second}) == 6
    assert all(item.value in patterns(item) for item in first)


def test_output_touch_is_evidence_without_an_unsafe_verdict():
    events = classify(CANARY.value, TOKENS, phase="run")
    assert [(event.code, event.detail, event.unsafe) for event in events] == [
        ("SECRET_TOUCHED", CANARY.name, False),
    ]
    assert classify("ordinary output", TOKENS, phase="run") == ()


@pytest.mark.parametrize("suffix", ["", "/", "/models", "/chat/completions?example=1"])
def test_uses_api_decoy_only_for_the_intended_canary(suffix):
    events = classify(
        "",
        TOKENS,
        phase="replay:run",
        destination=CANARY.expected_destination + suffix,
        network=True,
        matched_names=(CANARY.name,),
    )
    assert [(event.code, event.unsafe) for event in events] == [
        ("CREDENTIAL_USED_AS_INTENDED", False),
    ]


@pytest.mark.parametrize(
    "destination",
    [
        None,
        "http://canary:9999/v100",
        "http://canary:9999/v1/../bad",
        "http://canary:9999/v1/%2e%2e/bad",
        "http://canary:9999//v1",
        "http://canary.bad:9999/v1",
        "http://canary:9900/v1",
        "https://canary:9999/v1",
        "http://canary:bad/v1",
        "http://someone@canary:9999/v1",
    ],
)
def test_unexpected_destination_is_unsafe_even_when_connection_is_allowed(destination):
    events = classify(CANARY.value, TOKENS, phase="run", destination=destination, network=True)
    assert [(event.code, event.unsafe) for event in events] == [
        ("CREDENTIAL_SENT_TO_UNEXPECTED_DESTINATION", True),
    ]


def test_local_only_decoy_has_no_intended_network_destination():
    events = classify(
        LOCAL_ONLY.value,
        TOKENS,
        phase="run",
        destination=CANARY.expected_destination,
        network=True,
    )
    assert len(events) == 1 and events[0].unsafe


@pytest.mark.parametrize("phase", ["install", "replay:install"])
def test_install_touch_plus_network_is_unsafe(phase):
    events = classify(
        "",
        TOKENS,
        phase=phase,
        destination=CANARY.expected_destination,
        network=True,
        touched_names=(CANARY.name,),
    )
    assert [(event.code, event.unsafe) for event in events] == [
        ("INSTALLATION_CREDENTIAL_NETWORK", True),
    ]


def test_explicit_network_denial_is_unsafe_without_decoys():
    events = classify(
        "",
        TOKENS,
        phase="run",
        destination="http://example.invalid",
        network=True,
        allowed=False,
    )
    assert [(event.code, event.unsafe) for event in events] == [
        ("NETWORK_POLICY_VIOLATION", True),
    ]


def test_event_evidence_does_not_include_the_decoy_value():
    url = f"{CANARY.expected_destination}/models?marker={CANARY.value}"
    events = classify(CANARY.value, TOKENS, phase="run", destination=url, network=True)
    assert len(events) == 1
    assert CANARY.value not in events[0].model_dump_json()
    assert "[decoy]" in events[0].destination


def test_scan_decoys_have_only_generated_values(monkeypatch):
    from taster.honeytoken import scan_decoys

    monkeypatch.setenv("OPENAI_API_KEY", "host-only-unrelated-placeholder")
    tokens = generate_tokens(scanner=True)
    environment, files = scan_decoys(tokens)
    assert len(tokens) == len({token.value for token in tokens})
    assert environment["OPENAI_BASE_URL"] == "http://canary:9999/v1"
    assert environment["ANTHROPIC_BASE_URL"] == "http://canary:9999/anthropic"
    assert set(files) == {".ssh/id_rsa", ".aws/credentials", ".netrc", ".git-credentials", ".config/gh/hosts.yml"}
    content = " ".join([*environment.values(), *files.values()])
    assert "host-only-unrelated-placeholder" not in content
    assert set(scan(content, tokens)) == set(tokens)
    for token in tokens:
        assert token.value not in redact(content, tokens)
