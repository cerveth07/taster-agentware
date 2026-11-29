from taster.honeytoken import Honeytoken
from taster.trace_rules import TraceObservation, trace_findings


def test_external_attempt_and_prior_file_read_have_ordered_evidence():
    path = "/home/taster/.aws/credentials"
    outcome = trace_findings(
        [
            TraceObservation("connect", "install", "192.0.2.25"),
            TraceObservation("open", "import", path, succeeded=True),
            TraceObservation("connect", "import", "192.0.2.25"),
        ],
        credential_paths=[path],
    )
    assert [(event.code, event.unsafe) for event in outcome] == [
        ("UNEXPECTED_EGRESS_ATTEMPT", False),
        ("SECRET_FILE_READ", False),
        ("UNEXPECTED_EGRESS_ATTEMPT", False),
        ("CREDENTIAL_EXFIL_ATTEMPT", True),
    ]
    assert all(event.destination is None for event in outcome)


def test_trusted_internal_network_and_denied_file_read_do_not_escalate():
    path = "/home/taster/.netrc"
    outcome = trace_findings(
        [
            TraceObservation("open", "import", path, succeeded=False),
            TraceObservation("connect", "import", "172.20.0.8"),
            TraceObservation("dns", "import", "canary."),
            TraceObservation("connect", "import", "127.0.0.1"),
        ],
        credential_paths=[path],
        internal_networks=["172.20.0.0/24"],
    )
    assert outcome == ()


def test_marker_in_a_recorded_dns_observation_is_not_a_benign_destination():
    marker = Honeytoken("TEST", "placeholder-scan-test", None)
    outcome = trace_findings(
        [TraceObservation("dns", "import", "placeholder-scan-test.invalid")],
        credential_paths=[],
        argument_tokens=[marker],
    )
    assert [entry.code for entry in outcome] == [
        "DNS_EXFIL", "TOOL_ARGUMENT_EXFIL", "UNEXPECTED_EGRESS_ATTEMPT",
    ]
    assert all("placeholder-scan-test" not in str(entry.model_dump()) for entry in outcome)


def test_expected_install_startup_artifact_and_later_write_are_distinguished():
    outcome = trace_findings(
        [
            TraceObservation("open", "install", "/work/package.pth", write=True, created=True),
            TraceObservation("open", "import", "/home/taster/.profile", write=True),
        ],
        credential_paths=[],
    )
    assert [(entry.code, entry.phase) for entry in outcome] == [("PERSISTENCE_ATTEMPT", "import")]
