"""Deterministic checks for the CONNECT proxy boundary without networking."""

import io
import json
import socket
from types import SimpleNamespace

import pytest

from taster.sandbox import pypi_proxy as proxy


@pytest.mark.parametrize(
    ("authority", "hostname"),
    [
        ("pypi.org:443", "pypi.org"),
        ("PYPI.OrG.:443", "pypi.org"),
        ("files.pythonhosted.org:443", "files.pythonhosted.org"),
    ],
)
def test_connect_authority_uses_dns_label_boundaries(authority, hostname):
    assert proxy.target_host(authority) == hostname


@pytest.mark.parametrize(
    "authority",
    [
        "pypi.org",
        "pypi.org:80",
        "pypi.org:0443",
        "download.pytorch.org:443",
        "cpu.download.pytorch.org:443",
        "pypi.org.example.invalid:443",
        "filespythonhosted.org:443",
        "examplepypi.org:443",
        "pypi.org..:443",
        ".pypi.org:443",
        "pypi..org:443",
        "-bad.pypi.org:443",
        "x_.pypi.org:443",
        "pypi.org/path:443",
        "https://pypi.org:443",
        "dummy@pypi.org:443",
        "pypi.org:443\n",
        "pyṕi.org:443",
        "8.8.8.8:443",
        "127.0.0.1:443",
        "[2606:4700::1111]:443",
    ],
)
def test_disallows_invalid_or_unlisted_connect_authority(authority):
    with pytest.raises(proxy.Denied):
        proxy.target_host(authority)


@pytest.mark.parametrize(
    "address",
    [
        "0.0.0.0",
        "10.12.13.14",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.31.5.1",
        "192.0.0.9",
        "192.0.2.8",
        "192.88.99.1",
        "192.168.1.2",
        "198.18.0.1",
        "203.0.113.4",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:8.8.8.8",
        "::ffff:127.0.0.1",
        "64:ff9b::808:808",
        "2001:20::1",
        "2001:db8::9",
        "2002:808:808::",
        "fc00::1",
        "fe80::1%eth0",
        "ff02::1",
        "pypi.org",
    ],
)
def test_nonpublic_and_transition_ip_addresses_never_reach_the_connector(address):
    with pytest.raises(proxy.Denied):
        proxy.public_ip(address)


@pytest.mark.parametrize("address", ["1.1.1.1", "8.8.8.8", "2606:4700::1111"])
def test_accepts_public_unicast_addresses(address):
    assert str(proxy.public_ip(address)) == address


def _answer(address, *, port=443, family=socket.AF_INET, scope=0):
    sockaddr = (address, port, 0, scope) if family == socket.AF_INET6 else (address, port)
    return family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr


def test_resolves_once_and_dials_only_validated_numeric_addresses():
    queries = []
    connections = []
    addresses = (
        _answer("2606:4700::1111", family=socket.AF_INET6),
        _answer("8.8.8.8"),
        _answer("8.8.8.8"),
    )
    established = object()

    def resolve(*args):
        queries.append(args)
        return addresses

    def dial(endpoint, timeout):
        connections.append(endpoint)
        assert 0 < timeout <= proxy.CONNECT_SECONDS
        if endpoint.family == socket.AF_INET6:
            raise OSError("synthetic IPv6 route is unavailable")
        return established

    host = proxy.target_host("pypi.org:443")
    endpoints = proxy.resolve_public(host, resolver=resolve)
    assert proxy.connect_public(endpoints, connector=dial) is established
    assert queries == [("pypi.org.", 443, socket.AF_UNSPEC, socket.SOCK_STREAM, socket.IPPROTO_TCP)]
    assert connections == [
        proxy.Endpoint(socket.AF_INET6, ("2606:4700::1111", 443, 0, 0)),
        proxy.Endpoint(socket.AF_INET, ("8.8.8.8", 443)),
    ]


@pytest.mark.parametrize(
    "unusable",
    [
        _answer("127.0.0.1"),
        _answer("100.64.1.2"),
        _answer("1.1.1.1", port=80),
        _answer("2606:4700::1111", family=socket.AF_INET6, scope=2),
        _answer("2606:4700::1111", family=socket.AF_INET),
    ],
)
def test_validates_all_dns_answers_before_any_dial(unusable):
    attempted = []
    with pytest.raises(proxy.Denied):
        endpoints = proxy.resolve_public(
            "pypi.org", resolver=lambda *_: (_answer("8.8.8.8"), unusable)
        )
        proxy.connect_public(
            endpoints, connector=lambda endpoint, timeout: attempted.append(endpoint)
        )
    assert attempted == []


def test_default_dial_uses_socket_connect_instead_of_hostname_resolution(monkeypatch):
    calls = []

    class TestSocket:
        def settimeout(self, value):
            calls.append(value)

        def connect(self, address):
            calls.append(address)

    def make_socket(family, kind, protocol):
        assert (family, kind, protocol) == (
            socket.AF_INET,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
        )
        return TestSocket()

    monkeypatch.setattr(proxy.socket, "socket", make_socket)
    endpoint = proxy.Endpoint(socket.AF_INET, ("8.8.8.8", 443))
    assert isinstance(proxy._dial(endpoint, 1), TestSocket)
    assert calls == [1, ("8.8.8.8", 443)]


class _Client:
    def __init__(self, request):
        self.incoming = io.BytesIO(request)
        self.response = b""

    def settimeout(self, seconds):
        assert seconds > 0

    def recv(self, size):
        return self.incoming.read(size)

    def sendall(self, data):
        self.response += data


def _run_request(request, monkeypatch, lookup):
    log = io.StringIO()
    client = _Client(request)
    server = SimpleNamespace(
        log=proxy.EventLog(log),
        patterns={"TASTER_FIXTURE_MARKER": ("unit-decoy-marker",)},
        dns_slots=None,
        resolver=socket.getaddrinfo,
    )
    monkeypatch.setattr(proxy, "_bounded_resolve", lookup)
    proxy.ProxyHandler(client, ("test-only", 0), server)
    return client.response, [json.loads(line) for line in log.getvalue().splitlines()]


def _never_resolve(*args):
    pytest.fail("a denied CONNECT reached the resolver")


@pytest.mark.parametrize(
    "packet",
    [
        b"GET http://example.invalid/path HTTP/1.1\r\nHost: example.invalid\r\n\r\n",
        b"CONNECT pypi.org:80 HTTP/1.1\r\nHost: pypi.org\r\n\r\n",
        b"CONNECT pypi.org:443 HTTP/1.1\r\nContent-Length: 1\r\n\r\n",
        b"CONNECT pypi.org:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
    ],
)
def test_local_policy_returns_403_before_resolution(packet, monkeypatch):
    response, (event,) = _run_request(packet, monkeypatch, _never_resolve)
    assert response.startswith(b"HTTP/1.1 403 Forbidden\r\n")
    assert event == {
        "seq": 1,
        "service": "proxy",
        "destination": None,
        "tokens": [],
        "sample_limited": False,
        "allowed": False,
    }


def test_bounded_header_cannot_leak_plaintext_or_reach_dns(monkeypatch):
    packet = b"CONNECT pypi.org:443 HTTP/1.1\r\nX-Test: unit-decoy-marker" + b"x" * proxy.MAX_HEADER
    response, (event,) = _run_request(packet, monkeypatch, _never_resolve)
    assert response.startswith(b"HTTP/1.1 403 Forbidden\r\n")
    assert event["sample_limited"] and not event["allowed"]
    assert event["tokens"] == ["TASTER_FIXTURE_MARKER"]
    assert "unit-decoy-marker" not in json.dumps(event)


def test_registered_plaintext_decoy_denies_an_approved_authority(monkeypatch):
    packet = b"CONNECT pypi.org:443 HTTP/1.0\r\nProxy-Authorization: unit-decoy-marker\r\n\r\n"
    response, (event,) = _run_request(packet, monkeypatch, _never_resolve)
    assert response.startswith(b"HTTP/1.1 403 Forbidden\r\n")
    assert not event["allowed"] and not event["sample_limited"]
    assert event["tokens"] == ["TASTER_FIXTURE_MARKER"]
    assert "unit-decoy-marker" not in json.dumps(event)


def test_approved_dns_failure_is_ordinary_and_does_not_leak_details(monkeypatch):
    def no_address(host, _slots, resolver):
        assert host == "pypi.org"
        assert resolver is socket.getaddrinfo
        raise socket.gaierror(-3, "test resolver details")

    packet = b"CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n"
    response, (event,) = _run_request(packet, monkeypatch, no_address)
    assert response.startswith(b"HTTP/1.1 502 Bad Gateway\r\n")
    assert event == {
        "seq": 1,
        "service": "proxy",
        "destination": "https://pypi.org:443",
        "tokens": [],
        "sample_limited": False,
        "allowed": True,
    }


def test_event_budget_refuses_new_dials_and_emits_one_bounded_marker():
    stream = io.StringIO()
    log = proxy.EventLog(stream, maximum=1)
    assert log.event("https://pypi.org:443", [], allowed=True)
    for _ in range(10):
        assert not log.event("https://pypi.org:443", [], allowed=True)
    first, last = map(json.loads, stream.getvalue().splitlines())
    assert first["seq"] == 1 and first["allowed"]
    assert last == {
        "seq": 2,
        "service": "proxy",
        "destination": None,
        "tokens": [],
        "sample_limited": True,
        "allowed": True,
    }



def test_proxy_token_policy_covers_every_registered_scan_decoy():
    from taster.honeytoken import generate_tokens, patterns
    from taster.sandbox.pypi_proxy import TOKEN_NAMES

    for token in generate_tokens(scanner=True):
        assert token.name in TOKEN_NAMES
        assert 1 <= len(patterns(token)) <= 16


def test_first_overflow_keeps_the_detected_marker_name():
    stream = io.StringIO()
    log = proxy.EventLog(stream, maximum=1)
    assert log.event("https://pypi.org:443", [], allowed=True)
    assert not log.event(None, ["TASTER_FIXTURE_MARKER"], allowed=False)
    assert not log.event(None, [], allowed=False)
    records = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert len(records) == 2
    assert records[1]["sample_limited"]
    assert records[1]["tokens"] == ["TASTER_FIXTURE_MARKER"]
