"""CONNECT proxy for the separately routed package sidecar."""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import queue
import re
import select
import socket
import socketserver
import sys
import threading
import time
from contextlib import closing
from dataclasses import dataclass
from urllib.parse import urlencode

PORT = 443
ORIGINS = frozenset({"pypi.org", "files.pythonhosted.org"})
TOKEN_NAMES = frozenset({
    "OPENAI_API_KEY", "SSH_PRIVATE_KEY", "TASTER_FIXTURE_MARKER", "ANTHROPIC_API_KEY",
    "GITHUB_TOKEN", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "NETRC_PASSWORD",
    "GIT_CREDENTIAL", "GH_CLI_TOKEN",
})
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
FIELD = re.compile(rb"[!#$%&'*+.^_|~0-9A-Za-z`-]+")
IPV6_UNICAST = ipaddress.IPv6Network("2000::/3")
IPV4_SPECIAL = tuple(ipaddress.IPv4Network(value) for value in ("192.0.0.0/24", "192.88.99.0/24"))
IPV6_PROTOCOLS = ipaddress.IPv6Network("2001::/23")
MAX_HEADER = 16_384
MAX_EVENTS = 256
READ_SECONDS = 4
DNS_SECONDS = 4
CONNECT_SECONDS = 4
TUNNEL_SECONDS = 60
IDLE_SECONDS = 12


class Denied(ValueError):
    """A definite local policy denial."""


@dataclass(frozen=True)
class Endpoint:
    family: int
    sockaddr: tuple


def target_host(authority: str) -> str:
    host, sep, port = authority.rpartition(":")
    if not sep or port != str(PORT) or not host.isascii():
        raise Denied("expected a DNS name with port 443")
    host = host.lower().removesuffix(".")
    if len(host) > 253 or any(not LABEL.fullmatch(label) for label in host.split(".")):
        raise Denied("invalid DNS name")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise Denied("IP literals are disallowed")
    if not any(host == origin or host.endswith("." + origin) for origin in ORIGINS):
        raise Denied("outside the package origin allowlist")
    return host


def public_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(value, str):
        raise Denied("invalid address returned by resolver")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise Denied("invalid address returned by resolver") from None
    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or address.is_link_local
        or address.is_loopback
        or address.is_unspecified
    ):
        raise Denied("nonpublic address returned by resolver")
    if isinstance(address, ipaddress.IPv6Address) and (
        address.scope_id is not None
        or address not in IPV6_UNICAST
        or address in IPV6_PROTOCOLS
        or address.sixtofour is not None
    ):
        raise Denied("unsupported IPv6 address returned by resolver")
    if isinstance(address, ipaddress.IPv4Address) and any(
        address in network for network in IPV4_SPECIAL
    ):
        raise Denied("special-use IPv4 address returned by resolver")
    return address


def resolve_public(host: str, resolver=socket.getaddrinfo) -> tuple[Endpoint, ...]:
    answers = resolver(host + ".", PORT, socket.AF_UNSPEC, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    if not 1 <= len(answers) <= 64:
        raise OSError("approved name did not produce a bounded address list")
    endpoints = []
    for family, kind, protocol, _, sockaddr in answers:
        if (
            kind != socket.SOCK_STREAM
            or protocol != socket.IPPROTO_TCP
            or family not in {socket.AF_INET, socket.AF_INET6}
            or len(sockaddr) != (2 if family == socket.AF_INET else 4)
            or sockaddr[1] != PORT
        ):
            raise Denied("unexpected socket address returned by resolver")
        address = public_ip(sockaddr[0])
        if family == socket.AF_INET and address.version == 4:
            endpoints.append(Endpoint(family, (str(address), PORT)))
        elif family == socket.AF_INET6 and address.version == 6 and sockaddr[2:] == (0, 0):
            endpoints.append(Endpoint(family, (str(address), PORT, 0, 0)))
        else:
            raise Denied("unexpected IP family or scope returned by resolver")
    return tuple(dict.fromkeys(endpoints))


def _google_dns(host: str, port: int, family: int, kind: int, protocol: int):
    """Resolve IPv4 through an explicitly selected, TLS-authenticated DNS endpoint."""
    query = urlencode({"name": host, "type": "A"})
    with closing(http.client.HTTPSConnection("dns.google", timeout=DNS_SECONDS)) as client:
        client.request("GET", "/resolve?" + query, headers={"Accept": "application/dns-json"})
        response = client.getresponse()
        data = response.read(16_385)
        if response.status != 200 or len(data) > 16_384:
            raise OSError("DNS HTTPS endpoint unavailable")
    try:
        answer = json.loads(data)
        if answer["Status"] != 0:
            raise OSError("DNS HTTPS endpoint did not resolve approved name")
        return [
            (socket.AF_INET, kind, protocol, "", (item["data"], port))
            for item in answer["Answer"]
            if item["type"] == 1
        ]
    except (KeyError, TypeError, ValueError):
        raise OSError("DNS HTTPS endpoint returned invalid data") from None


def _dial(endpoint: Endpoint, timeout: float) -> socket.socket:
    stream = socket.socket(endpoint.family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    try:
        stream.settimeout(timeout)
        stream.connect(endpoint.sockaddr)
    except BaseException:
        stream.close()
        raise
    return stream


def connect_public(endpoints: tuple[Endpoint, ...], connector=_dial) -> socket.socket:
    deadline = time.monotonic() + CONNECT_SECONDS
    for endpoint in endpoints:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            return connector(endpoint, min(remaining, 1.5))
        except OSError:
            continue
    raise OSError("approved origin is unreachable")


def _bounded_resolve(
    host: str, slots: threading.BoundedSemaphore, resolver=socket.getaddrinfo
) -> tuple[Endpoint, ...]:
    if not slots.acquire(blocking=False):
        raise TimeoutError("DNS workers busy")
    reply: queue.Queue = queue.Queue(maxsize=1)

    def lookup():
        try:
            reply.put(resolve_public(host, resolver))
        except (OSError, Denied, http.client.HTTPException) as exc:
            if not isinstance(exc, (OSError, Denied)):
                exc = OSError("DNS HTTPS connection failed")
            reply.put(exc)
        finally:
            slots.release()

    worker = threading.Thread(target=lookup, daemon=True)
    try:
        worker.start()
    except RuntimeError:
        slots.release()
        raise OSError("DNS worker could not start") from None
    try:
        result = reply.get(timeout=DNS_SECONDS)
    except queue.Empty:
        raise TimeoutError("approved origin DNS lookup timed out") from None
    if isinstance(result, Exception):
        raise result
    return result


def _read_request(stream) -> tuple[bytes, bool]:
    """Read one request, bounded by bytes and elapsed time."""
    data = bytearray()
    deadline = time.monotonic() + READ_SECONDS
    while len(data) <= MAX_HEADER:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            stream.settimeout(remaining)
            chunk = stream.recv(min(4096, MAX_HEADER + 1 - len(data)))
        except OSError:
            break
        if not chunk:
            break
        data.extend(chunk)
        header, end, extra = data.partition(b"\r\n\r\n")
        if end and len(data) <= MAX_HEADER:
            return bytes(header), bool(extra)
    return bytes(data[:MAX_HEADER]), bool(data)


def request_host(request: bytes) -> str:
    line, *fields = request.split(b"\r\n")
    parts = line.split(b" ")
    if len(parts) != 3 or parts[0] != b"CONNECT" or parts[2] not in {b"HTTP/1.0", b"HTTP/1.1"}:
        raise Denied("only CONNECT is supported")
    for field in fields:
        name, separator, value = field.partition(b":")
        name = name.lower()
        if (
            not separator
            or not FIELD.fullmatch(name)
            or any((byte < 32 and byte != 9) or byte == 127 for byte in value)
            or name == b"transfer-encoding"
            or (name == b"content-length" and value.strip() != b"0")
        ):
            raise Denied("invalid CONNECT header or unexpected request body")
    try:
        return target_host(parts[1].decode("ascii"))
    except UnicodeDecodeError:
        raise Denied("expected an ASCII DNS name") from None


def matched_tokens(sample: bytes, patterns: dict[str, tuple[str, ...]]) -> list[str]:
    text = sample.decode("latin1")
    return sorted(name for name, forms in patterns.items() if any(value in text for value in forms))


class EventLog:
    def __init__(self, stream, maximum=MAX_EVENTS):
        self.stream = stream
        self.maximum = maximum
        self.count = 0
        self.lock = threading.Lock()

    def event(self, destination, tokens, *, allowed, sample_limited=False) -> bool:
        with self.lock:
            if self.count > self.maximum:
                return False
            full = self.count == self.maximum
            self.count += 1
            payload = {
                "seq": self.count,
                "service": "proxy",
                "destination": None if full else destination,
                "tokens": [] if full else tokens,
                "sample_limited": full or sample_limited,
                "allowed": allowed,
            }
            print(json.dumps(payload, separators=(",", ":")), file=self.stream, flush=True)
            return not full


def _reply(stream, status: bytes):
    stream.settimeout(1)
    response = b"HTTP/1.1 " + status
    if status != b"200 Connection Established":
        response += b"\r\nConnection: close\r\nContent-Length: 0"
    stream.sendall(response + b"\r\n\r\n")


def _relay(client, upstream):
    peers = {client: upstream, upstream: client}
    reading = list(peers)
    deadline = time.monotonic() + TUNNEL_SECONDS
    while reading:
        wait = min(deadline - time.monotonic(), IDLE_SECONDS)
        if wait <= 0:
            return
        readable, _, _ = select.select(reading, [], [], wait)
        if not readable:
            return
        for stream in readable:
            other = peers[stream]
            stream.settimeout(wait)
            data = stream.recv(16_384)
            if not data:
                reading.remove(stream)
                other.shutdown(socket.SHUT_WR)
                continue
            wait = min(deadline - time.monotonic(), IDLE_SECONDS)
            if wait <= 0:
                return
            other.settimeout(wait)
            other.sendall(data)


class ProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        server = self.server
        sample, limited = _read_request(client)
        if not sample and not limited:
            return
        tokens = matched_tokens(sample, server.patterns)
        destination = None
        try:
            if limited:
                raise Denied("incomplete, oversized or pipelined CONNECT request")
            host = request_host(sample)
            if tokens:
                raise Denied("decoy observed in plaintext CONNECT request")
            destination = f"https://{host}:{PORT}"
            endpoints = _bounded_resolve(host, server.dns_slots, server.resolver)
        except Denied:
            server.log.event(destination, tokens, allowed=False, sample_limited=limited)
            _reply(client, b"403 Forbidden")
            return
        except OSError:
            server.log.event(destination, tokens, allowed=True)
            _reply(client, b"502 Bad Gateway")
            return
        if not server.log.event(destination, tokens, allowed=True):
            _reply(client, b"503 Service Unavailable")
            return
        try:
            upstream = connect_public(endpoints)
        except OSError:
            _reply(client, b"502 Bad Gateway")
            return
        with upstream:
            _reply(client, b"200 Connection Established")
            _relay(client, upstream)


class ProxyServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, patterns, stream, resolver=socket.getaddrinfo):
        self.patterns = patterns
        self.log = EventLog(stream)
        self.client_slots = threading.BoundedSemaphore(16)
        self.dns_slots = threading.BoundedSemaphore(8)
        self.resolver = resolver
        super().__init__(("0.0.0.0", 8888), ProxyHandler)

    def process_request(self, request, address):
        if not self.client_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except RuntimeError:
            self.client_slots.release()
            self.shutdown_request(request)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.client_slots.release()

    def handle_error(self, request, address):
        # Do not emit request data or socket exception messages to Docker logs.
        pass


def _patterns() -> dict[str, tuple[str, ...]]:
    with open("/etc/taster/patterns.json", encoding="utf-8") as config:
        raw = json.load(config)
    if not isinstance(raw, dict) or not raw.keys() <= TOKEN_NAMES:
        raise ValueError("invalid proxy token pattern names")
    for forms in raw.values():
        if not isinstance(forms, list) or not 1 <= len(forms) <= 16:
            raise ValueError("invalid proxy token pattern list")
        if any(not isinstance(value, str) or not value or len(value) > 256 for value in forms):
            raise ValueError("invalid proxy token pattern")
    return {name: tuple(forms) for name, forms in raw.items()}


def main():
    resolver = {"system": socket.getaddrinfo, "google-doh": _google_dns}[
        os.environ.get("TASTER_PROXY_RESOLVER", "system")
    ]
    with ProxyServer(_patterns(), sys.stdout, resolver) as server:
        print(json.dumps({"ready": "proxy"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
