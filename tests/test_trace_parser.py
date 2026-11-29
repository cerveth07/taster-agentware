from taster.trace_parser import parse_trace


def test_normalized_open_and_benign_exec_metadata():
    data = (
        'openat(AT_FDCWD</work/repo>, "\\x61\\x2e\\x74\\x78\\x74", O_RDONLY) = 3</work/repo/a.txt>\n'
        'openat2(AT_FDCWD, "/tmp/counter.txt", {flags=O_RDWR|O_CREAT}, 24) = 4\n'
        'execve("/usr/bin/true", ["true"], 0x7fff /* 2 vars */) = 0\n'
    )
    items, limited = parse_trace(data, "import")
    assert not limited
    assert [row.kind for row in items] == ["open", "open", "exec"]
    assert items[0].value == "/work/repo/a.txt"
    assert items[1].write and items[1].created


def test_joins_interleaved_outbound_observation_without_sending_traffic():
    data = (
        '[pid 10] connect(3, {sin_family=AF_INET, sin_port=htons(80), '
        'sin_addr=inet_addr("192.0.2.31")}, 16 <unfinished ...>\n'
        '[pid 11] write(1, "fixture", 7) = 7\n'
        '[pid 10] <... connect resumed>) = -1 ENETUNREACH (Network is unreachable)\n'
    )
    items, limited = parse_trace(data, "test")
    assert not limited
    assert [(row.kind, row.value) for row in items] == [("connect", "192.0.2.31")]


def test_normalizes_dns_from_inert_batched_trace_text():
    packet = bytes.fromhex("abcd01000001000000000000") + b"\x07example\x07invalid\x00\x00\x01\x00\x01"
    escaped = r"\x" + r"\x".join(f"{value:02x}" for value in packet)
    data = 'sendmmsg(3<UDP:[127.0.0.1:53]>, [{msg_hdr={msg_iov=[{iov_base="'+escaped+'"}]}}], 1, 0) = 1'
    items, _ = parse_trace(data, "test")
    assert [(row.kind, row.value) for row in items] == [("dns", "example.invalid")]


def test_connected_dns_uses_prior_port_without_socket_annotations():
    packet = bytes.fromhex("abcd01000001000000000000") + b"\x07example\x07invalid\x00\x00\x01\x00\x01"
    escaped = r"\x" + r"\x".join(f"{value:02x}" for value in packet)
    send = f'sendto(3, "{escaped}", {len(packet)}, MSG_NOSIGNAL, NULL, 0) = {len(packet)}'
    data = "\n".join((
        'connect(3, {sin_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
        send,
        "socket(AF_INET, SOCK_DGRAM, IPPROTO_IP) = 3",
        send,
    ))
    items, limited = parse_trace(data, "test")
    assert not limited
    assert [(row.kind, row.value) for row in items] == [
        ("connect", "127.0.0.1"),
        ("dns", "example.invalid"),
    ]



def test_tracer_relay_discards_unrelated_library_reads():
    from io import BytesIO

    from taster.sandbox.trace_attach import relay_evidence

    ordinary = b'openat(AT_FDCWD, "/work/regular.txt", O_RDONLY) = 3\n'
    watched = b'openat(AT_FDCWD, "/home/taster/.netrc", O_RDONLY) = 3\n'
    metadata = b'execve("/usr/bin/true", ["true"], 0x0) = 0\n'
    stream = BytesIO()
    relay_evidence(BytesIO(ordinary + watched + metadata), stream)
    assert stream.getvalue() == watched + metadata
