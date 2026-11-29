"""Decode the bounded strace evidence captured by Taster's tracer."""

import posixpath
import re

from .trace_rules import TraceObservation

_PREFIX = re.compile(r"^\[pid\s+(\d+)\]\s*")
_RESUMED = re.compile(r"^<\.\.\. (\w+) resumed>\s*(.*)$")
_CALL = re.compile(r"^(\w+)\((.*)\)\s+=\s+(-?\d+|\?)")
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
_ADDRESS = re.compile(r'inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6, "([^"]+)"')
_DIRFD = re.compile(r"^[^,]*<(/[^>]+)>")
_FD = re.compile(r"^(\d+)(?=[,<])")
_DNS_PORT = re.compile(r"(?:sin6?_port=htons\(53\)|:53(?:[>\]]|$))")
_IOV = re.compile(r'iov_base="((?:[^"\\]|\\.)*)"')
_HEX = re.compile(r"(?:\\x[0-9a-fA-F]{2})+")


def _bytes(text):
    if _HEX.fullmatch(text):
        return bytes.fromhex(text.replace("\\x", ""))
    if "\\" not in text:
        return text.encode("utf-8", "surrogatepass")
    return b""


def _dns_name(data):
    # DNS over TCP prefixes the one-message body with its byte length.
    if len(data) > 14 and int.from_bytes(data[:2], "big") == len(data) - 2:
        data = data[2:]
    if not 12 < len(data) <= 512 or data[2] & 0xF8:
        return None
    questions = int.from_bytes(data[4:6], "big")
    if not 1 <= questions <= 4:
        return None
    cursor, labels = 12, []
    while cursor < len(data):
        size = data[cursor]
        cursor += 1
        if size == 0:
            if labels and cursor + 4 <= len(data):
                return ".".join(labels)
            return None
        if size > 63 or cursor + size > len(data) or cursor > 255:
            return None
        label = data[cursor : cursor + size]
        if any(byte <= 32 or byte >= 127 or byte == 46 for byte in label):
            return None
        labels.append(label.decode("ascii"))
        cursor += size
    return None


def _open_file(name, args, returned, phase):
    match = _QUOTED.search(args)
    if not match:
        return None
    path = _bytes(match[1]).decode("utf-8", "surrogateescape")
    if not path:
        return None
    if not path.startswith("/"):
        directory = _DIRFD.search(args) if name != "open" else None
        if directory:
            path = posixpath.join(directory[1], path)
    path = posixpath.normpath(path)
    flags = args[match.end() :]
    return TraceObservation(
        "open", phase, path, succeeded=not returned.startswith(("-", "?")),
        write=any(flag in flags for flag in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC")),
        created="O_CREAT" in flags,
    )


def parse_trace(text, phase, *, limit=8_000):
    observations = []
    pending = {}
    dns_connections = set()
    limited = False
    for line in text.splitlines():
        if len(line) > 8_000:
            limited = True
            continue
        pid = ""
        if prefix := _PREFIX.match(line):
            pid, line = prefix[1], line[prefix.end() :]
        if line.endswith("<unfinished ...>"):
            pending[pid] = line.removesuffix("<unfinished ...>").strip()
            continue
        if resumed := _RESUMED.match(line):
            prefix = pending.pop(pid, "")
            if not prefix.startswith(resumed[1] + "("):
                continue
            line = prefix + resumed[2]
        call = _CALL.match(line)
        if call is None:
            continue
        name, args, returned = call.groups()
        if name in {"open", "openat", "openat2"}:
            if item := _open_file(name, args, returned, phase):
                observations.append(item)
        elif name == "socket":
            dns_connections.discard((pid, returned))
        elif name == "connect":
            if descriptor := _FD.match(args):
                key = (pid, descriptor[1])
                dns_connections.discard(key)
                if returned == "0" and _DNS_PORT.search(args):
                    dns_connections.add(key)
            if address := _ADDRESS.search(args):
                raw = address[1] or address[2]
                value = _bytes(raw).decode("ascii", "ignore")
                if value:
                    observations.append(TraceObservation("connect", phase, value))
        elif name in {"sendto", "sendmsg", "sendmmsg", "write"}:
            descriptor = _FD.match(args)
            connected_dns = name != "write" and descriptor and (pid, descriptor[1]) in dns_connections
            if _DNS_PORT.search(args) or connected_dns:
                packets = _IOV.findall(args) if name in {"sendmsg", "sendmmsg"} else _QUOTED.findall(args)[:1]
                for packet in packets:
                    if domain := _dns_name(_bytes(packet)):
                        observations.append(TraceObservation("dns", phase, domain))
        elif name in {"execve", "execveat"} and (file := _QUOTED.search(args)):
            program = _bytes(file[1]).decode("utf-8", "surrogateescape")
            observations.append(TraceObservation("exec", phase, program))
        if len(observations) > limit:
            limited = True
            break
    return observations[:limit], limited
