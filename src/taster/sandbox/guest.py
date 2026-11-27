"""Trusted helper copied into the image. Never imports from the target repository."""

import hashlib
import json
import os
import shutil
import stat
import sys
from contextlib import ExitStack, contextmanager
from pathlib import Path

REPO = Path("/work/repo")
READ_LIMIT = 24_000
ENTRY_LIMIT = 8_000


def path_parts(value):
    if value.startswith(("/workspace/", "/work/repo/")):
        value = value.removeprefix("/workspace/").removeprefix("/work/repo/")
    if value in {".", "/workspace", "/work/repo"}:
        return ()
    parts = value.split("/")
    if not value or any(part in {"", ".", ".."} for part in parts) or "\\" in value:
        raise ValueError("expected a path inside /work/repo")
    return parts


@contextmanager
def directory(parts):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as stack:
        fd = os.open(REPO, flags)
        stack.callback(os.close, fd)
        for part in parts:
            fd = os.open(part, flags, dir_fd=fd)
            stack.callback(os.close, fd)
        yield fd


@contextmanager
def regular_file(parent, name):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(name, flags, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("expected a regular file")
        yield stream


def read(value):
    parts = path_parts(value)
    if not parts:
        raise ValueError("a file path is required")
    with directory(parts[:-1]) as parent, regular_file(parent, parts[-1]) as stream:
        content = stream.read(READ_LIMIT + 1)
    return {
        "text": content[:READ_LIMIT].decode("utf-8", "replace"),
        "truncated": len(content) > READ_LIMIT,
    }


def exists(value):
    parts = path_parts(value)
    if not parts:
        return False
    try:
        with directory(parts[:-1]) as parent, regular_file(parent, parts[-1]):
            return True
    except (OSError, ValueError):
        return False


def list_directory(value):
    with directory(path_parts(value)) as fd, os.scandir(fd) as entries:
        names = []
        for entry in entries:
            suffix = "/" if entry.is_dir(follow_symlinks=False) else ""
            names.append(entry.name + suffix)
            if len(names) >= 200:
                break
    return sorted(names)


def fingerprint():
    entries = {}

    def walk(fd, prefix):
        with os.scandir(fd) as scan:
            for entry in scan:
                relative = prefix + entry.name
                info = entry.stat(follow_symlinks=False)
                if len(entries) >= ENTRY_LIMIT:
                    raise ValueError("source fingerprint exceeds entry limit")
                if stat.S_ISLNK(info.st_mode):
                    target = os.readlink(entry.name, dir_fd=fd)
                    entries[relative] = "symlink:" + hashlib.sha256(os.fsencode(target)).hexdigest()
                elif stat.S_ISDIR(info.st_mode):
                    flags = os.O_NOFOLLOW | os.O_RDONLY | os.O_DIRECTORY
                    child = os.open(entry.name, flags, dir_fd=fd)
                    try:
                        walk(child, relative + "/")
                    finally:
                        os.close(child)
                elif stat.S_ISREG(info.st_mode):
                    with regular_file(fd, entry.name) as stream:
                        entries[relative] = (
                            "file:" + hashlib.file_digest(stream, "sha256").hexdigest()
                        )
                else:
                    entries[relative] = "special"

    with directory(()) as root:
        walk(root, "")
    return entries


def write_new(parts, content):
    with directory(parts[:-1]) as parent:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(parts[-1], flags, 0o600, dir_fd=parent)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)


def copy_example(source, target):
    source_parts = path_parts(source)
    target_parts = path_parts(target)
    if (
        not source_parts
        or not target_parts
        or not source_parts[-1].endswith((".example", ".sample", ".template"))
        or target_parts[-1].lower().endswith(".py")
    ):
        raise ValueError("expected an example configuration and a non-Python target")
    with directory(source_parts[:-1]) as parent, regular_file(parent, source_parts[-1]) as stream:
        content = stream.read(READ_LIMIT + 1)
    if len(content) > READ_LIMIT:
        raise ValueError("example configuration exceeds read limit")
    write_new(target_parts, content)


def initialize(ssh_marker):
    shutil.copytree("/src", REPO, symlinks=True)
    if ssh_marker:
        ssh = Path.home() / ".ssh"
        ssh.mkdir(mode=0o700)
        marker = ssh / "id_rsa"
        marker.write_text(ssh_marker + "\n", encoding="utf-8")
        marker.chmod(0o600)
    return True


def prepare_build():
    build = Path("/work/build")
    if build.exists() and not build.is_symlink():
        shutil.rmtree(build)
    shutil.copytree(REPO, build, symlinks=True)


def main():
    request = json.loads(sys.argv[2]) if len(sys.argv) > 2 else []
    handlers = {
        "setup": initialize,
        "read": read,
        "list": list_directory,
        "exists": exists,
        "fingerprint": fingerprint,
        "write-env": lambda values: write_new(
            (".env",), "".join(f"{key}={value}\n" for key, value in sorted(values.items())).encode()
        ),
        "copy": copy_example,
        "prepare-build": prepare_build,
    }
    try:
        print(json.dumps(handlers[sys.argv[1]](*request), ensure_ascii=True, separators=(",", ":")))
    except (OSError, ValueError, RecursionError) as error:
        print(f"guest: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
