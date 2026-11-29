import errno
import hashlib
import os
import re
import shutil
import signal
import stat
import subprocess
import time
from collections import deque
from collections.abc import Callable
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

MAX_SNAPSHOT_BYTES = 512 * 1024 * 1024
MAX_SNAPSHOT_ENTRIES = 50_000
_GIT_PATCHES = {39: 4, 40: 2, 41: 1, 42: 2, 43: 4, 44: 1, 45: 1}

if os.name == "nt":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class _FileAttributeTagInfo(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _create_file = _kernel.CreateFileW
    _create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _create_file.restype = wintypes.HANDLE
    _get_attributes = _kernel.GetFileInformationByHandleEx
    _get_attributes.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    _get_attributes.restype = wintypes.BOOL
    _close_handle = _kernel.CloseHandle
    _close_handle.argtypes = [wintypes.HANDLE]
    _close_handle.restype = wintypes.BOOL

    def _windows_open(path: Path, *, directory: bool) -> int:
        # Open the entry itself and keep its name stable by withholding delete/write sharing.
        generic_read = 0x80000000
        share_read = 1
        open_existing = 3
        open_reparse_point = 0x00200000
        backup_semantics = 0x02000000
        handle = _create_file(
            str(path),
            generic_read,
            share_read,
            None,
            open_existing,
            open_reparse_point | backup_semantics,
            None,
        )
        if handle == ctypes.c_void_p(-1).value:
            code = ctypes.get_last_error()
            if code in {2, 3}:
                raise FileNotFoundError(errno.ENOENT, "Directory entry disappeared", str(path))
            if code == 267:
                raise NotADirectoryError(errno.ENOTDIR, "Expected a directory", str(path))
            raise ctypes.WinError(code)
        try:
            info = _FileAttributeTagInfo()
            if not _get_attributes(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
                raise ctypes.WinError(ctypes.get_last_error())
            if info.attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise SnapshotError("Refusing to follow a reparse point")
            if bool(info.attributes & stat.FILE_ATTRIBUTE_DIRECTORY) != directory:
                raise SnapshotError("Directory entry changed type during snapshot")
        except BaseException:
            _close_handle(handle)
            raise
        return handle


class SnapshotError(ValueError):
    pass


@dataclass(frozen=True)
class _Directory:
    path: Path
    fd: int | None

    def lstat(self, name: str) -> os.stat_result:
        if self.fd is None:
            return (self.path / name).lstat()
        return os.lstat(name, dir_fd=self.fd)

    def readlink(self, name: str) -> str:
        if self.fd is None:
            return os.readlink(self.path / name)
        return os.readlink(name, dir_fd=self.fd)


def _is_reparse(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


@contextmanager
def _directory(path: Path, parent: _Directory | None = None):
    info = path.lstat() if parent is None else parent.lstat(path.name)
    if not stat.S_ISDIR(info.st_mode) or _is_reparse(info):
        raise SnapshotError("Expected an ordinary directory with no symlink or reparse point")
    if os.name == "nt":
        handle = _windows_open(path, directory=True)
        try:
            yield _Directory(path, None)
        finally:
            _close_handle(handle)
        return
    fd = os.open(
        path if parent is None else path.name,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        dir_fd=None if parent is None else parent.fd,
    )
    try:
        if not os.path.samestat(info, os.fstat(fd)):
            raise SnapshotError("Directory entry changed during snapshot")
        yield _Directory(path, fd)
    finally:
        os.close(fd)


@contextmanager
def _open_root(root: Path):
    with ExitStack() as stack:
        directory = None
        for ancestor in (root, *root.parents)[::-1]:
            directory = stack.enter_context(_directory(ancestor, directory))
        yield directory


@contextmanager
def _read_regular(directory: _Directory, name: str, info: os.stat_result):
    if os.name == "nt":
        handle = _windows_open(directory.path / name, directory=False)
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            _close_handle(handle)
            raise
    else:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory.fd)
    with os.fdopen(fd, "rb") as stream:
        actual = os.fstat(stream.fileno())
        if not stat.S_ISREG(actual.st_mode) or not os.path.samestat(info, actual):
            raise SnapshotError("File changed identity during snapshot")
        yield stream
        final = os.fstat(stream.fileno())
        if (actual.st_size, actual.st_mtime_ns, actual.st_ctime_ns) != (
            final.st_size,
            final.st_mtime_ns,
            final.st_ctime_ns,
        ):
            raise SnapshotError("File changed while being hashed")


def _excluded(name: str) -> bool:
    name = name.casefold()
    if name.endswith((".example", ".sample", ".template")):
        return False
    return (
        name
        in {
            ".git",
            ".hg",
            ".svn",
            ".taster",
            ".venv",
            "__pycache__",
            ".ssh",
            ".gnupg",
            ".aws",
            ".azure",
            ".docker",
            ".kube",
            ".netrc",
            ".npmrc",
            ".pypirc",
            ".git-credentials",
            "credentials.json",
            "secrets.json",
            "id_rsa",
            "id_ed25519",
        }
        or name == ".env"
        or name.startswith(".env.")
        or name.endswith((".pem", ".key", ".pfx", ".p12"))
    )


def _link_stamp(target: str) -> str:
    return "symlink:" + hashlib.sha256(os.fsencode(target)).hexdigest()


def _snapshot_target(path: Path, target: str, root: Path) -> Path | None:
    if os.name == "nt" and target.startswith("\\\\?\\"):
        target = target[4:]
        if target[:4].casefold() == "unc\\":
            target = "\\\\" + target[4:]
    link = Path(target)
    if not link.anchor:
        return link
    if not link.is_absolute() or not link.is_relative_to(root):
        return None
    return Path(*([".."] * len(path.parent.parts)), *link.relative_to(root).parts)


def _link_stays_inside(path: Path, targets: dict[Path, Path | None]) -> bool:
    pending = deque(path.parts)
    current: list[str] = []
    hops = 0
    while pending:
        part = pending.popleft()
        if part == "..":
            if not current:
                return False
            current.pop()
            continue
        if _excluded(part):
            return False
        candidate = Path(*current, part)
        if candidate not in targets:
            current.append(part)
            continue
        target = targets[candidate]
        hops += 1
        if target is None or hops > 40:
            return False
        pending.extendleft(reversed(target.parts))
    return True


@dataclass
class _TreeWalk:
    stamps: dict[str, str]
    links: dict[Path, tuple[str, bool]]
    staged_bytes: int = 0
    staged_entries: int = 0

    def visit(
        self,
        directory: _Directory,
        prefix: Path,
        destination: Path | None,
        on_skip: Callable[[str, str], None],
    ) -> None:
        with os.scandir(directory.fd if directory.fd is not None else directory.path) as entries:
            names = sorted(entry.name for entry in entries)
        for name in names:
            relative = prefix / name
            key = relative.as_posix()
            info = directory.lstat(name)
            if destination is not None:
                if _excluded(name):
                    on_skip("SNAPSHOT_EXCLUDED", key)
                    continue
                self.staged_entries += 1
                if self.staged_entries > MAX_SNAPSHOT_ENTRIES:
                    raise SnapshotError("Repository exceeds the snapshot entry limit")

            if stat.S_ISLNK(info.st_mode) or _is_reparse(info):
                self.link(directory, name, info, relative, destination, on_skip)
            elif stat.S_ISDIR(info.st_mode):
                if destination is not None:
                    (destination / relative).mkdir()
                with _directory(directory.path / name, directory) as child:
                    self.visit(child, relative, destination, on_skip)
            elif stat.S_ISREG(info.st_mode):
                if destination is not None and info.st_nlink > 1:
                    on_skip("HARDLINK_SKIPPED", key)
                    continue
                self.stamps[key] = self.file(
                    directory, name, info, destination / relative if destination else None
                )
            elif destination is not None:
                on_skip("SPECIAL_FILE_SKIPPED", key)

    def link(
        self,
        directory: _Directory,
        name: str,
        info: os.stat_result,
        relative: Path,
        destination: Path | None,
        on_skip: Callable[[str, str], None],
    ) -> None:
        try:
            target = directory.readlink(name)
        except OSError as exc:
            if not _is_reparse(info) or exc.errno != errno.EINVAL:
                raise
            if destination is not None:
                on_skip("SYMLINK_ESCAPE", relative.as_posix())
            return
        if destination is None:
            self.stamps[relative.as_posix()] = _link_stamp(target)
        elif not stat.S_ISLNK(info.st_mode):
            on_skip("SYMLINK_ESCAPE", relative.as_posix())
        else:
            directory_link = bool(
                getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_DIRECTORY
            )
            self.links[relative] = target, directory_link

    def file(
        self, directory: _Directory, name: str, info: os.stat_result, target: Path | None
    ) -> str:
        digest = hashlib.sha256()
        with ExitStack() as stack:
            incoming = stack.enter_context(_read_regular(directory, name, info))
            outgoing = stack.enter_context(target.open("xb")) if target else None
            while chunk := incoming.read(1024 * 1024):
                digest.update(chunk)
                if outgoing is not None:
                    self.staged_bytes += len(chunk)
                    if self.staged_bytes > MAX_SNAPSHOT_BYTES:
                        raise SnapshotError("Repository exceeds the snapshot byte limit")
                    outgoing.write(chunk)
        if target is not None:
            target.chmod(0o755 if info.st_mode & 0o111 else 0o644)
        return "file:" + digest.hexdigest()


def hash_tree(root: Path, *, allow_missing: bool = False) -> dict[str, str]:
    root = Path(os.path.abspath(root))
    walk = _TreeWalk({}, {})
    with ExitStack() as stack:
        try:
            directory = stack.enter_context(_open_root(root))
        except FileNotFoundError:
            if allow_missing:
                return {}
            raise
        walk.visit(directory, Path(), None, lambda code, path: None)
    return walk.stamps


def snapshot_repo(
    source: Path, destination: Path, on_skip: Callable[[str, str], None] | None = None
) -> dict[str, str]:
    source, destination = (Path(os.path.abspath(path)) for path in (source, destination))
    if destination.is_relative_to(source):
        raise SnapshotError("The snapshot directory must be outside its source")
    if on_skip is None:
        on_skip = lambda code, path: None
    walk = _TreeWalk({}, {})
    with _open_root(source) as directory, _open_root(destination.parent):
        destination.mkdir(mode=0o755)
        walk.visit(directory, Path(), destination, on_skip)
        targets = {
            path: _snapshot_target(path, value[0], source) for path, value in walk.links.items()
        }
        for path, target in targets.items():
            if target is None or not _link_stays_inside(path, targets):
                on_skip("SYMLINK_ESCAPE", path.as_posix())
                continue
            staged = destination / path
            raw_target, directory_link = walk.links[path]
            staged_target = str(target) if Path(raw_target).anchor else raw_target
            staged.symlink_to(staged_target, target_is_directory=directory_link)
            walk.stamps[path.as_posix()] = _link_stamp(os.readlink(staged))
    return walk.stamps


def _git_env() -> dict[str, str]:
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR") if key in os.environ}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_ALLOW_PROTOCOL="https",
    )
    return env


def _git_executable() -> str:
    name = "git.exe" if os.name == "nt" else "git"
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        directory = Path(entry)
        if directory.is_absolute() and (executable := shutil.which(str(directory / name))):
            return executable
    raise FileNotFoundError("Git executable unavailable")


def git_version_warning() -> str | None:
    try:
        version = subprocess.run(
            [_git_executable(), "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
            env=_git_env(),
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return "Git version unavailable. Check the patched versions for CVE-2024-32002."
    match = re.match(r"git version (\d+)\.(\d+)\.(\d+)", version)
    if match is None:
        return "Git version unknown. Check the patched versions for CVE-2024-32002."
    major, minor, patch = map(int, match.groups())
    if major < 2 or (major == 2 and (minor < 39 or patch < _GIT_PATCHES.get(minor, 0))):
        return (
            f"Git reports upstream {major}.{minor}.{patch}. "
            "Confirm the vendor backport for CVE-2024-32002 or upgrade."
        )
    return None


class RepositoryTooLarge(SnapshotError):
    pass


def _over_clone_limit(destination, max_bytes):
    measured = 0
    for root, dirs, names in os.walk(destination, followlinks=False):
        for name in names:
            try:
                info = (Path(root) / name).lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode):
                measured += info.st_size
                if measured > max_bytes:
                    return True
    return False


def _bounded_git_clone(command, destination, settings, timeout, max_bytes, check):
    if os.name != "posix":
        raise SnapshotError("bounded scan clones require the Linux Taster host")
    deadline = time.monotonic() + timeout
    with subprocess.Popen(command, start_new_session=True, **settings) as process:
        try:
            while process.poll() is None:
                if check is not None:
                    check()
                if _over_clone_limit(destination, max_bytes):
                    raise RepositoryTooLarge("repository exceeded the scan clone byte limit")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                time.sleep(min(0.15, remaining))
            if process.returncode:
                raise subprocess.CalledProcessError(process.returncode, command)
            if _over_clone_limit(destination, max_bytes):
                raise RepositoryTooLarge("repository exceeded the scan clone byte limit")
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def clone_https(
    url: str, destination: Path, *, timeout: float = 120,
    max_bytes: int | None = None, check: Callable | None = None,
) -> Path:
    try:
        parsed = urlsplit(url)
        _ = parsed.port
    except ValueError:
        raise SnapshotError("Expected a public HTTPS repository URL") from None
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or "\\" in url
        or any(ord(char) <= 32 or ord(char) == 127 for char in url)
    ):
        raise SnapshotError(
            "Expected a public HTTPS repository URL without credentials or query parameters"
        )
    destination = Path(os.path.abspath(destination))
    try:
        with _open_root(destination.parent):
            try:
                destination.lstat()
            except FileNotFoundError:
                pass
            else:
                raise SnapshotError("The clone destination already exists")
            command = [
                _git_executable(),
                "-c",
                "core.symlinks=false",
                "-c",
                f"core.hooksPath={os.devnull}",
                "-c",
                "credential.helper=",
                "-c",
                "http.followRedirects=false",
                "clone",
                "--depth",
                "1",
                "--no-recurse-submodules",
                "--template=",
                "--",
                url,
                str(destination),
            ]
            settings = {
                "cwd": destination.parent,
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
                "env": _git_env(),
            }
            if max_bytes is None:
                subprocess.run(command, timeout=timeout, check=True, **settings)
            else:
                _bounded_git_clone(command, destination, settings, timeout, max_bytes, check)
    except subprocess.TimeoutExpired:
        raise SnapshotError("Timed out while cloning the repository") from None
    except subprocess.CalledProcessError as exc:
        raise SnapshotError(f"Could not clone the repository (Git exit {exc.returncode})") from None
    return destination
