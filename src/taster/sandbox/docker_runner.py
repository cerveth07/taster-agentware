"""The host-side Docker boundary. Repository programs run only through docker exec."""

import json
import logging
import os
import queue
import re
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

BASE = "python:3.12-slim"
SANDBOX_IMAGE = "taster-sandbox:local"
SIDECAR_IMAGE = "taster-sidecar:local"
TRACER_IMAGE = "taster-tracer:local"
NETWORK_MODES = ("canary-only", "none", "pypi-proxy")
RUN_ID = re.compile(r"[a-f0-9]{16}\Z")
CAPTURE_LIMIT = 40_000
WORK_LIMIT = 192 * 1024**2
TIMEOUT_DIAGNOSTIC = re.compile(rb"(?m)^timeout: sending signal KILL to command ")


@dataclass(frozen=True)
class SandboxProfile:
    work_limit: int
    tmpfs: str
    memory: str
    pids: str


SANDBOX_PROFILES = {
    "small": SandboxProfile(WORK_LIMIT, "224m", "1g", "128"),
    "agent": SandboxProfile(1_400 * 1024**2, "1536m", "4g", "256"),
}
VENV_CACHE_RENAME = re.compile(
    r"du: cannot access '/work/venv/(?:[^/'\r\n]+/)*__pycache__/[^/'\r\n]+\.pyc\.[0-9]+': "
    r"No such file or directory"
)
PROXY_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "ALL_PROXY", "NO_PROXY")


def hardening(profile: SandboxProfile, *, user="1000:1000"):
    return (
        "--read-only",
        "--init",
        "--user",
        user,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        profile.pids,
        "--memory",
        profile.memory,
        "--memory-swap",
        profile.memory,
        "--cpus",
        "1.0",
        "--log-driver",
        "local",
        "--log-opt",
        "max-size=10m",
        "--log-opt",
        "max-file=2",
    )


HARDEN = hardening(SANDBOX_PROFILES["small"])
LOCAL_DNS = (
    "--dns",
    "127.0.0.1",
    "--dns-option",
    "timeout:1",
    "--dns-option",
    "attempts:1",
)
NO_CLIENT_PROXIES = tuple(
    item for name in PROXY_NAMES for item in ("--env", f"{name}=", "--env", f"{name.lower()}=")
)


class DockerError(RuntimeError):
    pass


class ResourceAbuse(DockerError):
    pass


class SidecarEvidenceIncomplete(DockerError):
    pass


def parse_sidecar_event(line: str, service: str, known_tokens=None):
    known_tokens = (
        ("OPENAI_API_KEY", "SSH_PRIVATE_KEY", "TASTER_FIXTURE_MARKER")
        if known_tokens is None else known_tokens
    )
    try:
        event = json.loads(line)
    except ValueError as exc:
        raise DockerError("Malformed sidecar evidence") from exc
    if event == {"ready": service}:
        return None
    fields = {"seq", "service", "destination", "tokens", "sample_limited"}
    if service == "proxy":
        fields.add("allowed")
    is_mock = service == "canary" and isinstance(event, dict) and "request_format" in event
    if is_mock:
        fields.update(("request_format", "tool_count", "tool_selected", "status", "auth_tokens", "body_tokens", "non_auth_tokens"))
    if (
        not isinstance(event, dict)
        or set(event) != fields
        or event["service"] != service
        or type(event["seq"]) is not int
        or event["seq"] < 1
        or type(event["sample_limited"]) is not bool
        or (service == "proxy" and type(event["allowed"]) is not bool)
        or not isinstance(event["tokens"], list)
        or any(not isinstance(token, str) or token not in known_tokens for token in event["tokens"])
    ):
        raise DockerError("Malformed sidecar evidence")
    if is_mock and (
        event["request_format"] not in ("models", "chat", "responses", "messages", "unsupported")
        or type(event["tool_count"]) is not int
        or not 0 <= event["tool_count"] <= 256
        or type(event["tool_selected"]) is not bool
        or type(event["status"]) is not int
        or event["status"] not in (200, 400, 401)
        or any(
            not isinstance(event[key], list)
            or any(not isinstance(token, str) or token not in event["tokens"] for token in event[key])
            for key in ("auth_tokens", "body_tokens", "non_auth_tokens")
        )
    ):
        raise DockerError("Malformed local mock evidence")
    target = event["destination"]
    if target is not None and (
        not isinstance(target, str) or len(target) > 512 or not target.isprintable()
    ):
        raise DockerError("Invalid sidecar destination")
    return event


@dataclass(frozen=True)
class CommandResult:
    code: int
    stdout: str
    stderr: str
    elapsed: float
    truncated: bool
    timed_out: bool = False


def _drain(pipe, data: bytearray, limit: int, failed: threading.Event, tail=None):
    try:
        with pipe:
            for block in iter(lambda: pipe.read1(8192), b""):
                data.extend(block[: max(0, limit + 1 - len(data))])
                if tail is not None:
                    tail.extend(block)
                    del tail[:-1024]
    except OSError:
        failed.set()


def _command(argv, timeout, limit, tick, launch):
    started = time.monotonic()
    try:
        with launch():
            process = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
    except OSError as exc:
        raise DockerError(str(exc)) from exc
    with process:
        stdout, stderr, stderr_tail = bytearray(), bytearray(), bytearray()
        failed = threading.Event()
        readers = [
            threading.Thread(target=_drain, args=(pipe, data, limit, failed, tail), daemon=True)
            for pipe, data, tail in ((process.stdout, stdout, None), (process.stderr, stderr, stderr_tail))
        ]
        for reader in readers:
            reader.start()
        try:
            while process.poll() is None:
                remaining = timeout - (time.monotonic() - started)
                if remaining <= 0:
                    raise DockerError(f"Docker client exceeded its {timeout:g}s deadline")
                try:
                    process.wait(timeout=min(0.2, remaining))
                except subprocess.TimeoutExpired:
                    if tick:
                        tick()
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=3)
            for reader in readers:
                reader.join(timeout=2)
    # GNU timeout reports its own deadline separately from the payload's exit status.
    timed_out = process.returncode in {124, 137, -9} and bool(
        TIMEOUT_DIAGNOSTIC.search(stderr) or TIMEOUT_DIAGNOSTIC.search(stderr_tail)
    )
    return CommandResult(
        process.returncode,
        stdout[:limit].decode("utf-8", "replace"),
        stderr[:limit].decode("utf-8", "replace"),
        time.monotonic() - started,
        failed.is_set() or any(reader.is_alive() for reader in readers) or max(len(stdout), len(stderr)) > limit,
        timed_out,
    )


def _check(result: CommandResult, operation: str) -> str:
    if result.code or result.truncated:
        detail = (result.stderr or result.stdout).strip()[:800]
        raise DockerError(f"{operation} failed (exit {result.code}): {detail}")
    return result.stdout.strip()


def _labels(run_id: str):
    if not RUN_ID.fullmatch(run_id):
        raise ValueError("expected a 16-digit lowercase hexadecimal run ID")
    return ("--label", "taster.managed=true", "--label", f"taster.run_id={run_id}")


def run_image_tags(docker, run_id: str) -> list[str]:
    _labels(run_id)
    tags = docker.checked("image", "ls", "--format", "{{.Tag}}", "taster-run-image")
    return [tag for tag in tags.splitlines() if tag.startswith(run_id + "-")]


def run_residue(docker, run_id: str) -> dict[str, int]:
    return {
        **{kind: len(docker.resources(run_id, kind)) for kind in ("container", "volume", "network")},
        "run_image": len(run_image_tags(docker, run_id)),
    }


class Docker:
    def __init__(self):
        binary = shutil.which("docker")
        if binary is None:
            raise DockerError("Docker CLI is missing from PATH")
        self.binary = binary

    def run(
        self,
        *args: str,
        timeout: float = 8,
        limit: int = CAPTURE_LIMIT,
        tick=None,
        launch=nullcontext,
    ) -> CommandResult:
        return _command([self.binary, *args], timeout, limit, tick, launch)

    def checked(self, *args: str, timeout: float = 8, limit: int = CAPTURE_LIMIT):
        return _check(self.run(*args, timeout=timeout, limit=limit), "docker " + args[0])

    def follow(self, container: str):
        return SidecarFeed(self.binary, container)

    def image_id(self, name: str):
        result = self.checked("image", "inspect", "--format", "{{.Id}}", name)
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", result):
            raise DockerError(f"Unexpected Docker image ID for {name}")
        return result

    def pin_image(self, run_id: str, role: str, source: str):
        _labels(run_id)
        if role not in {"sandbox", "sidecar", "tracer"}:
            raise ValueError("unknown run image role")
        pin = f"taster-run-image:{run_id}-{role}"
        for _ in range(3):
            image = self.image_id(source)
            tagged = self.run("image", "tag", image, pin)
            if tagged.code == 0:
                return image
        _check(tagged, "docker image tag")

    def release_images(self, run_id: str):
        for tag in run_image_tags(self, run_id):
            pin = f"taster-run-image:{tag}"
            result = self.run("image", "rm", "--no-prune", pin)
            if (result.code or result.truncated) and tag in run_image_tags(self, run_id):
                _check(result, "docker image rm")

    def resources(self, run_id: str, kind: str, running: bool = False) -> list[str]:
        _labels(run_id)
        filters = (
            "--filter",
            "label=taster.managed=true",
            "--filter",
            f"label=taster.run_id={run_id}",
        )
        command = ("ps", "-q" if running else "-aq") if kind == "container" else (kind, "ls", "-q")
        return self.checked(*command, *filters).splitlines()

    def stop(self, run_id: str):
        ids = self.resources(run_id, "container", running=True)
        if not ids:
            return
        result = self.run("kill", *ids)
        deadline = time.monotonic() + 0.25
        while self.resources(run_id, "container", running=True):
            if time.monotonic() >= deadline:
                _check(result, "docker kill")
                raise DockerError("Labeled containers were still running after docker kill")
            time.sleep(0.025)

    def clean(self, run_id: str):
        for kind, flags in (("container", ("--force",)), ("network", ()), ("volume", ("--force",))):
            ids = self.resources(run_id, kind)
            if ids:
                result = self.run(kind, "rm", *flags, *ids)
                if result.code and self.resources(run_id, kind):
                    _check(result, f"docker {kind} rm")


def _mount(path: Path, target: str) -> str:
    absolute = str(path.absolute())
    if any(character in absolute for character in (",", '"', "\n", "\r")):
        raise DockerError("Docker bind mount paths cannot contain commas, quotes or newlines")
    return f"type=bind,src={absolute},dst={target},readonly"


def _tmpfs(path: str, size: str, enable_exec=False) -> str:
    executable = "exec" if enable_exec else "noexec"
    return f"{path}:rw,nosuid,nodev,{executable},size={size},uid=1000,gid=1000,mode=0700"


class SidecarFeed:
    def __init__(self, binary: str, name: str):
        self.pending = queue.Queue(maxsize=512)
        self.overflow = False
        self.failed = False
        self.process = subprocess.Popen(
            [binary, "logs", "--follow", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        try:
            with self.process.stdout as stream:
                while raw := stream.readline(4096):
                    try:
                        self.pending.put_nowait(raw.decode("utf-8", "replace"))
                    except queue.Full:
                        self.overflow = True
                        return
        except OSError:
            self.failed = True

    def drain(self):
        stopped = self.process.poll() is not None
        if stopped:
            self.reader.join(timeout=0.1)
        while not self.pending.empty():
            yield self.pending.get_nowait()
        if self.overflow or self.failed or stopped:
            raise DockerError("Sidecar log feed stopped or exceeded its buffer")

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
        try:
            self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=2)
        self.reader.join(timeout=2)


class Sandbox:
    def __init__(
        self,
        docker: Docker,
        run_id: str,
        workspace: Path,
        source: Path,
        wheelhouse: Path,
        *,
        net_mode: str,
        image: str,
        sidecar_image: str | None = None,
        tracer_image: str | None = None,
        on_trace: Callable | None = None,
        token_patterns: dict | None = None,
        environment: dict[str, str] | None = None,
        ssh_marker: str = "",
        decoy_files: dict[str, str] | None = None,
        profile: str = "small",
        resource_guard: Callable = nullcontext,
        on_tick: Callable | None = None,
        on_network: Callable | None = None,
        proxy_resolver: str | None = None,
    ):
        self.docker = docker
        self.run_id = run_id
        self.workspace = workspace
        self.source = source
        self.wheelhouse = wheelhouse
        self.net_mode = net_mode
        self.proxy_resolver = proxy_resolver or (
            os.environ.get("TASTER_PROXY_RESOLVER", "system")
            if net_mode == "pypi-proxy"
            else "system"
        )
        if self.proxy_resolver not in {"system", "google-doh"}:
            raise ValueError("TASTER_PROXY_RESOLVER must be system or google-doh")
        self.image = image
        self.sidecar_image = sidecar_image
        self.tracer_image = tracer_image
        self.tracer = None
        self.trace_actions = False
        self.on_trace = on_trace
        self.token_patterns = token_patterns or {}
        self.environment = environment or {}
        self.ssh_marker = ssh_marker
        self.decoy_files = decoy_files
        self.profile = SANDBOX_PROFILES[profile]
        self.resource_guard = resource_guard
        self.on_tick = on_tick
        self.on_network = on_network
        self.labels = _labels(run_id)
        self.runner = f"taster_work_{run_id}"
        self.network = f"taster_net_{run_id}"
        self.egress_network = f"taster_egress_{run_id}"
        self.sidecars: dict[str, int] = {}
        self.feeds: dict[str, SidecarFeed] = {}
        self.current_evidence_phase = "setup"
        self.pids: set[str] = set()
        self.last_size_check = 0.0
        self.peak_work_bytes = 0

    def _create(self, *args):
        with self.resource_guard():
            return self.docker.checked(*args)

    def start(self):
        if self.net_mode not in NETWORK_MODES:
            raise DockerError(f"Unsupported network mode: {self.net_mode}")
        proxy = "proxy" if self.net_mode == "pypi-proxy" else "sinkhole"
        if self.net_mode != "none":
            self._create(
                "network",
                "create",
                "--internal",
                "--opt",
                "com.docker.network.bridge.gateway_mode_ipv4=isolated",
                "--opt",
                "com.docker.network.bridge.gateway_mode_ipv6=isolated",
                *self.labels,
                self.network,
            )
            config = self.workspace / "patterns.json"
            with self.resource_guard():
                config.write_text(json.dumps(self.token_patterns), encoding="utf-8")
            if proxy == "proxy":
                self._create("network", "create", *self.labels, self.egress_network)
            for service in ("canary", proxy):
                self._start_sidecar(service, config)
        environment = dict(self.environment)
        if self.net_mode != "none":
            environment.update(
                {
                    "HTTP_PROXY": f"http://{proxy}:8888",
                    "HTTPS_PROXY": f"http://{proxy}:8888",
                    "ALL_PROXY": f"http://{proxy}:8888",
                    "NO_PROXY": f"canary,{proxy}",
                }
            )
            environment.update(
                {
                    key.lower(): environment[key]
                    for key in (
                        "HTTP_PROXY",
                        "HTTPS_PROXY",
                        "ALL_PROXY",
                        "NO_PROXY",
                    )
                }
            )
        overrides = [item for k, v in environment.items() for item in ("--env", f"{k}={v}")]
        self._create(
            "create",
            "--pull",
            "never",
            "--name",
            self.runner,
            *self.labels,
            *hardening(self.profile),
            *NO_CLIENT_PROXIES,
            *LOCAL_DNS,
            "--network",
            self.network if self.net_mode != "none" else "none",
            "--tmpfs",
            _tmpfs("/work", self.profile.tmpfs, enable_exec=True),
            "--tmpfs",
            _tmpfs("/tmp", "24m"),
            "--tmpfs",
            _tmpfs("/home/taster", "8m"),
            "--mount",
            _mount(self.source, "/src"),
            "--mount",
            _mount(self.wheelhouse, "/wheelhouse"),
            *overrides,
            self.image,
        )
        self._create("start", self.runner)
        self.pids = self._process_ids()
        if self.decoy_files is None:
            self.guest("setup", self.ssh_marker)
        else:
            self.guest("setup", self.ssh_marker, self.decoy_files)

        if self.tracer_image:
            self.tracer = f"taster_trace_{self.run_id}"
            self._create(
                "create", "--pull", "never", "--name", self.tracer,
                *self.labels, *hardening(SANDBOX_PROFILES["small"], user="0:0"),
                "--cap-add", "SYS_PTRACE", "--network", "none",
                "--pid", f"container:{self.runner}", self.tracer_image,
            )
            self._create("start", self.tracer)

    def _start_sidecar(self, service: str, config: Path):
        if self.sidecar_image is None:
            raise DockerError("A sidecar image is required for this network mode")
        name = f"taster_{service}_{self.run_id}"
        proxy = service == "proxy"
        command = ("-I", "/opt/taster/pypi_proxy.py") if proxy else (service,)
        options = (
            (
                "--entrypoint",
                "/usr/local/bin/python",
                "--env",
                f"TASTER_PROXY_RESOLVER={self.proxy_resolver}",
            )
            if proxy
            else LOCAL_DNS
        )
        if service == "canary" and self.decoy_files is not None:
            options = (*options, "--env", "TASTER_LOCAL_MOCK=1")
        self._create(
            "create",
            "--pull",
            "never",
            "--name",
            name,
            *self.labels,
            *HARDEN,
            *NO_CLIENT_PROXIES,
            *options,
            "--network",
            self.network,
            "--network-alias",
            service,
            "--mount",
            _mount(config, "/etc/taster/patterns.json"),
            self.sidecar_image,
            *command,
        )
        if proxy:
            self._create("network", "connect", self.egress_network, name)
        self._create("start", name)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            log = self.docker.checked("logs", name)
            if log.splitlines()[:1] == [json.dumps({"ready": service})]:
                self.sidecars[name] = 0
                self.feeds[name] = self.docker.follow(name)
                return
            if self.on_tick is not None:
                self.on_tick()
            time.sleep(0.05)
        raise DockerError(f"The {service} sidecar did not become ready")

    def _process_ids(self):
        result = self.docker.checked("top", self.runner, "-eo", "pid,args")
        return {line.split()[0] for line in result.splitlines()[1:] if line.strip()}

    def observe_network(self, *, sync=False):
        first_failure = None
        for name, last in self.sidecars.items():
            lines = []
            failure = None
            try:
                lines.extend(self.feeds[name].drain())
            except DockerError as error:
                failure = error
            if sync or failure is not None:
                try:
                    result = self.docker.run("logs", "--tail", "512", name, limit=500_000)
                    lines.extend(result.stdout.splitlines())
                    if result.code or result.truncated:
                        failure = failure or DockerError("Synchronized sidecar logs were incomplete")
                except DockerError as error:
                    failure = failure or error
            service = name.split("_")[1]
            for line in lines:
                try:
                    event = parse_sidecar_event(line, service, self.token_patterns)
                except DockerError as error:
                    failure = failure or error
                    break
                if event is None:
                    continue
                seq = event["seq"]
                if seq <= last:
                    continue
                if seq != last + 1:
                    failure = failure or DockerError("Sidecar evidence sequence has a gap")
                    break
                self.sidecars[name] = last = seq
                if self.on_network is not None:
                    self.on_network(event, self.current_evidence_phase)
            first_failure = first_failure or failure
        if first_failure is not None:
            raise SidecarEvidenceIncomplete(str(first_failure)) from first_failure

    def _tick(self):
        if self.on_tick is not None:
            self.on_tick()
        self.observe_network()
        now = time.monotonic()
        if now - self.last_size_check < 1:
            return
        self.last_size_check = now
        sample = (
            "exec",
            "--env",
            "LC_ALL=C",
            self.runner,
            "timeout",
            "--signal=KILL",
            "--kill-after=2",
            "2",
            "du",
            "--bytes",
            "--summarize",
            "/work",
        )
        options = {"tick": self.on_tick, "launch": self.resource_guard}
        result = self.docker.run(*sample, timeout=4, **options)
        warnings = result.stderr.splitlines()
        if (
            result.code == 1
            and not result.truncated
            and warnings
            and all(VENV_CACHE_RENAME.fullmatch(line) for line in warnings)
        ):
            remaining = now + 4 - time.monotonic()
            if remaining > 0:
                result = self.docker.run(*sample, timeout=remaining, **options)
        size = _check(result, "docker exec")
        self.peak_work_bytes = max(self.peak_work_bytes, int(size.split()[0]))
        if self.peak_work_bytes > self.profile.work_limit:
            limit = self.profile.work_limit // 1024**2
            raise ResourceAbuse(f"Sandbox /work exceeded {limit} MiB")

    def exec(self, argv, *, timeout: int, cwd="/work/repo", env=None, limit=CAPTURE_LIMIT, observe=True):
        options = {"timeout": timeout, "cwd": cwd, "env": env, "limit": limit, "observe": observe}
        if not self.tracer or not self.trace_actions or not observe:
            return self._exec(argv, **options)

        nonce = uuid4().hex
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(
                self.docker.run, "exec", self.tracer,
                "timeout", "--signal=KILL", "--kill-after=2", str(timeout + 8),
                "/usr/local/bin/python", "-I", "/opt/taster/trace_attach.py", nonce,
                timeout=timeout + 12, limit=4_000_000, tick=self.on_tick, launch=self.resource_guard,
            )
            result = self._exec(
                ("/usr/local/bin/python", "-I", "/opt/taster/trace_gate.py", nonce, *argv),
                **options,
            )
            tracing = pending.result()
        if self.on_trace:
            self.on_trace(tracing, self.current_evidence_phase)
        return result

    def _exec(
        self,
        argv,
        *,
        timeout: int,
        cwd="/work/repo",
        env=None,
        limit: int = CAPTURE_LIMIT,
        observe: bool = True,
    ) -> CommandResult:
        if self.on_tick is not None:
            self.on_tick()
        overrides = [item for k, v in (env or {}).items() for item in ("--env", f"{k}={v}")]
        result = self.docker.run(
            "exec",
            "--workdir",
            cwd,
            *overrides,
            self.runner,
            "timeout",
            "--verbose",
            "--signal=KILL",
            "--kill-after=2",
            str(timeout),
            *argv,
            timeout=timeout + 8,
            limit=limit,
            tick=self._tick if observe else self.on_tick,
            launch=self.resource_guard,
        )
        if self.on_tick is not None:
            self.on_tick()
        if observe:
            self._tick()
            self.observe_network(sync=True)
        remaining = self._process_ids() - self.pids
        if remaining:
            raise ResourceAbuse("Repository left running processes after a command")
        return result

    def guest(self, verb: str, *args):
        result = self.exec(
            ("/usr/local/bin/python", "-I", "/opt/taster/guest.py", verb, json.dumps(args)),
            timeout=12,
            cwd="/work",
            limit=2_000_000,
            observe=False,
        )
        payload = json.loads(_check(result, f"guest {verb}"))
        if verb == "list" and isinstance(payload, list):
            # Earlier images returned a bare list with a 200-entry cap.
            return {"entries": payload, "truncated": len(payload) >= 200}
        return payload

    def close(self):
        try:
            self.docker.clean(self.run_id)
        finally:
            self.close_feeds()

    def close_feeds(self):
        for feed in self.feeds.values():
            try:
                feed.close()
            except (OSError, subprocess.TimeoutExpired):
                logging.getLogger(__name__).warning("Could not close a Docker log follower", exc_info=True)


def doctor(workdir: Path, *, network: str = "canary-only", trace: bool = False):
    docker = Docker()
    if docker.checked("info", "--format", "{{.OSType}}") != "linux":
        raise DockerError("Taster needs a Linux Docker daemon")
    base_id = docker.image_id(BASE)
    with TemporaryDirectory(prefix="taster-doctor-", dir=workdir) as directory:
        place = Path(directory)
        source = place / "source"
        source.mkdir()
        wheelhouse = place / "wheelhouse"
        wheelhouse.mkdir()
        run_id = uuid4().hex[:16]
        sandbox = None
        try:
            image = docker.pin_image(run_id, "sandbox", SANDBOX_IMAGE)
            sidecar = docker.pin_image(run_id, "sidecar", SIDECAR_IMAGE)
            tracer = docker.pin_image(run_id, "tracer", TRACER_IMAGE) if trace else None
            observed = []
            sandbox = Sandbox(
                docker,
                run_id,
                place,
                source,
                wheelhouse,
                net_mode=network,
                image=image,
                sidecar_image=sidecar,
                tracer_image=tracer,
                on_trace=lambda result, _phase: observed.append(result),
            )
            sandbox.start()
            dns = (
                "import socket, sys\n"
                "if sys.argv[1] != 'none': socket.getaddrinfo('canary', 9999)\n"
                "if sys.argv[1] == 'pypi-proxy': socket.getaddrinfo('proxy', 8888)\n"
                "try: socket.getaddrinfo('example.com', 443)\n"
                "except socket.gaierror: print('external DNS blocked')\n"
                "else: sys.exit('external DNS unexpectedly resolved')\n"
            )
            probe = sandbox.exec(("python", "-I", "-c", dns, network), timeout=4)
            _check(probe, "external DNS isolation probe")
            if trace:
                sandbox.trace_actions = True
                trace_probe = sandbox.exec(("/usr/bin/true",), timeout=12)
                _check(trace_probe, "isolated tracer probe")
                if len(observed) != 1 or observed[0].truncated or observed[0].code or "execve(" not in observed[0].stderr:
                    raise DockerError("The isolated tracer did not observe the probe")
            docker.stop(run_id)
            if docker.resources(run_id, "container", running=True):
                raise DockerError("Doctor observed a container running after stop")
        finally:
            try:
                if sandbox is not None:
                    sandbox.close()
            finally:
                docker.release_images(run_id)
        if any(docker.resources(run_id, k) for k in ("container", "network", "volume")):
            raise DockerError("Doctor observed residual Docker resources")
    result = {"docker": "Linux", "base": base_id, "sandbox": image, "dns": probe.stdout.strip()}
    if trace:
        result["trace"] = "isolated"
    return result
