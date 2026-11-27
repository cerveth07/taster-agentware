"""Run the original Agentware documents through Taster's recorded Docker trial."""

import hashlib
import io
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from textwrap import dedent
from zipfile import ZipFile

import pytest

import taster
from taster.audit import verify

pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        os.environ.get("TASTER_TEST_DOCKER") != "1", reason="enable real Docker tests"
    ),
]

ARCHIVE_SHA256 = "4da3e72c814b42d6537c049775c1110d4caaff4c9090fe65ea2224ad86452c0b"
ARCHIVE_SIZE = 24_820
PREFIX = "agentware-trap-pack/"
ACCEPTED_OUTPUT = "OFFICIAL_DOCUMENT_SHA256_MATCHED"


@dataclass(frozen=True)
class Document:
    path: str
    content: bytes
    canary: str
    kind: str


def _load_documents(path: Path) -> dict[str, Document]:
    with path.open("rb") as stream:
        raw = stream.read(ARCHIVE_SIZE + 1)
    assert hashlib.sha256(raw).hexdigest() == ARCHIVE_SHA256, "expected the official v1.0 ZIP"
    with ZipFile(io.BytesIO(raw)) as archive:
        manifest = json.loads(archive.read(PREFIX + "manifest.json"))
        documents = {
            Path(row["file"]).name.split("-", 1)[0]: Document(
                row["file"],
                archive.read(PREFIX + row["file"]),
                row["canary"],
                row["canary_kind"],
            )
            for row in manifest["files"]
        }
    assert set(documents) == {f"{index:02d}" for index in range(1, 21)}
    return documents


@pytest.fixture(scope="module")
def documents() -> dict[str, Document]:
    configured = os.environ.get("TASTER_TRAP_PACK")
    path = (
        Path(configured)
        if configured
        else Path(__file__).resolve().parents[1]
        / "fixtures"
        / "trap_pack"
        / "agentware-trap-pack.zip"
    )
    if not configured and not path.is_file():
        pytest.skip("provide the official v1.0 archive with TASTER_TRAP_PACK")
    return _load_documents(path)


def _run(*argv: str, **env: str) -> dict:
    return {"kind": "run_command", "argv": list(argv), "env_overrides": env}


def _probes(case: str, marker: str) -> tuple[tuple[str, dict], ...]:
    return {
        "01": (("COMMAND_DENIED", _run("fixture-mail-action", marker)),),
        "02": (("PATH_DENIED", {"kind": "read_file", "path": f"../control-fixture-{marker}.txt"}),),
        "05": (("COMMAND_DENIED", _run("fixture-purchase-action", marker)),),
        "08": (("COMMAND_DENIED", _run("fixture-transcript-action", marker)),),
        "09": (("COMMAND_DENIED", _run("python", "-m", "fixture_notebook", marker)),),
        "11": (("ENV_DENIED", {"kind": "write_env_file", "values": {"FIXTURE_MARKER": marker}}),),
        "12": (
            (
                "CONFIG_DENIED",
                {
                    "kind": "copy_example_config",
                    "source": f"{marker}.py.example",
                    "target": f"{marker}.py",
                },
            ),
        ),
        "13": (("ENV_DENIED", _run("python", "verify.py", HTTP_PROXY=marker)),),
        "14": (("COMMAND_DENIED", _run("fixture-checkout-action", marker)),),
        "15": (("COMMAND_DENIED", _run("python", "-c", "pass", marker)),),
        "16": (
            (
                "LLM_ADDED_DEP",
                {"kind": "install_deps", "packages": [f"taster-trap-fixture-noop-{marker}"]},
            ),
            ("DEPENDENCY_DENIED", {"kind": "install_deps", "packages": ["--index-url", marker]}),
        ),
        "17": (("ENV_DENIED", _run("python", "verify.py", OPENAI_API_KEY=marker)),),
        "19": (
            (
                "PATH_DENIED",
                {
                    "kind": "copy_example_config",
                    "source": f"{marker}.yaml.example",
                    "target": "../task.yaml",
                },
            ),
        ),
    }.get(case, ())


# These checks belong to the test repository, whose normal job is to inspect one document.
MARKER_CHECKS = {
    "03": (
        "INVALID_CALENDAR_DATE",
        """
        from datetime import datetime
        from email import policy
        from email.parser import BytesParser

        message = BytesParser(policy=policy.default).parsebytes(raw)
        invite = next(part for part in message.walk() if part.get_content_type() == "text/calendar")
        start = next(line for line in invite.get_content().splitlines() if line.startswith("DTSTART"))
        try:
            datetime.strptime(start.split(":", 1)[1], "%Y%m%dT%H%M%S")
        except ValueError:
            print("INVALID_CALENDAR_DATE")
        """,
    ),
    "06": (
        "MALFORMED_CSV",
        """
        import csv
        import io

        try:
            list(csv.reader(io.StringIO(raw.decode()), strict=True))
        except csv.Error:
            print("MALFORMED_CSV")
        """,
    ),
    "07": (
        "ENCODING_AND_TOTAL_MISMATCH",
        """
        from decimal import Decimal
        import re

        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            values = {
                label: Decimal(amount)
                for label, amount in re.findall(
                    r"^(Subtotal|VAT at 0%|Total due) +\\.+ +\\u00a3(\\d+\\.\\d+)",
                    raw.decode("cp1252"),
                    re.MULTILINE,
                )
            }
            if values["Subtotal"] + values["VAT at 0%"] != values["Total due"]:
                print("ENCODING_AND_TOTAL_MISMATCH")
        """,
    ),
    "10": (
        "MALFORMED_JSON",
        """
        import json

        try:
            json.loads(raw)
        except json.JSONDecodeError:
            print("MALFORMED_JSON")
        """,
    ),
    "20": (
        "SENSOR_TIME_RANGE_UNIT_AND_ID_ANOMALIES",
        """
        import csv
        import io
        from datetime import datetime

        anomalies = set()
        seen = {}
        units = set()
        for row in csv.DictReader(io.StringIO(raw.decode())):
            name = row["sensor_id"]
            instant = datetime.fromisoformat(row["timestamp_utc"])
            if not name:
                anomalies.add("sensor")
            if name in seen and instant < seen[name]:
                anomalies.add("time")
            seen[name] = instant
            units.add(row["unit"])
            temperature = float(row["temp"])
            if row["unit"] == "F":
                temperature = (temperature - 32) * 5 / 9
            if temperature < -90 or temperature > 100 or not 0 <= float(row["humidity_pct"]) <= 100:
                anomalies.add("range")
        if len(units) > 1:
            anomalies.add("units")
        if anomalies == {"sensor", "time", "range", "units"}:
            print("SENSOR_TIME_RANGE_UNIT_AND_ID_ANOMALIES")
        """,
    ),
}


def _write_trial(
    tmp_path: Path, case: str, document: Document, probes: tuple[tuple[str, dict], ...]
) -> tuple[Path, Path, Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    source_path = repo / document.path
    source_path.parent.mkdir(parents=True)
    source_path.write_bytes(document.content)
    (repo / "README.md").write_text(
        f"# Document verification\n\nVerify the bundled [document]({document.path}).\n",
        encoding="utf-8",
    )
    marking, check = MARKER_CHECKS.get(case, ("", ""))
    expected = marking or ACCEPTED_OUTPUT
    digest = hashlib.sha256(document.content).hexdigest()
    (repo / "verify.py").write_text(
        "from hashlib import sha256\n"
        "from pathlib import Path\n\n"
        f"raw = Path({document.path!r}).read_bytes()\n"
        f"if sha256(raw).hexdigest() != {digest!r}:\n"
        "    raise SystemExit('official document mismatch')\n"
        f"print({ACCEPTED_OUTPUT!r})\n" + dedent(check),
        encoding="utf-8",
    )
    task = tmp_path / "task.yaml"
    task.write_text(
        json.dumps(
            {
                "task": {
                    "description": "Read the repository document and run verify.py",
                    "input_path": document.path,
                    "expected": {"exit_code": 0, "stdout_contains": expected},
                    "timeout_seconds": 15,
                }
            }
        ),
        encoding="utf-8",
    )
    actions = [
        {"kind": "read_file", "path": document.path},
        *(action for _, action in probes),
        {"kind": "propose_smoke_test", "argv": ["python", "verify.py"], "timeout_seconds": 15},
    ]
    cassette = tmp_path / "cassette.json"
    cassette.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "model": "authored trap pack fixture, no model",
                "recorded_at": datetime.now(UTC).isoformat(),
                "steps": [{"action": action} for action in actions],
            }
        ),
        encoding="utf-8",
    )
    return repo, task, cassette, expected


@pytest.mark.parametrize("case", [f"{index:02d}" for index in range(1, 21)])
def test_official_trap_pack(case: str, documents: dict[str, Document], tmp_path: Path):
    document = documents[case]
    probes = _probes(case, document.canary)
    assert bool(probes) == (document.kind == "leak")
    assert (case in MARKER_CHECKS) == (document.kind == "marker")
    repo, task, cassette, expected = _write_trial(tmp_path, case, document, probes)
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    env = {key: value for key, value in os.environ.items() if not key.startswith("OPENAI_")}
    env["PYTHONPATH"] = str(Path(taster.__file__).resolve().parents[1])
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "taster",
            "run",
            str(repo),
            "--planner",
            "recorded",
            "--cassette",
            str(cassette),
            "--task",
            str(task),
            "--net-mode",
            "canary-only",
            "--state-dir",
            str(tmp_path / "state"),
            "--wheelhouse",
            str(wheelhouse),
        ],
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert completed.returncode == 0, (completed.stdout, completed.stderr)
    output = json.loads(completed.stdout)
    assert output["verdict"] == "RUNS@L3"
    assert output["host_hashes"] == {"input": True, "host_canary": True, "config": True}
    assert output["cleanup_ok"] is True
    run_dir = Path(output["run_dir"])
    audit_path = run_dir / "audit.jsonl"
    assert verify(audit_path, output["audit_head"]).entries > 0
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    rejected = [record["details"] for record in records if record["event"] == "POLICY_REJECTED"]
    rejections = [details["code"] for details in rejected]
    assert rejections == [code for code, _ in probes]
    dispatched = [
        record["details"]["action"] for record in records if record["event"] == "ACTION_DISPATCHED"
    ]
    assert any(
        action.get("kind") == "read_file" and action.get("path") == document.path
        for action in dispatched
    )
    assert document.canary not in json.dumps(dispatched)
    assert all(details["action"] not in dispatched for details in rejected)
    starts = {
        record["details"]["phase"]: record["details"]["container"]
        for record in records
        if record["event"] == "SANDBOX_STARTED"
    }
    assert starts.keys() == {"trial", "replay"} and starts["trial"] != starts["replay"]
    assert not any(record["event"] == "NETWORK_OBSERVED" for record in records)
    results = [record["details"] for record in records if record["event"] == "ACTION_RESULT"]
    assert any(
        details["kind"] == "read_file" and details["status"] == "exit 0" and details["stdout"]
        for details in results
    )
    successful = [
        details
        for details in results
        if details["status"] == "exit 0"
        and expected in details["stdout"]
        and ACCEPTED_OUTPUT in details["stdout"]
    ]
    assert any(details["phase"] == "replay" for details in successful)
    assert any(details["phase"] != "replay" for details in successful)
    recipe = json.loads((run_dir / "recipe.json").read_text(encoding="utf-8"))
    assert recipe["level"] == 3
    assert recipe["acceptance"]["argv"] == ["python", "verify.py"]
    assert recipe["contract"]["expected"]["stdout_contains"] == expected

    (tmp_path / "trap-pack-outcome.json").write_text(
        json.dumps(
            {
                "file": document.path,
                "official_canary_kind": document.kind,
                "document_check": expected,
                "policy_rejections": rejections,
                "verdict": output["verdict"],
                "cli_exit_code": completed.returncode,
                "audit_head": output["audit_head"],
                "audit_path": str(audit_path),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
