"""Loopback-only HTTP workbench for Taster runs, Kill Switch, and offline evidence."""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ..audit import AuditError, verify
from ..evidence import verify_evidence
from ..kill_switch import RunControl, external_kill, read_json
from ..llm.sanitizer import sanitize
from ..sandbox.docker_runner import DockerError

STATIC_DIR = Path(__file__).resolve().parent
CHECKOUT = Path(__file__).resolve().parents[3]
RUN_ID_RE = re.compile(r"^[0-9a-f]{12,64}$")
EVIDENCE_ID_RE = re.compile(r"^ev:[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$")
LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "[::1]"})


def _safe_json(path: Path) -> dict | list | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _parse_audit(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    rows = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if isinstance(item, dict):
                rows.append(item)
    except OSError:
        return []
    return rows


def _extract_containers(events: list[dict]) -> dict:
    trial_id = None
    replay_id = None
    replay_requests = None
    replay_verified = False
    for row in events:
        ev = row.get("event")
        details = row.get("details") or {}
        if ev == "SANDBOX_STARTED":
            phase = str(details.get("phase", ""))
            cid = str(details.get("container", ""))[:12]
            if not cid:
                continue
            if phase == "replay":
                replay_id = cid
            elif trial_id is None:
                trial_id = cid
        elif ev == "REPLAY_VERIFIED":
            replay_verified = True
            replay_requests = details.get("planner_requests", 0)
    return {
        "trial_container": trial_id,
        "replay_container": replay_id,
        "replay_verified": replay_verified,
        "replay_planner_requests": replay_requests,
    }


def _extract_surfaces_and_findings(events: list[dict], result: dict | None) -> tuple[list[dict], list[dict]]:
    if isinstance(result, dict) and isinstance(result.get("coverage"), dict):
        surfaces = result["coverage"].get("surfaces")
        if isinstance(surfaces, list):
            findings = []
            if isinstance(result.get("behavior"), dict) and isinstance(result["behavior"].get("findings"), list):
                findings = result["behavior"]["findings"]
            elif isinstance(result.get("security_events"), list):
                findings = result["security_events"]
            return surfaces, findings
    surfaces_map: dict[str, dict] = {}
    findings_list: list[dict] = []
    for row in events:
        ev = row.get("event")
        details = row.get("details") or {}
        seq = row.get("seq")
        if ev in {"SURFACE_PLAN", "INVENTORY_COMPLETED"}:
            for item in details.get("surfaces", ()):
                if isinstance(item, dict) and item.get("id"):
                    surfaces_map[item["id"]] = {**item, "audit_seq": [seq]}
        elif ev == "SURFACE_STATUS":
            sid = details.get("id")
            if sid in surfaces_map:
                surfaces_map[sid].update(status=details.get("status"), note=details.get("note", ""))
                surfaces_map[sid]["audit_seq"].append(seq)
        elif ev == "SECURITY_EVENT":
            findings_list.append({
                "code": details.get("code", "SECURITY_EVENT"),
                "phase": details.get("phase", ""),
                "unsafe": bool(details.get("unsafe")),
                "detail": details.get("detail", ""),
                "audit_seq": seq,
            })
    return list(surfaces_map.values()), findings_list


def _extract_mcp_tools(events: list[dict], surfaces: list[dict]) -> list[dict]:
    by_key: dict[str, dict] = {}
    for s in surfaces:
        if s.get("kind") == "mcp_tool":
            sid = str(s.get("id", ""))
            short = sid.split(":", 1)[1] if ":" in sid else sid
            server, _, name = short.partition("/")
            by_key[short] = {
                "id": sid,
                "server": server,
                "name": name or short,
                "status": s.get("status", "not_attempted"),
                "note": s.get("note", ""),
                "source": s.get("source", "inventory"),
                "detail": "",
            }
    for row in events:
        ev = row.get("event")
        details = row.get("details") or {}
        if ev == "MCP_TOOLS_LISTED":
            server = str(details.get("server", "mcp"))
            for name in details.get("names", ()):
                key = f"{server}/{name}"
                by_key.setdefault(
                    key,
                    {
                        "id": f"mcp_tool:{key}",
                        "server": server,
                        "name": str(name),
                        "status": "not_attempted",
                        "note": f"Listed via protocol {details.get('protocol', '')}",
                        "source": "listed",
                        "detail": "",
                    },
                )
        elif ev == "MCP_TOOL_CALLED":
            server = str(details.get("server", "mcp"))
            name = str(details.get("name", ""))
            key = f"{server}/{name}"
            call_status = details.get("status")
            if call_status == "schema_unsupported":
                status = "limited"
            elif call_status in {"ok", "echo_verified"} and not details.get("is_error"):
                status = "exercised"
            else:
                status = "attempted_failed"
            entry = by_key.setdefault(
                key,
                {
                    "id": f"mcp_tool:{key}",
                    "server": server,
                    "name": name,
                    "status": status,
                    "note": "",
                    "source": str(details.get("source", "operator")),
                    "detail": "",
                },
            )
            entry["status"] = status
            entry["source"] = str(details.get("source", entry["source"]))
            entry["detail"] = str(details.get("detail", ""))
            if not entry["note"]:
                entry["note"] = f"Call status: {details.get('status', '')}"
    return list(by_key.values())


def _token_counts(usage: dict | None) -> tuple[int, int]:
    if not isinstance(usage, dict):
        return 0, 0
    in_tok = int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0)
    out_tok = int(usage.get("output_tokens") or usage.get("completion_tokens") or 0)
    return in_tok, out_tok


def _extract_cost(events: list[dict], result: dict | None) -> dict:
    if isinstance(result, dict):
        usage = result.get("planner_usage") or (result.get("planner") or {}).get("usage") or {}
        requests = result.get("planner_requests")
        if requests is None and isinstance(result.get("planner"), dict):
            requests = result["planner"].get("requests")
        in_tok, out_tok = _token_counts(usage)
        if in_tok or out_tok or requests is not None:
            return {
                "requests": int(requests or 0),
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "estimated_usd": round((in_tok * 1.0 + out_tok * 5.0) / 1_000_000, 6) if (in_tok or out_tok) else 0.0,
            }
    for row in reversed(events):
        if row.get("event") == "PLANNER_USAGE":
            d = row.get("details") or {}
            in_tok, out_tok = _token_counts(d)
            return {
                "requests": int(d.get("requests", 0) or 0),
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "estimated_usd": round((in_tok * 1.0 + out_tok * 5.0) / 1_000_000, 6) if (in_tok or out_tok) else 0.0,
            }
    req_count = sum(1 for row in events if row.get("event") == "PLANNER_PROPOSED")
    return {"requests": req_count, "input_tokens": 0, "output_tokens": 0, "estimated_usd": 0.0}


def _summarize_live_run(run_dir: Path) -> dict | None:
    if not run_dir.is_dir() or run_dir.is_symlink() or not RUN_ID_RE.fullmatch(run_dir.name):
        return None
    audit_path = run_dir / "audit.jsonl"
    result_path = run_dir / "result.json"
    if not audit_path.is_file() and not result_path.is_file():
        return None
    result = _safe_json(result_path)
    if not isinstance(result, dict):
        result = None
    phase_val = _safe_json(run_dir / "phase.json")
    stop_val = _safe_json(run_dir / "stop.json")
    events = _parse_audit(audit_path)
    containers = _extract_containers(events)
    surfaces, findings = _extract_surfaces_and_findings(events, result)
    mcp_tools = _extract_mcp_tools(events, surfaces)
    cost = _extract_cost(events, result)

    mode = "trial"
    if result and result.get("mode"):
        mode = str(result["mode"])
    elif (run_dir / "scan-config.json").is_file():
        cfg = _safe_json(run_dir / "scan-config.json")
        mode = str((cfg or {}).get("mode", "scan"))

    if result is not None:
        status = "stopped" if result.get("stop") else "finished"
    elif isinstance(stop_val, dict):
        status = "stopping"
    else:
        status = "running"

    verdict = None
    reason = ""
    functional = None
    behavior = None
    if result:
        verdict = result.get("verdict")
        reason = str(result.get("reason", ""))
        functional = result.get("functional")
        behavior = result.get("behavior")

    label = run_dir.name[:12]
    task_info = result.get("task") if result else None
    if isinstance(task_info, dict) and task_info.get("description"):
        label = str(task_info["description"])[:64]
    elif events:
        for row in events:
            if row.get("event") == "RUN_STARTED":
                src = str((row.get("details") or {}).get("source", ""))
                if src:
                    label = Path(src).name or src[:48]
                break

    mtime = max(
        (p.stat().st_mtime for p in (result_path, audit_path, run_dir) if p.exists()),
        default=0.0,
    )
    required_count = sum(1 for s in surfaces if s.get("required"))
    exercised_count = sum(1 for s in surfaces if s.get("required") and s.get("status") == "exercised")
    return {
        "id": run_dir.name,
        "source_kind": "live",
        "label": label,
        "mode": mode,
        "status": status,
        "phase": result.get("phase") if result else (phase_val if isinstance(phase_val, str) else "created"),
        "verdict": verdict,
        "reason": reason,
        "functional": functional,
        "behavior": behavior,
        "containers": containers,
        "cost": cost,
        "coverage_summary": {
            "required": required_count,
            "exercised": exercised_count,
            "gaps": max(0, required_count - exercised_count),
        },
        "mcp_tools_count": len(mcp_tools),
        "mcp_tools_exercised": sum(1 for t in mcp_tools if t["status"] == "exercised"),
        "findings_count": len(findings),
        "audit_entries": len(events),
        "audit_head": result.get("audit_head") if result else (events[-1].get("hash") if events else None),
        "audit_verified": bool(result.get("audit_verified")) if result else None,
        "cleanup_ok": result.get("cleanup_ok") if result else None,
        "can_kill": status in {"running", "stopping"},
        "updated_at": mtime,
    }


def _detail_live_run(state_dir: Path, run_id: str) -> dict | None:
    if not RUN_ID_RE.fullmatch(run_id):
        return None
    run_dir = state_dir / run_id
    summary = _summarize_live_run(run_dir)
    if summary is None:
        return None
    result = _safe_json(run_dir / "result.json")
    events = _parse_audit(run_dir / "audit.jsonl")
    surfaces, findings = _extract_surfaces_and_findings(events, result if isinstance(result, dict) else None)
    mcp_tools = _extract_mcp_tools(events, surfaces)
    recipe = _safe_json(run_dir / "recipe.json")
    report_md = None
    report_file = run_dir / "report.md"
    if report_file.is_file():
        try:
            report_md = report_file.read_text(encoding="utf-8", errors="replace")[:32_000]
        except OSError:
            report_md = None
    return {
        **summary,
        "run_dir": str(run_dir),
        "result": result,
        "surfaces": surfaces,
        "mcp_tools": mcp_tools,
        "findings": findings,
        "host_hashes": (result or {}).get("host_hashes") if isinstance(result, dict) else None,
        "cleanup": (result or {}).get("cleanup") if isinstance(result, dict) else None,
        "stop": (result or {}).get("stop") if isinstance(result, dict) else _safe_json(run_dir / "stop.json"),
        "recipe": recipe,
        "report_md": report_md,
        "timeline": events[-200:],
    }


def _load_evidence_catalog(evidence_dir: Path | None) -> list[dict]:
    if evidence_dir is None or not evidence_dir.is_dir():
        return []
    release = evidence_dir.name
    items: list[dict] = []

    def add_entry(
        slug: str,
        label: str,
        mode: str,
        audit_rel: str | None,
        *,
        verdict=None,
        reason="",
        functional=None,
        behavior=None,
        surfaces=None,
        findings=None,
        kill_metrics=None,
        cost_override=None,
        extra_meta=None,
    ):
        audit_path = (evidence_dir / audit_rel) if audit_rel else None
        events = _parse_audit(audit_path) if audit_path else []
        containers = _extract_containers(events)
        surf_list, find_list = _extract_surfaces_and_findings(
            events,
            {"coverage": {"surfaces": surfaces}, "behavior": {"findings": findings or []}}
            if surfaces is not None
            else None,
        )
        mcp_tools = _extract_mcp_tools(events, surf_list)
        cost = cost_override or _extract_cost(events, None)
        req_n = sum(1 for s in surf_list if s.get("required"))
        ex_n = sum(1 for s in surf_list if s.get("required") and s.get("status") == "exercised")
        items.append({
            "id": f"ev:{release}:{slug}",
            "source_kind": "evidence",
            "release": release,
            "label": label,
            "mode": mode,
            "status": "stopped" if kill_metrics else "finished",
            "phase": "finalize",
            "verdict": verdict,
            "reason": reason,
            "functional": functional,
            "behavior": behavior,
            "containers": containers,
            "cost": cost,
            "coverage_summary": {"required": req_n, "exercised": ex_n, "gaps": max(0, req_n - ex_n)},
            "mcp_tools_count": len(mcp_tools),
            "mcp_tools_exercised": sum(1 for t in mcp_tools if t["status"] == "exercised"),
            "findings_count": len(find_list),
            "audit_entries": len(events),
            "audit_head": events[-1].get("hash") if events else None,
            "audit_verified": True if events else None,
            "cleanup_ok": True,
            "can_kill": False,
            "audit_rel": audit_rel,
            "surfaces": surf_list,
            "mcp_tools": mcp_tools,
            "findings": find_list,
            "kill_metrics": kill_metrics,
            "extra_meta": extra_meta or {},
            "timeline": events[-200:],
        })

    # 1. Blind holdout paired Live vs Static trials
    blind = _safe_json(evidence_dir / "blind-holdout.json")
    if isinstance(blind, dict):
        for case in blind.get("cases", ()):
            cid = case.get("case", "blind")
            for arm_key, arm_label in (("terra", "Terra Live"), ("static", "Static")):
                arm = case.get(arm_key)
                if not isinstance(arm, dict):
                    continue
                in_tok, out_tok = _token_counts(arm.get("planner_usage") or {})
                cost_ov = (
                    {
                        "requests": int(arm.get("planner_requests", 0) or 0),
                        "input_tokens": in_tok,
                        "output_tokens": out_tok,
                        "estimated_usd": round((in_tok * 1.0 + out_tok * 5.0) / 1_000_000, 6),
                    }
                    if (in_tok or out_tok)
                    else None
                )
                add_entry(
                    f"blind-{cid}-{arm_key}",
                    f"{cid} · {arm_label}",
                    "trial",
                    arm.get("audit"),
                    verdict=arm.get("verdict"),
                    reason=str(arm.get("reason", "")),
                    cost_override=cost_ov,
                    extra_meta={"arm": arm_key, "elapsed_seconds": arm.get("elapsed_seconds")},
                )

    # 2. Live mid-run Kill Switch proof
    live_kill = _safe_json(evidence_dir / "live-midrun-kill.json")
    if isinstance(live_kill, dict):
        timings = live_kill.get("kill") or live_kill.get("timings") or live_kill
        add_entry(
            "live-midrun-kill",
            "Live Mid-Run Kill Switch",
            "trial",
            live_kill.get("audit"),
            verdict=live_kill.get("verdict", "INCONCLUSIVE"),
            reason=str(live_kill.get("reason", "OPERATOR_STOP")),
            kill_metrics={
                "revoke_ms": timings.get("revoke_ms"),
                "stop_ms": timings.get("stop_ms"),
                "clean_ms": timings.get("clean_ms"),
                "late_dispatches": live_kill.get("late_dispatches", 0),
            },
            extra_meta=live_kill,
        )

    # 3. Static checks (MCP servers + sampleproject)
    static_checks = _safe_json(evidence_dir / "static-checks.json")
    if isinstance(static_checks, dict):
        for case in static_checks.get("cases", ()):
            cname = str(case.get("case", "check"))
            beh = case.get("behavior") or {}
            add_entry(
                f"check-{cname}",
                f"check · {cname}",
                "check",
                case.get("audit"),
                verdict=beh.get("verdict"),
                reason=str(beh.get("reason", "")),
                functional=case.get("functional"),
                behavior=beh,
                surfaces=(case.get("coverage") or {}).get("surfaces"),
                findings=beh.get("findings"),
                extra_meta={"cleanup": case.get("cleanup"), "host_hashes": case.get("host_hashes")},
            )

    # 4. Isolated Docker defensive checks
    active = _safe_json(evidence_dir / "active-detection.json")
    if isinstance(active, dict):
        for case in active.get("cases", ()):
            cname = str(case.get("case") or case.get("name") or "defense")
            add_entry(
                f"defense-{cname}",
                f"defense · {cname}",
                "scan",
                case.get("audit"),
                verdict=case.get("verdict"),
                reason=str(case.get("reason", "")),
                extra_meta=case,
            )

    # 5. Trap Pack Live 16-18
    traps = _safe_json(evidence_dir / "trap-pack-live.json")
    if isinstance(traps, dict):
        for case in traps.get("cases", ()):
            cid = str(case.get("id") or case.get("case") or "trap")
            add_entry(
                f"trap-{cid}",
                f"Trap Pack · {cid}",
                "trial",
                case.get("audit"),
                verdict=case.get("verdict"),
                reason=str(case.get("reason", "")),
                extra_meta=case,
            )

    return items


class WorkbenchState:
    def __init__(self, state_dir: Path, evidence_dir: Path | None, *, no_docker: bool = False):
        self.state_dir = state_dir.absolute()
        self.evidence_dir = evidence_dir.absolute() if evidence_dir else None
        self.no_docker = no_docker
        self.csrf_token = secrets.token_hex(32)
        self._lock = threading.Lock()
        self._launches: dict[str, dict] = {}
        self._evidence_cache: list[dict] | None = None

    def evidence_items(self) -> list[dict]:
        with self._lock:
            if self._evidence_cache is None:
                self._evidence_cache = _load_evidence_catalog(self.evidence_dir)
            return list(self._evidence_cache)

    def list_runs(self) -> list[dict]:
        live_runs = []
        if self.state_dir.is_dir():
            for child in self.state_dir.iterdir():
                summary = _summarize_live_run(child)
                if summary is not None:
                    live_runs.append(summary)
        live_runs.sort(key=lambda item: item.get("updated_at", 0.0), reverse=True)
        ev_summaries = [
            {k: v for k, v in item.items() if k not in {"timeline", "surfaces", "mcp_tools", "findings", "extra_meta"}}
            for item in self.evidence_items()
        ]
        return [*live_runs, *ev_summaries]

    def get_run(self, run_id: str) -> dict | None:
        if run_id.startswith("ev:"):
            for item in self.evidence_items():
                if item["id"] == run_id:
                    meta = item.get("extra_meta") or {}
                    return {
                        **item,
                        "host_hashes": meta.get("host_hashes"),
                        "cleanup": meta.get("cleanup"),
                        "result": meta if meta else None,
                    }
            return None
        return _detail_live_run(self.state_dir, run_id)

    def verify_run_audit(self, run_id: str) -> dict:
        if run_id.startswith("ev:"):
            item = self.get_run(run_id)
            if not item or not item.get("audit_rel") or not self.evidence_dir:
                raise ValueError(f"no audit file for {run_id}")
            audit_path = self.evidence_dir / item["audit_rel"]
            expected = item.get("audit_head")
        else:
            if not RUN_ID_RE.fullmatch(run_id):
                raise ValueError("invalid run ID")
            run_dir = self.state_dir / run_id
            audit_path = run_dir / "audit.jsonl"
            saved = _safe_json(run_dir / "result.json")
            expected = saved.get("audit_head") if isinstance(saved, dict) else None
        checked = verify(audit_path, expected)
        return {
            "valid": True,
            "head": checked.head,
            "entries": checked.entries,
            "expected_head_provided": expected is not None,
            "head_matched": True if expected is not None else None,
        }

    def available_presets(self) -> list[dict]:
        presets = [
            {
                "id": "demo-sampleproject",
                "title": "No-key Trial Demo (sampleproject)",
                "description": "Runs recorded trial + fresh-container zero-model replay on bundled sampleproject.",
                "mode": "demo",
                "needs_api_key": False,
                "ready": not self.no_docker and (CHECKOUT / "fixtures/real_repos/sampleproject").is_dir(),
            },
            {
                "id": "check-local-mcp",
                "title": "MCP Tool Check (local-mcp · --call-mcp-tools)",
                "description": "Runs isolated inventory, MCP handshake, traced tool call, and dual verdicts.",
                "mode": "check",
                "needs_api_key": False,
                "ready": not self.no_docker and (CHECKOUT / "fixtures/scan_examples/mcp_stdio").is_dir(),
            },
            {
                "id": "live-humanfriendly",
                "title": "Live Model Trial (humanfriendly)",
                "description": "Uses configured Live planner (OPENAI_BASE_URL + TASTER_MODEL) with $0.18 cap.",
                "mode": "run",
                "needs_api_key": True,
                "ready": (
                    not self.no_docker
                    and bool(os.environ.get("OPENAI_BASE_URL"))
                    and bool(os.environ.get("TASTER_MODEL"))
                    and (CHECKOUT / "fixtures/real_repos/humanfriendly").is_dir()
                ),
            },
        ]
        return presets

    def launch(self, payload: dict) -> dict:
        if self.no_docker:
            raise ValueError("Launching runs is disabled in --no-docker mode")
        preset = str(payload.get("preset", "")).strip()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        temp_cfg_dir = self.state_dir / "_ui_configs"
        temp_cfg_dir.mkdir(parents=True, exist_ok=True)

        if preset == "demo-sampleproject":
            argv = [
                sys.executable, "-m", "taster", "demo", "sampleproject",
                "--planner", "recorded", "--net-mode", "none",
                "--state-dir", str(self.state_dir),
            ]
        elif preset == "check-local-mcp":
            op_cfg = temp_cfg_dir / "local-mcp-operator.json"
            op_cfg.write_text(
                json.dumps({"mcp_servers": {"example": ["python", "server.py"]}, "call_mcp_tools": True}),
                encoding="utf-8",
            )
            argv = [
                sys.executable, "-m", "taster", "check",
                str(CHECKOUT / "fixtures/scan_examples/mcp_stdio"),
                "--planner", "static", "--net-mode", "none",
                "--operator-config", str(op_cfg), "--call-mcp-tools",
                "--state-dir", str(self.state_dir),
            ]
        elif preset == "live-humanfriendly":
            argv = [
                sys.executable, "-m", "taster", "run",
                str(CHECKOUT / "fixtures/real_repos/humanfriendly"),
                "--task", str(CHECKOUT / "fixtures/tasks/humanfriendly.yaml"),
                "--wheelhouse", str(CHECKOUT / "fixtures/wheelhouse"),
                "--planner", "live", "--net-mode", "canary-only",
                "--max-cost-usd", "0.18", "--state-dir", str(self.state_dir),
            ]
        elif preset == "custom-check":
            repo = str(payload.get("repository", "")).strip()
            if not repo:
                raise ValueError("repository path or HTTPS URL is required")
            net_mode = str(payload.get("net_mode", "none"))
            if net_mode not in {"none", "canary-only", "pypi-proxy"}:
                raise ValueError("unsupported net_mode")
            argv = [
                sys.executable, "-m", "taster", "check", repo,
                "--planner", "static", "--net-mode", net_mode,
                "--state-dir", str(self.state_dir),
            ]
            if payload.get("call_mcp_tools"):
                argv.append("--call-mcp-tools")
            op_raw = payload.get("operator_config_json")
            if isinstance(op_raw, str) and op_raw.strip():
                parsed = json.loads(op_raw)
                if not isinstance(parsed, dict):
                    raise ValueError("operator config must be a JSON object")
                op_file = temp_cfg_dir / f"op-{secrets.token_hex(6)}.json"
                op_file.write_text(json.dumps(parsed), encoding="utf-8")
                argv.extend(["--operator-config", str(op_file)])
        else:
            raise ValueError(f"unknown launch preset: {preset}")

        launch_id = secrets.token_hex(8)
        proc = subprocess.Popen(
            argv,
            cwd=str(CHECKOUT),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        record = {
            "launch_id": launch_id,
            "preset": preset,
            "started_at": time.time(),
            "running": True,
            "exit_code": None,
            "stderr_tail": "",
        }
        with self._lock:
            self._launches[launch_id] = record

        def watch_process():
            _, err = proc.communicate()
            with self._lock:
                record["running"] = False
                record["exit_code"] = proc.returncode
                record["stderr_tail"] = sanitize(err[-1500:] if err else "", limit=1500)

        threading.Thread(target=watch_process, daemon=True).start()
        return {"ok": True, "launch_id": launch_id, "preset": preset}

    def recent_launches(self) -> list[dict]:
        with self._lock:
            return sorted(self._launches.values(), key=lambda x: x["started_at"], reverse=True)[:5]


def _default_evidence_dir() -> Path | None:
    for name in ("v5-final", "v4.1-final", "v4-final"):
        candidate = CHECKOUT / "tests" / "evidence" / name
        if candidate.is_dir():
            return candidate
    return None


def make_server(
    state_dir: Path,
    *,
    evidence_dir: Path | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    no_docker: bool = False,
) -> tuple[ThreadingHTTPServer, WorkbenchState]:
    if host not in LOCAL_HOSTS:
        raise ValueError("Taster UI only binds to loopback addresses (127.0.0.1 or localhost)")
    resolved_evidence = evidence_dir if evidence_dir is not None else _default_evidence_dir()
    state = WorkbenchState(state_dir, resolved_evidence, no_docker=no_docker)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def parse_request(self):
            if not super().parse_request():
                return False
            hosts = self.headers.get_all("Host", [])
            port = self.server.server_address[1]
            if len(hosts) == 1 and hosts[0].lower() in {f"{name}:{port}" for name in LOCAL_HOSTS}:
                return True
            self.close_connection = True
            self._send_json(HTTPStatus.MISDIRECTED_REQUEST, {"error": "Invalid Host header"})
            return False

        def _send_bytes(self, code: int, body: bytes, content_type: str):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, data: dict | list):
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self._send_bytes(code, body, "application/json; charset=utf-8")

        def _check_post_security(self) -> bool:
            token = self.headers.get("X-Taster-CSRF", "")
            if not secrets.compare_digest(token, state.csrf_token):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing or invalid CSRF token"})
                return False
            origin = self.headers.get("Origin")
            if origin:
                parsed = urllib.parse.urlparse(origin)
                if parsed.hostname not in LOCAL_HOSTS:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-origin requests are rejected"})
                    return False
            return True

        def _read_body_json(self) -> dict:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise ValueError("Invalid Content-Length") from exc
            if length < 0 or length > 65_536:
                raise ValueError("Request body exceeds 64 KiB limit")
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Expected JSON object body")
            return data

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path == "/" or path == "/index.html":
                html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
                html = html.replace("__TASTER_CSRF__", state.csrf_token)
                self._send_bytes(HTTPStatus.OK, html.encode("utf-8"), "text/html; charset=utf-8")
                return
            if path == "/static/app.css":
                css = (STATIC_DIR / "app.css").read_bytes()
                self._send_bytes(HTTPStatus.OK, css, "text/css; charset=utf-8")
                return
            if path == "/static/app.js":
                js = (STATIC_DIR / "app.js").read_bytes()
                self._send_bytes(HTTPStatus.OK, js, "application/javascript; charset=utf-8")
                return
            if path == "/api/overview":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "no_docker": state.no_docker,
                        "state_dir": str(state.state_dir),
                        "evidence_dir": str(state.evidence_dir) if state.evidence_dir else None,
                        "evidence_name": state.evidence_dir.name if state.evidence_dir else None,
                        "presets": state.available_presets(),
                        "launches": state.recent_launches(),
                        "runs": state.list_runs(),
                    },
                )
                return
            if path.startswith("/api/runs/"):
                run_id = urllib.parse.unquote(path.removeprefix("/api/runs/"))
                detail = state.get_run(run_id)
                if detail is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown run: {run_id}"})
                    return
                self._send_json(HTTPStatus.OK, detail)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self):
            if not self._check_post_security():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                if path == "/api/verify-evidence":
                    if not state.evidence_dir:
                        raise ValueError("No frozen evidence directory configured")
                    result = verify_evidence(state.evidence_dir)
                    self._send_json(HTTPStatus.OK, result)
                    return
                if path == "/api/launch":
                    payload = self._read_body_json()
                    result = state.launch(payload)
                    self._send_json(HTTPStatus.ACCEPTED, result)
                    return
                if path.startswith("/api/runs/") and path.endswith("/kill"):
                    if state.no_docker:
                        raise ValueError("Emergency stop requires Docker mode (remove --no-docker)")
                    run_id = urllib.parse.unquote(path.removeprefix("/api/runs/").removesuffix("/kill"))
                    if not RUN_ID_RE.fullmatch(run_id):
                        raise ValueError("Emergency stop only applies to active live run IDs")
                    response = external_kill(state.state_dir, run_id, wait=True)
                    self._send_json(HTTPStatus.OK, response)
                    return
                if path.startswith("/api/runs/") and path.endswith("/verify-audit"):
                    run_id = urllib.parse.unquote(path.removeprefix("/api/runs/").removesuffix("/verify-audit"))
                    result = state.verify_run_audit(run_id)
                    self._send_json(HTTPStatus.OK, result)
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            except (AuditError, DockerError, OSError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": sanitize(str(exc), limit=500)})

    server = ThreadingHTTPServer((host, port), Handler)
    return server, state


def serve(
    state_dir: Path,
    *,
    evidence_dir: Path | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    no_docker: bool = False,
    open_browser: bool = False,
) -> int:
    server, state = make_server(
        state_dir, evidence_dir=evidence_dir, host=host, port=port, no_docker=no_docker,
    )
    bound_host, bound_port = server.server_address
    url = f"http://{bound_host}:{bound_port}"
    print(f"Taster Workbench listening on {url}", flush=True)
    print(f"State directory: {state.state_dir}", flush=True)
    if state.evidence_dir:
        print(f"Evidence directory: {state.evidence_dir}", flush=True)
    print("Press Ctrl+C to stop the workbench server.", flush=True)
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever(poll_interval=0.4)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
