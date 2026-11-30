"""Tests for Taster's local loopback Web Workbench server and API."""

import http.client
import json
import re
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from taster.kill_switch import RunControl
from taster.web.server import make_server


def _req(url, *, method="GET", headers=None, body=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if data is not None:
        hdrs.setdefault("Content-Type", "application/json")
    request = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=5) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, err.headers.get("Content-Type", ""), err.read().decode("utf-8")


@pytest.fixture
def workbench_server(tmp_path):
    state_dir = tmp_path / "runs"
    state_dir.mkdir()
    evidence_dir = Path(__file__).resolve().parents[1] / "tests" / "evidence" / "v5-final"
    server, state = make_server(
        state_dir,
        evidence_dir=evidence_dir if evidence_dir.is_dir() else None,
        host="127.0.0.1",
        port=0,
        no_docker=True,
    )
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    host, port = server.server_address
    yield f"http://{host}:{port}", state, state_dir
    server.shutdown()
    server.server_close()


def test_web_ui_rejects_non_loopback_host(tmp_path):
    with pytest.raises(ValueError, match="loopback"):
        make_server(tmp_path, host="0.0.0.0", port=0, no_docker=True)


def test_web_ui_serves_html_assets_and_overview(workbench_server):
    base, state, _ = workbench_server
    code, ctype, html = _req(f"{base}/")
    assert code == 200 and "text/html" in ctype
    assert state.csrf_token in html
    assert "__TASTER_CSRF__" not in html

    css_code, css_type, css = _req(f"{base}/static/app.css")
    assert css_code == 200 and "text/css" in css_type and "--signal-kill" in css

    js_code, js_type, js = _req(f"{base}/static/app.js")
    assert js_code == 200 and "javascript" in js_type and "X-Taster-CSRF" in js
    assert all(label in js for label in ("NO POISON FOUND", "POISON FOUND", "SUSPICIOUS", "NOT FULLY TASTED"))
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    for text in (js, readme):
        assert re.search(r"\b(?:SAFE|CLEAN|CLEAR|PASSED)\b", text) is None

    ov_code, _, ov_raw = _req(f"{base}/api/overview")
    assert ov_code == 200
    overview = json.loads(ov_raw)
    assert overview["no_docker"] is True
    assert len(overview["runs"]) >= 1
    first_id = overview["runs"][0]["id"]

    det_code, _, det_raw = _req(f"{base}/api/runs/{first_id}")
    assert det_code == 200
    detail = json.loads(det_raw)
    assert detail["id"] == first_id
    assert isinstance(detail["timeline"], list)


def test_web_ui_checks_request_host_before_routes_or_csrf(workbench_server):
    base, state, _ = workbench_server
    port = int(base.rsplit(":", 1)[1])
    assert _req(f"{base}/api/overview", headers={"Host": f"localhost:{port}"})[0] == 200
    overview = json.loads(_req(f"{base}/api/overview")[2])
    run_id = overview["runs"][0]["id"]
    bad_host = {"Host": f"evil.example:{port}"}
    rejected = {"error": "Invalid Host header"}

    for path in ("/", "/api/overview", f"/api/runs/{run_id}"):
        code, _, raw = _req(f"{base}{path}", headers=bad_host)
        assert code == 421 and json.loads(raw) == rejected

    code, _, raw = _req(
        f"{base}/api/verify-evidence", method="POST", body={},
        headers={**bad_host, "X-Taster-CSRF": state.csrf_token, "Origin": base},
    )
    assert code == 421 and json.loads(raw) == rejected

    for hosts in ([], [f"127.0.0.1:{port}", f"localhost:{port}"], ["localhost:1"]):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.putrequest("GET", "/", skip_host=True)
            for host in hosts:
                conn.putheader("Host", host)
            conn.endheaders()
            with conn.getresponse() as response:
                assert response.status == 421 and json.load(response) == rejected
        finally:
            conn.close()


def test_web_ui_enforces_csrf_and_verifies_frozen_evidence(workbench_server):
    base, state, _ = workbench_server
    code_no_csrf, _, _ = _req(f"{base}/api/verify-evidence", method="POST", body={})
    assert code_no_csrf == 403

    code_cross_origin, _, _ = _req(
        f"{base}/api/verify-evidence",
        method="POST",
        headers={"X-Taster-CSRF": state.csrf_token, "Origin": "https://evil.invalid"},
        body={},
    )
    assert code_cross_origin == 403

    code_ok, _, raw = _req(
        f"{base}/api/verify-evidence",
        method="POST",
        headers={"X-Taster-CSRF": state.csrf_token},
        body={},
    )
    assert code_ok == 200
    verified = json.loads(raw)
    assert verified["files_hashed"] >= 1
    assert verified["audit_chains"] >= 1


def test_web_ui_surfaces_live_run_and_verifies_audit_chain(workbench_server):
    base, state, state_dir = workbench_server
    control = RunControl.create(state_dir, scan=True, mode="check", keep_staging=False)
    control.emit(
        "SURFACE_PLAN",
        surfaces=[
            {"id": "inventory", "kind": "inventory", "required": True, "source": "inventory", "status": "exercised", "note": ""},
            {"id": "mcp_tool:demo/echo", "kind": "mcp_tool", "required": True, "source": "inventory", "status": "exercised", "note": "ok"},
        ],
    )
    control.emit("MCP_TOOL_CALLED", server="demo", name="echo", source="schema_sample", status="ok", is_error=False, detail="hi")
    control.emit(
        "MCP_TOOL_CALLED", server="demo", name="notify", source="schema_sample",
        status="schema_unsupported", is_error=True,
        detail="Taster does not synthesize network destinations; supply mcp_tool_calls",
    )

    det_code, _, det_raw = _req(f"{base}/api/runs/{control.run_id}")
    assert det_code == 200
    detail = json.loads(det_raw)
    assert detail["status"] == "running"
    assert detail["can_kill"] is True
    assert {tool["name"]: tool["status"] for tool in detail["mcp_tools"]} == {
        "echo": "exercised", "notify": "limited",
    }

    v_code, _, v_raw = _req(
        f"{base}/api/runs/{control.run_id}/verify-audit",
        method="POST",
        headers={"X-Taster-CSRF": state.csrf_token},
        body={},
    )
    assert v_code == 200
    checked = json.loads(v_raw)
    assert checked["valid"] is True and checked["entries"] >= 2

    kill_code, _, kill_raw = _req(
        f"{base}/api/runs/{control.run_id}/kill",
        method="POST",
        headers={"X-Taster-CSRF": state.csrf_token},
        body={},
    )
    assert kill_code == 400 and "no-docker" in kill_raw
