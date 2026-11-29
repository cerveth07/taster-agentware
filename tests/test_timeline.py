from taster.cli import main
from taster.kill_switch import RunControl, write_json


def complete_run(root):
    control = RunControl.create(root)
    control.emit("PHASE_ENTERED", phase="install")
    control.emit("ACTION_DISPATCHED", kind="run_command", action={"argv": ["example"]})
    control.emit("ACTION_RESULT", status="exit 0", stdout="Result")
    head = control.emit("RUN_FINISHED", verdict="RUNS@L3")
    write_json(control.result_file, {"audit_head": head, "audit_verified": True})
    return control


def test_report_renders_verified_events_in_order(tmp_path, capsys):
    run = complete_run(tmp_path)
    assert main(["--no-docker", "report", run.run_id, "--state-dir", str(tmp_path)]) == 0
    report = capsys.readouterr().out
    assert report.index("PHASE_ENTERED") < report.index("ACTION_DISPATCHED")
    assert report.index("ACTION_DISPATCHED") < report.index("ACTION_RESULT")
    assert "stdout=Result" in report
    assert "Verified 5 audit records" in report


def test_report_rejects_tampering_before_display(tmp_path, capsys):
    run = complete_run(tmp_path)
    data = run.audit.path.read_bytes().replace(b'"stdout":"Result"', b'"stdout":"Forged"')
    run.audit.path.write_bytes(data)
    assert main(["report", run.run_id, "--state-dir", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "Invalid audit record" in captured.err
