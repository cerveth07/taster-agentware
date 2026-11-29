import json

from taster.observation_bench import run_matrix


def test_bench_checks_declared_expectations_without_a_repository(tmp_path):
    manifest = tmp_path / "synthetic-records.json"
    manifest.write_text(json.dumps({
        "controller_commit": "test-controller",
        "cases": [
            {"id": "ordinary-input", "verdict": "INCONCLUSIVE", "codes": ["STATIC_RECORD_ONLY"]},
            {"id": "ordinary-input", "verdict": "UNSAFE", "codes": []},
        ],
    }), encoding="utf-8")
    result = run_matrix(manifest)
    assert result["matched"] == 1
    assert result["method"] == "read-only synthetic observation replay"
