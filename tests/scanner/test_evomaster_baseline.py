"""Light unit tests for scripts/evomaster_baseline.py (parsing and mapping only; no EvoMaster run)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "evomaster_baseline.py"
spec = importlib.util.spec_from_file_location("evomaster_baseline", SCRIPT)
eb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(eb)

REPORT = {
    "executionTimeInSeconds": 36,
    "totalTests": 61,
    "problemDetails": {"rest": {"evaluatedHttpCalls": 1240}},
    "faults": {"foundFaults": [
        {"operationId": "GET:/notes/{note_id}", "faultCategories": [{"code": 203}]},
        {"operationId": "GET:/admin/users", "faultCategories": [{"code": 307}, {"code": 203}]},
        {"operationId": "POST:/auth/login", "faultCategories": [{"code": 109}, {"code": 305}]},
        {"operationId": "GET:/admin/users", "faultCategories": [{"code": 306}]},
    ]},
}


def test_parse_report_merges_codes_per_operation():
    rec = eb.parse_report(REPORT)
    assert rec["requests"] == 1240 and rec["tests"] == 61
    assert rec["faults"]["GET /admin/users"] == [203, 306, 307]
    assert rec["faults"]["POST /auth/login"] == [109, 305]


def test_parse_report_empty():
    assert eb.parse_report({})["faults"] == {}


def test_normalize_op():
    assert eb.normalize_op("DELETE:/notes/{note_id}") == "DELETE /notes/{note_id}"


def test_only_access_control_codes_count():
    faults = eb.parse_report(REPORT)["faults"]
    assert eb.flagged(faults, eb.STRICT_CODES) == {"GET /admin/users": [306, 307]}
    assert "POST /auth/login" in eb.flagged(faults, eb.ACCESS_CODES)
    assert "GET /notes/{note_id}" not in eb.flagged(faults, eb.ACCESS_CODES)  # 203 is a schema oracle


def test_score_version_differential_and_truth_op():
    faults = {"GET /admin/users": [307], "POST /notes": [306]}
    v0 = {"POST /notes": [306]}
    s = eb.score_version(faults, {"GET /admin/users"}, v0)
    assert s["strict"] and s["diff_strict"] and s["diff_ops"] == ["GET /admin/users"]
    assert s["strict_on_truth_op"] and s["diff_on_truth_op"]
    clean = eb.score_version({"POST /notes": [306]}, {"GET /admin/users"}, v0)
    assert clean["strict"] and not clean["diff_strict"] and not clean["strict_on_truth_op"]


def test_score_version_no_faults():
    s = eb.score_version({"GET /x": [203, 500]}, {"GET /x"}, None)
    assert not s["strict"] and not s["broad"]


def test_yaml_auth_has_every_identity():
    y = eb._yaml_auth({"alice": ("Authorization", "Bearer a"), "bob": ("Authorization", "Bearer b")})
    assert y.count("fixedHeaders") == 2 and "name: alice" in y and 'value: "Bearer b"' in y


def test_assemble_and_render():
    corpus = [
        {"id": "a1-v0", "app": "a1", "version": "v0", "subset": "v0", "vulnerable": False, "truth_ops": [],
         "cadvapt_detected": False, "cadvapt_seconds": 5.0, "cadvapt_requests": 100, "operator": None},
        {"id": "a1-m", "app": "a1", "version": "m", "subset": "mutant_vulnerable", "vulnerable": True,
         "truth_ops": ["GET /admin/users"], "cadvapt_detected": True, "cadvapt_seconds": 5.0, "cadvapt_requests": 117,
         "operator": "RM_GUARD"},
    ]
    runs = {"a1-v0": {"faults": {"POST /notes": [306]}, "requests": 900, "em_wall_seconds": 80.0},
            "a1-m": {"faults": {"POST /notes": [306], "GET /admin/users": [307]}, "requests": 950, "em_wall_seconds": 81.0}}
    res = eb.assemble(corpus, runs, 60)
    g = res["groups"]
    assert g["v0"]["strict"] == 1 and g["v0"]["diff_strict"] == 0
    assert g["mutant_vulnerable"]["diff_strict"] == 1 and g["mutant_vulnerable"]["diff_on_truth_op"] == 1
    md = eb.render_md(res)
    assert "60 s per version" in md and "Authorization mutants" in md
