import json

from pipeline.authz_matrix import _klass
from pipeline.vapt_report import build_report, collect_findings, render


def _v(cells, static=None):
    return {"cells": {k: {"status": s, "class": _klass(s)} for k, s in cells.items()}, "static": static or {}}


PARENT = _v({"low|GET /n/{id}|1": 403, "low|GET /n/{id}|2": 403, "anon|POST /n|": 401, "low|GET /admin|": 403},
            {"mass-assign|POST /n": False, "cache|GET /n": False})


def test_no_findings_when_identical():
    assert collect_findings(PARENT, [("c", PARENT)]) == []


def test_idor_grouped_and_high():
    child = _v({"low|GET /n/{id}|1": 200, "low|GET /n/{id}|2": 200, "anon|POST /n|": 401, "low|GET /admin|": 403})
    f = collect_findings(PARENT, [("c", child)])
    assert len(f) == 1 and f[0]["severity"] == "High" and f[0]["class"] == "bola"
    assert len(f[0]["evidence"]) == 2 and "403 -> 200" in f[0]["evidence"][0]
    assert "CWE-639" in f[0]["cwe"]


def test_anon_write_critical_and_failopen_medium():
    child = _v({"anon|POST /n|": 201, "low|GET /admin|": 500})
    sev = {x["class"]: x["severity"] for x in collect_findings(PARENT, [("c", child)])}
    assert sev == {"authn": "Critical", "failopen": "Medium"}


def test_static_regressions():
    child = _v({}, {"mass-assign|POST /n": True, "cache|GET /n": True})
    sev = {x["class"]: x["severity"] for x in collect_findings(PARENT, [("c", child)])}
    assert sev == {"mass-assign": "High", "cache": "Medium"}


def test_static_already_violating_in_parent_not_reported():
    p = _v({}, {"cache|GET /n": True})
    assert collect_findings(p, [("c", p)]) == []


def test_optional_static_audit_entries():
    audit = [{"rule": "r1", "severity_hint": "high", "file": "a.py", "line": 3, "route": "GET /x", "message": "m",
              "cwe": "CWE-285", "owasp_api": "API5:2023"}]
    f = collect_findings(PARENT, [("c", PARENT)], audit)
    assert len(f) == 1 and f[0]["severity"] == "High" and f[0]["source"] == "static audit"


def test_render_has_sections_and_counts(tmp_path):
    child = _v({"low|GET /n/{id}|1": 200}, {"cache|GET /n": True})
    (tmp_path / "p.json").write_text(json.dumps(PARENT))
    (tmp_path / "c.json").write_text(json.dumps(child))
    md = build_report(tmp_path / "p.json", [tmp_path / "c.json"], static_path=tmp_path / "missing.json", app="a1",
                      out=tmp_path / "r.md", date="2026-01-01")
    assert (tmp_path / "r.md").read_text(encoding="utf-8") == md
    for h in ("Executive summary", "Scope and methodology", "Limitations", "Appendix A"):
        assert h in md
    assert "| High | 1 |" in md and "| Medium | 1 |" in md and "| Critical | 0 |" in md
    assert "not CVSS" in md and "Semgrep" in md and "F-001" in md


def test_empty_report_states_no_assurance():
    md = render([], app="a1", parent_name="p", child_names=["c"])
    assert "not a statement that the application is secure" in md
