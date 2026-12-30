"""Tests for the mass-assignment extension probe (authz/ext/massassign.py, rule R7).

Unit tests cover the rule/CWE map, benign registration and AST fault generation.
The ``@pytest.mark.slow`` integration tests scan the real apps in a subprocess:
v0 of a1-a4 produces no R7 finding, every injected vulnerable mutant is detected
(and attributed to the mutated operation where that is unambiguous), and the
benign controls (extra fields read and ignored, or echoed without being stored)
are never flagged.
"""

from __future__ import annotations

import ast
import shutil
from pathlib import Path

import pytest

from authz.cli import scan_subprocess
from authz.ext import massassign
from authz.mutate import all_mutants, apply_mutant, benign_all

ROOT = Path(__file__).resolve().parents[2]
APPS = {"a1": "a1-notes-api", "a2": "a2-tasks-api", "a3": "a3-docs-api", "a4": "a4-heldout-api"}
VULN = {"MASS_OWNER", "MASS_ANY"}


def _mutants(target: str, ops: set[str]) -> list[str]:
    return [m.id for m in massassign.mutants(ROOT / "apps" / APPS[target]) if m.operator in ops]


# -------------------------------------------------------------- unit: contract
def test_rules_declare_r7_with_cwe_915_and_api3():
    assert set(massassign.RULES) == {"R7"}
    cwe, owasp, _desc = massassign.RULES["R7"]
    assert cwe == "CWE-915" and owasp == "API3:2023"


def test_benign_operators_registered_globally():
    assert massassign.BENIGN == {"IGNORE_EXTRA", "ECHO_EXTRA"}
    assert massassign.BENIGN <= benign_all()


def test_severity_mapping():
    assert massassign.severity_of("role") == "critical"
    assert massassign.severity_of("is_admin") == "critical"
    assert massassign.severity_of("owner_id") == "high"
    assert massassign.severity_of("id") == "medium"


# ------------------------------------------------------------- unit: operators
@pytest.mark.parametrize("target", list(APPS))
def test_all_four_operators_generated_for_every_app(target):
    ms = massassign.mutants(ROOT / "apps" / APPS[target])
    assert {m.operator for m in ms} == VULN | massassign.BENIGN
    for m in ms:
        assert m.id == f"{m.file}:{m.line}:{m.operator}"
        assert "request" in m.replacement and "request" not in m.original.split("->")[0].replace("request_", "")
    # every site yields the same four operators (benign controls are paired with the faults)
    sites = {(m.file, m.line) for m in ms}
    assert len(ms) == 4 * len(sites) and len(sites) >= 2


def test_mutants_are_registered_in_the_global_corpus():
    ids = {m.id for m in all_mutants(ROOT / "apps" / APPS["a1"])}
    assert set(_mutants("a1", VULN | massassign.BENIGN)) <= ids


@pytest.mark.parametrize("op", sorted(VULN | massassign.BENIGN))
def test_operators_apply_cleanly_and_parse(tmp_path, op):
    src = ROOT / "apps" / APPS["a1"]
    dest = tmp_path / op
    shutil.copytree(src, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db"))
    mid = next(m.id for m in massassign.mutants(dest) if m.operator == op)
    apply_mutant(dest, mid)
    text = (dest / "app" / "main.py").read_text(encoding="utf-8")
    ast.parse(text)  # still valid Python
    assert "request:" in text and "_body" in text


def test_v0_sources_have_no_request_body_access():
    # the corpus fault must come from the injection, not from the app itself
    for app in APPS.values():
        for path in (ROOT / "apps" / app / "app").rglob("*.py"):
            assert "_body" not in path.read_text(encoding="utf-8")


# ------------------------------------------------------------- slow integration
def _r7(target: str, mutant: str | None = None):
    r = scan_subprocess(f"configs/targets/{target}.yaml", mutant=mutant)
    assert "error" not in r, r.get("error")
    ext = r["extensions"]["massassign"]
    assert ext["error"] is None, ext["error"]
    merged = [f for f in r["findings"] if f["rule"] == "R7"]
    assert {f["op"] for f in ext["findings"]} == {f["op"] for f in merged}   # reported by the oracle layer
    return ext["findings"], merged, ext["stats"]


@pytest.mark.slow
@pytest.mark.parametrize("target", list(APPS))
def test_v0_has_no_mass_assignment_findings(target):
    findings, merged, stats = _r7(target)
    assert merged == []
    assert findings == []
    assert stats["ops_tested"] > 0                      # the probe really exercised write operations
    assert stats["fields_sent"] > 0
    assert stats["confirmed"] == 0
    assert stats["requests"] < 200


@pytest.mark.slow
@pytest.mark.parametrize("target,mid", [(t, m) for t in APPS for m in _mutants(t, VULN)])
def test_every_vulnerable_mutant_is_detected(target, mid):
    findings, merged, stats = _r7(target, mid)
    assert findings and merged, f"{mid} not detected; stats={stats}"
    assert stats["confirmed"] == len(findings)
    assert all(f["cwe"] == "CWE-915" and f["owasp"] == "API3:2023" for f in findings)
    if mid.endswith("MASS_OWNER"):
        assert {f["title"].split("`")[1] for f in findings} == {"owner_id"}
        assert all(f["severity"] == "high" and f["owner"] != "-" for f in findings)


@pytest.mark.slow
def test_a1_update_site_is_attributed_to_the_put_operation():
    mid = next(m.id for m in massassign.mutants(ROOT / "apps" / APPS["a1"])
               if m.operator == "MASS_OWNER" and "update_note" in m.description)
    _ext, merged, _stats = _r7("a1", mid)
    assert [f["op"] for f in merged] == ["PUT /notes/{note_id}"]


@pytest.mark.slow
@pytest.mark.parametrize("target,mid", [(t, m) for t in APPS for m in _mutants(t, massassign.BENIGN)])
def test_benign_controls_are_not_flagged(target, mid):
    findings, merged, stats = _r7(target, mid)
    assert findings == [] and merged == []
    assert stats["confirmed"] == 0
    if mid.endswith("ECHO_EXTRA"):
        # accepted and echoed in the write response, yet not stored: seen, never reported
        assert stats["echoed_not_stored"] > 0
