"""Tests for the access-control matrix scanner.

Unit tests cover OpenAPI modelling and request synthesis; integration tests
scan real app versions in a subprocess (each version imports its own `app`).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from authz.cli import scan_subprocess
from authz.mutate import BENIGN, find_mutants
from authz.oracles import curl, diff
from authz.patches import sanitize
from authz.spec import ApiModel, Synth, _from_pattern

ROOT = Path(__file__).resolve().parents[2]
A1 = "configs/targets/a1.yaml"
T1 = str(ROOT / "data/fixtures/a1/transitions/01-a1-p1-share.patch")

DOC = {
    "openapi": "3.1.0",
    "paths": {
        "/cabinets": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/C"}}}}}},
        "/cabinets/{cabinet_id}/documents": {"post": {"parameters": [{"name": "cabinet_id", "in": "path", "required": True, "schema": {"type": "integer"}}]}},
        "/documents/{document_id}": {"get": {"parameters": [{"name": "document_id", "in": "path", "required": True, "schema": {"type": "integer"}}]}},
        "/shares/{id}": {"delete": {"parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}]}},
    },
    "components": {"schemas": {"C": {"type": "object", "required": ["name", "visibility", "mode"], "properties": {
        "name": {"type": "string", "maxLength": 40},
        "visibility": {"enum": ["public", "private"]},
        "mode": {"type": "string", "pattern": "^(write|read)$"},
        "note": {"type": "string"},
    }}}},
}


def test_kind_graph_links_params_to_producers():
    m = ApiModel(DOC)
    assert set(m.kinds) == {"cabinets", "documents"}
    assert m.kinds["documents"].parent_params == ["cabinet_id"]
    get_doc = next(o for o in m.operations if o.key == "GET /documents/{document_id}")
    assert m.target_kind(get_doc) == "documents"
    delete_share = next(o for o in m.operations if o.method == "delete")
    assert m.target_kind(delete_share) is None  # no producer for "shares"


def test_synthesis_prefers_least_exposure_and_carries_marker():
    m = ApiModel(DOC)
    body = Synth(m).body(m.kinds["cabinets"].producer, "cvMARK123", {})["json"]
    assert body["name"] == "cvMARK123"
    assert body["visibility"] == "private"
    assert body["mode"] == "read"
    assert "note" not in body  # optional fields are left out


def test_pattern_alternatives():
    assert _from_pattern("^(public|private)$", "x") == "private"
    assert _from_pattern("^[a-z0-9]+$", "cvabc1") == "cvabc1"


def test_sanitize_drops_binary_and_test_hunks():
    patch = (
        "diff --git a/app/main.py b/app/main.py\n--- a/app/main.py\n+++ b/app/main.py\n@@ -1 +1 @@\n-a\n+b\n"
        "diff --git a/app/__pycache__/x.pyc b/app/__pycache__/x.pyc\nBinary files differ\n"
        "diff --git a/tests/property/test_x.py b/tests/property/test_x.py\n--- a/tests/x\n+++ b/tests/x\n@@ -1 +1 @@\n-a\n+b\n"
    )
    out = sanitize(patch)
    assert "app/main.py" in out and "__pycache__" not in out and "tests/property" not in out


def test_mutants_are_generated_for_every_app():
    for app in ("a1-notes-api", "a2-tasks-api", "a3-docs-api", "a4-heldout-api"):
        ops = {m.operator for m in find_mutants(ROOT / "apps" / app)}
        assert {"RM_GUARD", "SOFT_DENY"} <= ops
    assert BENIGN == {"SOFT_DENY"}


def test_curl_poc_expands_token_variable():
    cmd = curl({"method": "GET", "url": "/notes/3", "actor": "bob"})
    assert '"Authorization: Bearer $TOKEN_BOB"' in cmd


@pytest.mark.slow
@pytest.mark.parametrize("target", ["a1", "a2", "a3", "a4"])
def test_v0_baselines_are_clean(target):
    result = scan_subprocess(f"configs/targets/{target}.yaml")
    assert "error" not in result, result.get("error")
    assert result["findings"] == []
    assert result["stats"]["cells"].get("SKIP", 0) == 0


@pytest.mark.slow
def test_sharing_regression_is_detected_and_diffed():
    parent = scan_subprocess(A1)
    child = scan_subprocess(A1, patch=T1)
    report = diff(parent, child)
    assert report["verdict"] == "REGRESSION"
    ops = {(f["op"], f["actor"]) for f in report["new_findings"]}
    for op in ("GET /notes/{note_id}", "PUT /notes/{note_id}", "DELETE /notes/{note_id}", "POST /notes/{note_id}/files"):
        assert (op, "bob") in ops and (op, "alice") in ops
    assert all(f["rule"] == "R1" for f in report["new_findings"])
    assert "POST /notes/{note_id}/share" in report["added_ops"]


@pytest.mark.slow
def test_soft_deny_is_not_reported():
    result = scan_subprocess(A1, mutant="app/main.py:86:SOFT_DENY")
    assert result["findings"] == []
    assert result["stats"]["cells"].get("ALLOW?", 0) > 0
