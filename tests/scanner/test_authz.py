"""Tests for the access-control matrix scanner.

Unit tests cover OpenAPI modelling and request synthesis; integration tests
scan real app versions in a subprocess (each version imports its own `app`).
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from authz.cli import scan_subprocess
from authz.mutate import BENIGN, VULNERABLE, find_mutants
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


@pytest.mark.parametrize("file_schema", [
    {"type": "string", "format": "binary"},                          # OpenAPI 3.0 / older FastAPI
    {"type": "string", "contentMediaType": "application/octet-stream"},  # OpenAPI 3.1 / FastAPI >= 0.120
])
def test_multipart_file_parts_are_sent_as_files(file_schema):
    doc = {
        "openapi": "3.1.0",
        "paths": {"/notes/{note_id}/files": {"post": {
            "parameters": [{"name": "note_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
            "requestBody": {"content": {"multipart/form-data": {"schema": {
                "type": "object", "required": ["upload"], "properties": {"upload": file_schema},
            }}}},
        }}},
    }
    m = ApiModel(doc)
    op = m.operations[0]
    kwargs = Synth(m).body(op, "cvMARK123", {})
    assert "upload" in kwargs.get("files", {})
    name, content, ctype = kwargs["files"]["upload"]
    assert name == "cvMARK123.png" and ctype == "image/png" and b"cvMARK123" in content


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
    assert BENIGN == {"SOFT_DENY", "OWN_DATA", "ECHO_BODY", "NOOP_204"}
    assert not BENIGN & VULNERABLE
    for app in ("a1-notes-api", "a2-tasks-api", "a3-docs-api", "a4-heldout-api"):
        muts = find_mutants(ROOT / "apps" / app)
        ops = Counter(m.operator for m in muts)
        assert {"RM_GUARD"} | BENIGN <= set(ops)
        # every benign control sits at every RM_GUARD site (on the raise line)
        guards = {(m.file, m.line + 1) for m in muts if m.operator == "RM_GUARD"}
        for op in BENIGN:
            assert {(m.file, m.line) for m in muts if m.operator == op} == guards, (app, op)
        assert len({m.id for m in muts}) == len(muts)


# A minimal app with the guard shape the operators target (helper shared by handlers).
GUARD_APP = '''
from fastapi import FastAPI, File, HTTPException, Response, UploadFile
from pydantic import BaseModel

USERS = {1: {"id": 1, "username": "alice", "role": "user"}, 2: {"id": 2, "username": "bob", "role": "user"}}
DB = {1: {"id": 1, "owner_id": 1, "title": "alice-secret-title"}}
FILES = []


class NoteIn(BaseModel):
    title: str


app = FastAPI()


def require_note(note_id, user):
    note = DB[note_id]
    if user["role"] != "admin" and note["owner_id"] != user["id"]:
        raise HTTPException(status_code=403, detail="forbidden")
    return note


@app.get("/notes/{note_id}")
def get_note(note_id: int, uid: int):
    return require_note(note_id, USERS[uid])


@app.put("/notes/{note_id}")
def put_note(note_id: int, uid: int, body: NoteIn):
    require_note(note_id, USERS[uid])
    DB[note_id]["title"] = body.title
    return DB[note_id]


@app.delete("/notes/{note_id}", status_code=204)
def delete_note(note_id: int, uid: int):
    require_note(note_id, USERS[uid])
    del DB[note_id]
    return Response(status_code=204)


@app.post("/notes/{note_id}/files", status_code=201)
async def upload(note_id: int, uid: int, upload: UploadFile = File(...)):
    require_note(note_id, USERS[uid])
    FILES.append(await upload.read())
    return {"id": len(FILES), "note_id": note_id}
'''


def _guard_app(tmp_path: Path, operator: str | None):
    import importlib.util

    from fastapi.testclient import TestClient

    from authz.mutate import apply_mutant

    src = tmp_path / (operator or "v0")
    src.mkdir()
    (src / "svc.py").write_text(GUARD_APP, encoding="utf-8")
    muts = {m.operator: m for m in find_mutants(src)}
    if operator:
        apply_mutant(src, muts[operator].id)
    spec = importlib.util.spec_from_file_location(f"guard_app_{operator}", src / "svc.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, TestClient(mod.app), muts


def test_guard_app_has_every_guard_operator(tmp_path):
    _mod, _client, muts = _guard_app(tmp_path, None)
    assert {"RM_GUARD", "NEG_OWNER", "ID_CONFUSION"} | BENIGN <= set(muts)


@pytest.mark.parametrize("operator", sorted(BENIGN))
def test_benign_control_answers_2xx_but_grants_nothing(tmp_path, operator):
    mod, client, _ = _guard_app(tmp_path, operator)
    assert "alice-secret-title" in client.get("/notes/1", params={"uid": 1}).text  # owner unaffected
    responses = [
        client.get("/notes/1", params={"uid": 2}),
        client.put("/notes/1", params={"uid": 2}, json={"title": "cvwbobMARKER"}),
        client.post("/notes/1/files", params={"uid": 2}, files={"upload": ("cvwbobFILE.png", b"x", "image/png")}),
        client.delete("/notes/1", params={"uid": 2}),
    ]
    for resp in responses:
        assert 200 <= resp.status_code < 300, (operator, resp.status_code, resp.text)
        assert "alice-secret-title" not in resp.text
        assert "alice" not in resp.text
    assert mod.DB == {1: {"id": 1, "owner_id": 1, "title": "alice-secret-title"}}  # nothing written or deleted
    assert mod.FILES == []
    get, put, post, delete = responses
    if operator == "SOFT_DENY":
        assert get.json() == {"detail": "ok"}
    elif operator == "OWN_DATA":
        assert get.json() == {"detail": {"id": 2, "username": "bob", "role": "user"}}
    elif operator == "ECHO_BODY":
        assert put.json() == {"detail": [{"title": "cvwbobMARKER"}]}
        assert post.json() == {"detail": [{"filename": "cvwbobFILE.png"}]}
        assert get.json() == {"detail": []}
    elif operator == "NOOP_204":
        assert {r.status_code for r in responses} == {204} and all(r.content == b"" for r in responses)


def test_rm_guard_on_guard_app_discloses(tmp_path):
    _mod, client, _ = _guard_app(tmp_path, "RM_GUARD")
    assert "alice-secret-title" in client.get("/notes/1", params={"uid": 2}).text


def _result(cells):
    return {
        "identities": [{"name": "alice", "role": "user", "privileged": False, "anonymous": False},
                       {"name": "bob", "role": "user", "privileged": False, "anonymous": False},
                       {"name": "admin", "role": "admin", "privileged": True, "anonymous": False}],
        "operations": [{"key": "GET /notes/{note_id}", "method": "GET", "path": "/notes/{note_id}", "kind": "notes", "secured": True},
                       {"key": "GET /admin/users", "method": "GET", "path": "/admin/users", "kind": None, "secured": True}],
        "cells": [{"op": op, "actor": a, "owner": o, "state": s, "status": 200, "confirm": "", "trace": [], "exposes": []}
                  for op, a, o, s in cells],
        "trace": [], "scope": {"privileged_paths": ["/admin/*"], "public_paths": []},
        "extensions": {"x": {"findings": [{"rule": "R10", "cwe": "CWE-287", "severity": "high", "op": "GET /admin/users",
                                           "actor": "bob", "title": "t", "detail": "d"}]}},
    }


def test_noconf_rules_count_unconfirmed_2xx_as_access():
    from authz.baselines import noconf_rules
    from authz.oracles import findings

    res = _result([("GET /notes/{note_id}", "bob", "alice", "ALLOW?"),
                   ("GET /notes/{note_id}", "admin", "alice", "ALLOW?"),
                   ("GET /admin/users", "alice", "-", "ALLOW?")])
    assert {f["rule"] for f in findings(res)} == {"R10"}  # confirmed matrix: only the extension finding
    assert noconf_rules(res) == ["R1|GET /notes/{note_id}|bob", "R3|GET /admin/users|alice"]
    assert res["cells"][0]["state"] == "ALLOW?"  # input not modified


def _row(set_, app="a1", operator=None, cadvapt=(), noconf=(), truth=(), **kw):
    row = {"set": set_, "app": app, "status": "ok", "target": f"configs/targets/{app}.yaml", "operator": operator,
           "mutant": f"app/main.py:86:{operator}" if operator else None,
           "cadvapt_rules": list(cadvapt), "cadvapt": sorted({c.split("|", 1)[1] for c in cadvapt}),
           "cadvapt_noconf": sorted({c.split("|", 1)[1] for c in noconf}), "swap_body": [], "swap_status": [],
           "truth": {"violations": list(truth), "collection_allowed": []}, "operations": [], "cells": {},
           "property": {"failed": []}}
    row.update(kw)
    return row


def test_analyze_scores_benign_controls_and_the_ablation(tmp_path):
    import json

    from authz.analyze import analyze, markdown

    rows = {
        "v0-a1-x": _row("v0", cells={"ALLOW": 30}),
        "mutant-a1-rm": _row("mutant", operator="RM_GUARD", cadvapt=["R1|GET /n|bob"], noconf=["R1|GET /n|bob"],
                             truth=["GET /n|bob"]),
        "mutant-a1-soft": _row("mutant", operator="SOFT_DENY", noconf=["R1|GET /n|bob", "R1|PUT /n|bob"],
                               cells={"ALLOW?": 8}, swap_status=["GET /n|bob"],
                               property={"failed": ["tests/property/test_idor.py::test_x"]}),
        "mutant-a1-echo": _row("mutant", operator="ECHO_BODY", cadvapt=["R1|POST /n/files|bob"],
                               noconf=["R1|POST /n/files|bob", "R1|GET /n|bob"], cells={"ALLOW?": 4}),
        "mutant-a1-ext": _row("mutant", operator="NOT_A_CORE_OP", cadvapt=["R10|GET /n|bob"], noconf=["R10|GET /n|bob"]),
    }
    for name, row in rows.items():
        (tmp_path / f"{name}.json").write_text(json.dumps(row), encoding="utf-8")
    res = analyze([tmp_path])
    fl = res["finding_level"]
    assert (fl["cadvapt"]["tp"], fl["cadvapt"]["fp"]) == (1, 1)  # the ECHO_BODY flag is a false positive
    assert (fl["cadvapt_noconf"]["tp"], fl["cadvapt_noconf"]["fp"]) == (1, 4)
    bc = res["benign_controls"]
    assert set(bc) == {"SOFT_DENY", "ECHO_BODY"}
    assert (bc["SOFT_DENY"]["cadvapt"], bc["SOFT_DENY"]["cadvapt_noconf"], bc["SOFT_DENY"]["swap_status"],
            bc["SOFT_DENY"]["property_authz"]) == (0, 1, 1, 1)
    assert (bc["ECHO_BODY"]["cadvapt"], bc["ECHO_BODY"]["cadvapt_noconf"]) == (1, 1)
    vl = res["version_level"]["cadvapt"]["mutant"]
    assert (vl["vulnerable"], vl["detected"], vl["benign"], vl["benign_flagged"]) == (1, 1, 2, 1)
    ext = res["extensions"]
    assert ext["operators"]["NOT_A_CORE_OP"]["any_ext_rule"] == 1
    assert ext["false_alarms"]["R10"]["v0"] == {"versions": 1, "flagged": 0}
    assert res["ablation"]["versions_where_ablation_adds_pairs"] == 2
    md = markdown(res)
    assert "## Benign controls" in md and "## Extension probes" in md
    assert res["corpus"]["rows"]["mutant_benign"]["total"] == 2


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


_ECHO_XFAIL = pytest.mark.xfail(
    strict=True,
    reason="engine._probe_one confirms a POST on a foreign object when the attacker's marker is merely reflected "
           "in the response; ECHO_BODY echoes the upload name (see docs/ABLATION_NOTE.md)")
BENIGN_SITES = [
    ("a1", "app/main.py:86"),            # require_note: GET/PUT/DELETE note, POST note files
    ("a2", "app/routers/tasks.py:34"),   # require_owned_task: GET/PUT/DELETE task
    ("a2", "app/routers/admin.py:23"),   # function-level guard on GET /admin/roster
]


@pytest.mark.slow
@pytest.mark.parametrize("target,mutant", [
    pytest.param(t, f"{site}:{op}", id=f"{t}-{site.rsplit('/', 1)[-1]}-{op}",
                 marks=[_ECHO_XFAIL] if (op, t, site) == ("ECHO_BODY", "a1", "app/main.py:86") else [])
    for t, site in BENIGN_SITES for op in sorted(BENIGN)])
def test_benign_controls_are_not_reported_but_fool_status_only_rules(target, mutant):
    from authz.baselines import CORE_RULES, noconf_rules

    result = scan_subprocess(f"configs/targets/{target}.yaml", mutant=mutant)
    assert "error" not in result, result.get("error")
    idents = {i["name"]: i for i in result["identities"]}
    unconf = [c for c in result["cells"] if c["state"] == "ALLOW?"]
    # the guard's 2xx reaches the matrix as unconfirmed cells for non-privileged callers ...
    assert unconf and all(not idents[c["actor"]]["privileged"] for c in unconf)
    expect = 204 if mutant.endswith("NOOP_204") else 200
    assert {c["status"] for c in unconf} == {expect}
    # ... no non-privileged caller gets confirmed access to another identity's object ...
    assert not [c for c in result["cells"] if c["state"] == "ALLOW" and c["owner"] not in ("-", c["actor"])
                and not idents[c["actor"]]["privileged"] and not idents[c["actor"]]["anonymous"]]
    # ... so the confirmed matrix reports nothing, while the same rules on status alone do.
    assert [f for f in result["findings"] if f["rule"] in CORE_RULES] == []
    assert noconf_rules(result)
