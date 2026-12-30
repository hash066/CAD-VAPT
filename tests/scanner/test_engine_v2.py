"""Engine v2: linking of non-``*_id`` path parameters (``{username}``, ``{note_title}``) to a producer.

Rules under test are pre-registered in docs/PREREG_EXTENSIONS.md (E1).
"""

from __future__ import annotations

import pytest
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

from authz.engine import Scanner, resolve_engine
from authz.oracles import findings
from authz.spec import ApiModel, Synth
from authz.target import Identity, Scope


# ------------------------------------------------------------------ test app
class Reg(BaseModel):  # every field optional -> no ``required`` key (like VAmPI)
    username: str | None = None
    password: str | None = None


class NoteIn(BaseModel):
    note_title: str | None = None
    secret: str | None = None


def make_app(vulnerable: bool) -> FastAPI:
    app = FastAPI()
    users = {"alice": "pw-a", "bob": "pw-b", "root": "pw-r"}
    notes: dict[str, dict] = {}

    def who(authorization: str | None = Header(None)) -> str:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401)
        return authorization[7:]

    @app.post("/login")
    def login(body: dict):
        if users.get(body.get("username")) != body.get("password"):
            raise HTTPException(401)
        return {"token": body["username"]}

    @app.post("/accounts/register")
    def register(body: Reg):
        if not body.username or body.username in users:
            raise HTTPException(400)
        users[body.username] = body.password or ""
        return {"message": "registered", "status": "success"}  # no id in the response

    @app.get("/accounts/{username}")
    def get_account(username: str):
        if username not in users:
            raise HTTPException(404)
        return {"username": username}

    @app.delete("/accounts/{username}")
    def delete_account(username: str, me: str = Depends(who)):
        if me != "root":
            raise HTTPException(403)
        users.pop(username, None)
        return {"status": "deleted"}

    @app.post("/notes")
    def add_note(body: NoteIn, me: str = Depends(who)):
        notes[body.note_title or ""] = {"note_title": body.note_title, "owner": me, "secret": body.secret}
        return {"status": "success"}  # no id in the response

    @app.get("/notes/{note_title}")
    def get_note(note_title: str, me: str = Depends(who)):
        note = notes.get(note_title)
        if note is None or (not vulnerable and note["owner"] != me):
            raise HTTPException(404)
        return note

    return app


def make_scope() -> Scope:
    idents = [
        Identity("alice", "alice", "pw-a", "user"),
        Identity("bob", "bob", "pw-b", "user"),
        Identity("root", "root", "pw-r", "admin", privileged=True),
        Identity("anonymous"),
    ]
    login = {"method": "POST", "path": "/login", "json": {"username": "{username}", "password": "{password}"},
             "token_path": "token", "header": "Authorization: Bearer {token}"}
    return Scope("t", "t", None, None, {}, login, None, idents, [], ["/", "/accounts/register"], set(), None,
                 {"login": login})


def scan(vulnerable: bool, engine: str):
    app = make_app(vulnerable)
    client = TestClient(app, base_url="http://target.local", raise_server_exceptions=False)
    result = Scanner(make_scope(), client, doc=app.openapi(), engine=engine).run()
    result["findings"] = findings(result)
    return result


# ------------------------------------------------------------------- linking
def test_v1_leaves_username_style_params_unlinked():
    m = ApiModel(make_app(True).openapi())
    assert m.param_kind[("GET /notes/{note_title}", "note_title")] is None
    assert m.param_kind[("GET /accounts/{username}", "username")] is None


def test_v2_links_param_to_post_body_field_producer():
    m = ApiModel(make_app(True).openapi(), v2=True)
    k = m.param_kind[("GET /notes/{note_title}", "note_title")]
    assert k is not None and m.kinds[k].producer.key == "POST /notes" and m.kinds[k].id_field == "note_title"
    k2 = m.param_kind[("GET /accounts/{username}", "username")]
    assert m.kinds[k2].producer.key == "POST /accounts/register" and m.kinds[k2].id_field == "username"


def test_v2_never_changes_v1_links_or_kinds():
    doc = {
        "openapi": "3.1.0",
        "paths": {
            "/cabinets": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"name": {"type": "string"}}}}}}}},
            "/cabinets/{cabinet_id}/documents": {"post": {"parameters": [{"name": "cabinet_id", "in": "path", "required": True, "schema": {"type": "integer"}}]}},
            "/documents/{document_id}": {"get": {"parameters": [{"name": "document_id", "in": "path", "required": True, "schema": {"type": "integer"}}]}},
        },
    }
    a, b = ApiModel(doc), ApiModel(doc, v2=True)
    assert a.param_kind == b.param_kind and set(a.kinds) == set(b.kinds)


def _doc(paths):
    return {"openapi": "3.0.0", "paths": paths}


def _post(props=None, resp_props=None, path_param=None):
    op = {}
    if props:
        op["requestBody"] = {"content": {"application/json": {"schema": {"type": "object", "properties": {p: {"type": "string"} for p in props}}}}}
    if resp_props:
        op["responses"] = {"200": {"content": {"application/json": {"schema": {"type": "object", "properties": {p: {"type": "string"} for p in resp_props}}}}}}
    return {"post": op}


def _get(param):
    return {"get": {"parameters": [{"name": param, "in": "path", "required": True, "schema": {"type": "string"}}]}}


def test_body_field_rule_beats_response_field_rule_and_ties_prefer_shallow():
    doc = _doc({
        "/a/new": _post(resp_props=["slug"]),               # L2 candidate
        "/b/make": _post(props=["slug"]),                   # L1 candidate wins
        "/c/{x}/make": _post(props=["slug"], path_param="x"),  # deeper L1, loses on tie-break
        "/things/{slug}": _get("slug"),
    })
    m = ApiModel(doc, v2=True)
    k = m.param_kind[("GET /things/{slug}", "slug")]
    assert m.kinds[k].producer.key == "POST /b/make"


def test_response_field_rule_used_when_no_body_field():
    doc = _doc({"/a/new": _post(resp_props=["Slug"]), "/things/{slug}": _get("slug")})
    m = ApiModel(doc, v2=True)
    k = m.param_kind[("GET /things/{slug}", "slug")]
    assert m.kinds[k].producer.key == "POST /a/new"


def test_matching_is_exact_on_normalised_name_not_fuzzy():
    doc = _doc({"/a/new": _post(props=["slugs", "slug_name"]), "/things/{slug}": _get("slug"),
                "/b/new": _post(props=["Book_Title"]), "/books/{bookTitle}": _get("bookTitle")})
    m = ApiModel(doc, v2=True)
    assert m.param_kind[("GET /things/{slug}", "slug")] is None
    assert m.param_kind[("GET /books/{bookTitle}", "bookTitle")] is not None


# ------------------------------------------------------------------ synthesis
def test_fill_all_only_when_no_required_key_and_only_for_v2_ops():
    m = ApiModel(make_app(True).openapi(), v2=True)
    s = Synth(m)
    prod = m.kinds[m.param_kind[("GET /notes/{note_title}", "note_title")]].producer
    body = s.body(prod, "cvM", {"override": {"note_title": "cvM"}})["json"]
    assert body == {"note_title": "cvM", "secret": "cvM"}
    # an operation outside v2 linking keeps v1 synthesis (required only -> empty here)
    login = next(o for o in m.operations if o.path == "/login")
    assert s.body(login, "cvM", {}) is not None


# --------------------------------------------------------------------- scans
def test_engine_default_resolution(monkeypatch):
    monkeypatch.setenv("CADVAPT_ENGINE", "v2")
    assert resolve_engine(None) == "v2"
    assert resolve_engine("v1") == "v1"
    monkeypatch.delenv("CADVAPT_ENGINE")
    assert resolve_engine(None) in ("v1", "v2")
    with pytest.raises(ValueError):
        resolve_engine("v9")


def test_v1_scan_skips_unlinked_operations_and_finds_nothing():
    r = scan(True, "v1")
    skipped = {c["op"] for c in r["cells"] if c["state"] == "SKIP" and "not linked" in c["confirm"]}
    assert "GET /notes/{note_title}" in skipped
    assert not [f for f in r["findings"] if f["op"] == "GET /notes/{note_title}"]


def test_v2_scan_detects_bola_on_note_title_param():
    r = scan(True, "v2")
    hits = [f for f in r["findings"] if f["op"] == "GET /notes/{note_title}" and f["rule"] == "R1"]
    assert {f["actor"] for f in hits} == {"alice", "bob"}
    assert not r["seed_failures"]


def test_v2_scan_secure_variant_has_no_note_finding_and_no_false_admin_delete():
    r = scan(False, "v2")
    assert not [f for f in r["findings"] if f["op"] == "GET /notes/{note_title}"]
    assert not [f for f in r["findings"] if f["op"] == "DELETE /accounts/{username}" and f["actor"] != "root"]
    cells = [c for c in r["cells"] if c["op"] == "GET /notes/{note_title}"]
    assert cells and not any(c["state"] == "SKIP" for c in cells)


def test_v2_canary_ids_come_from_request_field_when_response_has_no_id():
    r = scan(True, "v2")
    kinds = [m for m in r["markers"].values() if m["kind"].startswith("~")]
    assert {m["owner"] for m in kinds} >= {"alice", "bob"}
