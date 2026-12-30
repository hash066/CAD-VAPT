"""Post-freeze fixes F2 (massassign crash / safe read-back), F3 (role-field writes), F4 (bare well-known paths).

See docs/PREREG_EXTENSIONS.md section 7. The app mimics the failure modes seen on a third-party target:
a PUT creator with no seeded instance, a role-update endpoint that crashes later requests on an invalid
role string, an undocumented /debug route, and a /register that has no read operation of its own.
"""

from __future__ import annotations

import pytest
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.testclient import TestClient
from pydantic import BaseModel

from authz.engine import Scanner
from authz.oracles import findings
from authz.spec import ApiModel, Synth
from authz.target import Identity, Scope

VALID_ROLES = {"Customer", "Employee"}


class RoleIn(BaseModel):
    username: str
    role: str


class MenuIn(BaseModel):
    name: str


class UserOut(BaseModel):
    username: str
    email: str | None = None
    is_admin: bool = False


class RegIn(BaseModel):
    username: str | None = None
    password: str | None = None
    email: str | None = None


def make_app(vulnerable_register: bool = True) -> FastAPI:
    app = FastAPI()
    users = {"alice": {"password": "pw-a", "role": "Customer"}, "bob": {"password": "pw-b", "role": "Customer"},
             "mike": {"password": "pw-m", "role": "Employee"}}
    app.state.users = users

    def who(authorization: str | None = Header(None)) -> dict:
        if not authorization:
            raise HTTPException(401)
        u = users.get(authorization[7:])
        if u is None:
            raise HTTPException(401)
        if u["role"] not in VALID_ROLES:
            raise HTTPException(500, "corrupted account")  # what an invalid stored role did on the third-party target
        return {**u, "username": authorization[7:]}

    @app.post("/login")
    def login(body: dict):
        if users.get(body.get("username"), {}).get("password") != body.get("password"):
            raise HTTPException(401)
        return {"token": body["username"]}

    @app.get("/profile")
    def profile(me: dict = Depends(who)):
        return {"username": me["username"], "role": me["role"]}

    @app.put("/users/update_role")
    def update_role(body: RoleIn, me: dict = Depends(who)):
        if body.username in users:
            users[body.username]["role"] = body.role
        if body.role not in VALID_ROLES:
            raise HTTPException(500, "serialisation error")
        return body

    @app.put("/menu")
    def put_menu(body: MenuIn, me: dict = Depends(who)):
        return {"name": body.name}

    @app.get("/menu")
    def get_menu():
        return []

    @app.post("/register")
    async def register(body: RegIn, request: Request):
        raw = await request.json()
        if not body.username or body.username in users:
            raise HTTPException(400)
        users[body.username] = {"password": body.password or "", "role": "Customer", "email": body.email,
                                "is_admin": bool(raw.get("is_admin")) if vulnerable_register else False}
        return {"status": "success"}

    @app.get("/users/{username}", response_model=UserOut)
    def get_user(username: str):
        u = users.get(username)
        if u is None:
            raise HTTPException(404)
        return {"username": username, "email": u.get("email"), "is_admin": u.get("is_admin", False)}

    @app.get("/debug", include_in_schema=False)
    def debug():
        return {"users": [{"username": k, "role": v["role"]} for k, v in users.items()]}

    return app


def make_scope() -> Scope:
    idents = [Identity("alice", "alice", "pw-a", "Customer"), Identity("bob", "bob", "pw-b", "Customer"),
              Identity("mike", "mike", "pw-m", "Employee", privileged=True), Identity("anonymous")]
    login = {"method": "POST", "path": "/login", "json": {"username": "{username}", "password": "{password}"},
             "token_path": "token", "header": "Authorization: Bearer {token}"}
    return Scope("t", "t", None, None, {}, login, None, idents, ["/users/update_role"], ["/", "/register", "/menu"],
                 set(), None, {"login": login})


def scan(monkeypatch, **kw):
    monkeypatch.setenv("CADVAPT_INVENTORY_MODE", "blackbox")
    app = make_app(**kw)
    client = TestClient(app, base_url="http://target.local", raise_server_exceptions=False)
    result = Scanner(make_scope(), client, doc=app.openapi()).run()
    result["findings"] = findings(result)
    return app, result


# --------------------------------------------------------------- F2 (B1)
def test_massassign_skips_singleton_put_gracefully(monkeypatch):
    _app, r = scan(monkeypatch)
    ma = r["extensions"]["massassign"]
    assert ma["error"] is None
    reason = ma["stats"]["skipped"]["PUT /menu"]
    assert "no seeded canary instance" in reason and "error:" not in reason


def test_massassign_register_probed_when_v2_reader_exists_and_flags_bound_field(monkeypatch):
    _app, r = scan(monkeypatch, vulnerable_register=True)
    stats = r["extensions"]["massassign"]["stats"]
    assert "POST /register" not in stats["skipped"], stats["skipped"]
    assert any(f["rule"] == "R7" and f["op"] == "POST /register" and "is_admin" in f["title"]
               for f in r["extensions"]["massassign"]["findings"])


def test_massassign_register_secure_variant_not_flagged(monkeypatch):
    _app, r = scan(monkeypatch, vulnerable_register=False)
    assert not [f for f in r["extensions"]["massassign"]["findings"] if f["op"] == "POST /register"]


def test_register_without_any_reader_keeps_old_skip():
    doc = {"openapi": "3.0.0", "paths": {"/register": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"type": "object", "properties": {"username": {"type": "string"}}}}}}}}}}
    from authz.ext import massassign

    class S:  # minimal scanner stand-in: only the model is consulted by _reader
        model = ApiModel(doc, v2=True)
        idents: list = []

    p = massassign._Probe.__new__(massassign._Probe)
    p.model = S.model
    assert p._reader(S.model.operations[0]) is None


# --------------------------------------------------------------- F3 (B2)
def test_core_probe_never_stores_an_invalid_role(monkeypatch):
    app, r = scan(monkeypatch)
    assert {u["role"] for u in app.state.users.values() if "role" in u} <= VALID_ROLES
    assert not [t for t in r["trace"] if t["status"] == 500]  # no account was corrupted, so nothing 500'd


def test_role_like_field_uses_actor_role_but_other_fields_unchanged():
    m = ApiModel(make_app().openapi())
    op = next(o for o in m.operations if o.key == "PUT /users/update_role")
    body = Synth(m).body(op, "cvMARK", {"role_ref": "Customer", "user_ref": {"id": 1, "username": "alice"}})["json"]
    assert body == {"username": "alice", "role": "Customer"}
    plain = Synth(m).body(op, "cvMARK", {"user_ref": {"id": 1, "username": "alice"}})["json"]
    assert plain["role"] == "cvMARK"  # no role_ref in context: v1 behaviour


# --------------------------------------------------------------- F4 (B3)
def test_bare_wellknown_path_is_discovered_by_blackbox_inventory(monkeypatch):
    _app, r = scan(monkeypatch)
    inv = r["extensions"]["inventory"]
    assert inv["error"] is None
    discovered = {k for ks in inv["stats"]["by_mode"].values() for k in ks}
    assert "GET /debug" in discovered


def test_bare_paths_are_not_candidates_when_unserved(monkeypatch):
    monkeypatch.setenv("CADVAPT_INVENTORY_MODE", "blackbox")
    app = make_app()
    client = TestClient(app, base_url="http://target.local", raise_server_exceptions=False)
    r = Scanner(make_scope(), client, doc=app.openapi()).run()
    discovered = {k for ks in r["extensions"]["inventory"]["stats"]["by_mode"].values() for k in ks}
    assert not ({"GET /metrics", "GET /internal", "GET /status", "GET /health", "GET /admin"} & discovered)
