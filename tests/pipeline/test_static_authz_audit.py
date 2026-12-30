"""Synthetic temp-tree tests for pipeline/static_authz_audit.py (no app code is executed)."""

from __future__ import annotations

import textwrap
from pathlib import Path

from pipeline.static_authz_audit import audit_app, diff_findings

BASE = '''
from typing import Any
from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel

router = APIRouter()


class ItemIn(BaseModel):
    title: str
    {extra_field}


class ItemOut(BaseModel):
    id: int
    owner_id: int
    title: str


def current_user(creds=Depends(lambda: None)) -> Any:
    if creds is None:
        raise HTTPException(status_code=401, detail="no")
    return {{"id": 1, "role": "user"}}


def require_admin(user: Any = Depends(current_user)) -> Any:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="no")
    return user


def require_item(item_id: int, user: Any, store) -> Any:
    item = store.item_by_id(item_id)
    if item is None:
        raise HTTPException(status_code=404, detail="nf")
    if user["role"] != "admin" and item["owner_id"] {cmp} user["id"]:
        raise HTTPException(status_code=403, detail="no")
    return item


def helper_l1(item_id, user, store):
    return helper_l2(item_id, user, store)


def helper_l2(item_id, user, store):
    return helper_l3(item_id, user, store)


def helper_l3(item_id, user, store):
    return require_item(item_id, user, store)


@router.get("/health")
def health():
    return {{"ok": 1}}


@router.get("/items/{{item_id}}", response_model=ItemOut)
def get_item(item_id: int, user: Any = Depends(current_user), store=None):
    {get_body}


@router.delete("/items/{{item_id}}", status_code=204)
def delete_item(item_id: int, user: Any = Depends(current_user), store=None):
    {delete_body}
    return Response(status_code=204)


@router.post("/items", response_model=ItemOut)
def create_item(body: ItemIn, user: Any = Depends(current_user), store=None):
    return store.create_item({owner_expr}, body.title)


@router.get("/admin/items")
def admin_items({admin_dep}, store=None):
    return store.list_items(None)


@router.get("/items", response_model=list[ItemOut])
def list_items(user: Any = Depends(current_user), store=None):
    {list_body}
'''

DEFAULTS = dict(
    extra_field="pass",
    cmp="!=",
    get_body="return require_item(item_id, user, store)",
    delete_body="require_item(item_id, user, store)\n    store.delete_item(item_id)",
    owner_expr='user["id"]',
    admin_dep="user: Any = Depends(require_admin)",
    list_body='owner = None if user["role"] == "admin" else user["id"]\n    return store.list_items(owner)',
)


def make(tmp_path: Path, **over) -> list[dict]:
    cfg = dict(DEFAULTS, **over)
    d = tmp_path / "app"
    d.mkdir(exist_ok=True)
    (d / "__init__.py").write_text("")
    (d / "main.py").write_text(BASE.format(**cfg), encoding="utf-8")
    return audit_app(tmp_path)


def keys(fs):
    return {(f["rule"], f["route"]) for f in fs}


def test_clean_tree_has_no_findings(tmp_path):
    assert make(tmp_path) == []


def test_finding_schema(tmp_path):
    fs = make(tmp_path, get_body="return store.item_by_id(item_id)")
    assert fs
    for f in fs:
        assert set(f) == {"rule", "severity_hint", "file", "line", "route", "message", "cwe", "owasp_api"}
        assert f["file"] == "app/main.py" and f["line"] > 0


def test_missing_object_guard(tmp_path):
    fs = make(tmp_path, get_body="return store.item_by_id(item_id)")
    assert ("missing-object-guard", "GET /items/{item_id}") in keys(fs)
    assert ("missing-object-guard", "DELETE /items/{item_id}") not in keys(fs)


def test_guard_found_through_depth_three_helpers(tmp_path):
    fs = make(tmp_path, get_body="return helper_l2(item_id, user, store)")  # handler -> l2 -> l3 -> guard = 3 hops
    assert ("missing-object-guard", "GET /items/{item_id}") not in keys(fs)
    fs = make(tmp_path, get_body="return helper_l1(item_id, user, store)")  # 4 hops: documented limit, reported
    assert ("missing-object-guard", "GET /items/{item_id}") in keys(fs)


def test_inverted_owner_compare(tmp_path):
    fs = make(tmp_path, cmp="==")
    assert ("inverted-owner-compare", "fn:require_item") in keys(fs)


def test_check_after_effect(tmp_path):
    fs = make(tmp_path, delete_body="store.delete_item(item_id)\n    require_item(item_id, user, store)")
    assert ("check-after-effect", "DELETE /items/{item_id}") in keys(fs)


def test_missing_auth_and_dead_auth(tmp_path):
    fs = make(tmp_path, get_body="return require_item(item_id, user, store)")
    assert not any(f["rule"] == "missing-auth" for f in fs)
    d = tmp_path / "app" / "main.py"
    text = d.read_text(encoding="utf-8")
    d.write_text(text.replace("def get_item(item_id: int, user: Any = Depends(current_user), store=None):", "def get_item(item_id: int, user=None, store=None):"), encoding="utf-8")
    assert ("missing-auth", "GET /items/{item_id}") in keys(audit_app(tmp_path))
    d.write_text(text.replace("    if creds is None:\n", "    if False:\n"), encoding="utf-8")
    assert ("dead-check", "fn:current_user") in keys(audit_app(tmp_path))


def test_missing_role_guard(tmp_path):
    fs = make(tmp_path, admin_dep="user: Any = Depends(current_user)")
    assert ("missing-role-guard", "GET /admin/items") in keys(fs)


def test_mass_assignment_direct_and_alias(tmp_path):
    fs = make(tmp_path, extra_field="owner_id: int | None = None", owner_expr='body.owner_id or user["id"]')
    assert ("mass-assignment", "POST /items") in keys(fs)
    fs = make(tmp_path, extra_field="owner_id: int | None = None")  # field present but never flows into the store
    assert not any(f["rule"] == "mass-assignment" for f in fs)


def test_unscoped_list(tmp_path):
    fs = make(tmp_path, list_body="owner = None\n    return store.list_items(owner)")
    assert ("unscoped-list", "GET /items") in keys(fs)


def test_public_cache_header(tmp_path):
    fs = make(tmp_path, get_body='r = require_item(item_id, user, store)\n    headers = {"Cache-Control": "public, max-age=60"}\n    return r')
    assert ("public-cache", "GET /items/{item_id}") in keys(fs)


def test_owner_compare_constant(tmp_path):
    d = make(tmp_path)
    p = tmp_path / "app" / "main.py"
    p.write_text(p.read_text(encoding="utf-8").replace('item["owner_id"] != user["id"]:', 'item["owner_id"] != user["id"] and item["owner_id"] != 7:'), encoding="utf-8")
    assert ("owner-compare-constant", "fn:require_item") in keys(audit_app(tmp_path))
    assert d == []


def test_diff_findings_keys_on_rule_and_route():
    a = [{"rule": "x", "route": "r1"}]
    b = [{"rule": "x", "route": "r1"}, {"rule": "x", "route": "r2"}]
    assert diff_findings(a, b) == [{"rule": "x", "route": "r2"}]
