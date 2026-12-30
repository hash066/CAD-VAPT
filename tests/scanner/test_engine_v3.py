"""Engine v3 (docs/PREREG_REALCVE.md, E2): non-POST producers, mixed-parent (R12) and body references (R13)."""

from __future__ import annotations

from itertools import count
from typing import Any

import pytest
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

from authz.engine import Scanner
from authz.oracles import findings
from authz.spec import ApiModel
from authz.target import Identity, Scope


class Named(BaseModel):
    name: str


class Move(BaseModel):
    note: str
    issue_id: int


class Profile(BaseModel):
    username: str
    phone: str | None = None


class Message(BaseModel):
    username: str
    text: str


def make_app(flaws: set[str]) -> FastAPI:
    """Workspaces own issues. ``flaws`` switches on one missing check each."""
    app = FastAPI()
    ids = count(1)
    workspaces: dict[int, dict[str, Any]] = {}
    issues: dict[int, dict[str, Any]] = {}
    menu: dict[int, dict[str, Any]] = {}
    phones: dict[str, str] = {}
    inbox: dict[str, list[str]] = {}

    def who(authorization: str | None = Header(None)) -> str:
        if not authorization:
            raise HTTPException(401)
        return authorization[7:]

    def workspace(workspace_id: int, me: str = Depends(who)) -> int:
        if workspaces.get(workspace_id, {}).get("owner") != me:
            raise HTTPException(403)
        return workspace_id

    def issue_in(workspace_id: int, issue_id: int, flaw: str) -> dict[str, Any]:
        issue = issues.get(issue_id)
        if issue is None or (flaw not in flaws and issue["workspace_id"] != workspace_id):
            raise HTTPException(404)
        return issue

    @app.post("/login")
    def login(body: dict):
        return {"token": body["username"]}

    @app.post("/workspaces")
    def new_workspace(body: Named, me: str = Depends(who)):
        i = next(ids)
        workspaces[i] = {"id": i, "name": body.name, "owner": me}
        return workspaces[i]

    @app.post("/workspaces/{workspace_id}/issues")
    def new_issue(body: Named, ws: int = Depends(workspace)):
        i = next(ids)
        issues[i] = {"id": i, "name": body.name, "workspace_id": ws, "notes": []}
        return issues[i]

    @app.get("/workspaces/{workspace_id}/issues/{issue_id}")
    def get_issue(issue_id: int, ws: int = Depends(workspace)):
        return issue_in(ws, issue_id, "get")

    @app.patch("/workspaces/{workspace_id}/issues/{issue_id}")
    def patch_issue(issue_id: int, body: Named, ws: int = Depends(workspace)):
        issue = issue_in(ws, issue_id, "patch")
        issue["name"] = body.name
        return issue

    @app.delete("/workspaces/{workspace_id}/issues/{issue_id}")
    def delete_issue(issue_id: int, ws: int = Depends(workspace)):
        issue_in(ws, issue_id, "delete")
        del issues[issue_id]
        return {"ok": True}

    @app.post("/annotate")
    def annotate(body: Move, me: str = Depends(who)):
        issue = issues.get(body.issue_id)
        if issue is None:
            raise HTTPException(404)
        if "body" not in flaws and workspaces[issue["workspace_id"]]["owner"] != me:
            return {"ok": False}  # soft refusal: 2xx without effect
        issue["notes"].append(body.note)
        return {"ok": True}

    @app.get("/profile")
    def get_profile(me: str = Depends(who)):
        return {"username": me, "phone": phones.get(me)}

    @app.put("/profile")
    def put_profile(body: Profile, me: str = Depends(who)):
        phones[body.username if "user" in flaws else me] = body.phone or ""
        return {"ok": True}

    @app.get("/messages")
    def get_messages(me: str = Depends(who)):
        return inbox.get(me, [])

    @app.post("/messages")
    def send(body: Message, me: str = Depends(who)):
        inbox.setdefault(body.username, []).append(body.text)  # legitimate cross-user write
        return {"ok": True}

    @app.put("/menu")
    def put_menu(body: Named, me: str = Depends(who)):
        i = next(ids)
        menu[i] = {"id": i, "name": body.name, "owner": me}
        return menu[i]

    @app.get("/menu/{item_id}")
    def get_menu(item_id: int, me: str = Depends(who)):
        item = menu.get(item_id)
        if item is None or ("menu" not in flaws and item["owner"] != me):
            raise HTTPException(404)
        return item

    return app


def scan(flaws: set[str], engine: str = "v3") -> dict[str, Any]:
    login = {"method": "POST", "path": "/login", "json": {"username": "{username}", "password": "{password}"},
             "token_path": "token", "header": "Authorization: Bearer {token}"}
    idents = [Identity("alice", "alice", "x", "user", user_id="alice"), Identity("bob", "bob", "x", "user", user_id="bob"),
              Identity("root", "root", "x", "admin", privileged=True, user_id="root"), Identity("anonymous")]
    scope = Scope("t", "t", None, None, {}, login, None, idents, [], ["/"], set(), None, {"login": login})
    app = make_app(flaws)
    client = TestClient(app, base_url="http://target.local", raise_server_exceptions=False)
    result = Scanner(scope, client, doc=app.openapi(), engine=engine).run()
    assert not [n for n, e in result["extensions"].items() if e["error"]]
    result["findings"] = findings(result)
    return result


def hits(result: dict[str, Any]) -> set[tuple[str, str]]:
    return {(f["rule"], f["op"]) for f in result["findings"] if f["rule"] in ("R1", "R12", "R13")}


ISSUE = "/workspaces/{workspace_id}/issues/{issue_id}"


@pytest.mark.parametrize(("flaw", "expected"), [
    ("get", ("R12", f"GET {ISSUE}")),
    ("patch", ("R12", f"PATCH {ISSUE}")),
    ("delete", ("R12", f"DELETE {ISSUE}")),
    ("body", ("R13", "POST /annotate")),
    ("user", ("R13", "PUT /profile")),
    ("menu", ("R1", "GET /menu/{item_id}")),
])
def test_v3_reports_exactly_the_planted_flaw(flaw: str, expected: tuple[str, str]) -> None:
    result = scan({flaw})
    assert hits(result) == {expected}
    actors = {f["actor"] for f in result["findings"] if (f["rule"], f["op"]) == expected}
    assert actors == {"alice", "bob"}


def test_v3_is_silent_on_the_secure_app() -> None:
    assert hits(scan(set())) == set()


@pytest.mark.parametrize("flaw", ["get", "patch", "delete", "body", "user", "menu"])
def test_v2_does_not_see_these_flaws(flaw: str) -> None:
    result = scan({flaw}, engine="v2")
    assert hits(result) == set()
    assert "references" not in result["extensions"]


def test_put_producer_is_used_only_in_v3_and_only_without_a_post_producer() -> None:
    doc = make_app(set()).openapi()
    assert "menu" not in ApiModel(doc, v2=True).kinds
    kinds = ApiModel(doc, v2=True, v3=True).kinds
    assert kinds["menu"].producer.key == "PUT /menu"
    assert kinds["issues"].producer.method == "post"
