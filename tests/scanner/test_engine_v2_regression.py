"""F5: R3 on an inverted role guard (NEG_ROLE-style) must stay detected; benign soft-denies must stay silent.

Pre-registration: docs/PREREG_EXTENSIONS.md section 7, F5.
"""

from __future__ import annotations

import pytest
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from authz.engine import Scanner
from authz.oracles import findings
from authz.target import Identity, Scope

ROLES = {"alice": "user", "bob": "user", "root": "admin"}


def make_app(guard: str) -> FastAPI:
    """guard: secure | inverted (admin denied, users allowed) | soft_deny (users get a 200 with no data)."""
    app = FastAPI()

    def who(authorization: str | None = Header(None)) -> str:
        if not authorization or authorization[7:] not in ROLES:
            raise HTTPException(401)
        return authorization[7:]

    @app.post("/login")
    def login(body: dict):
        return {"token": body["username"]}

    @app.get("/admin/users")
    def admin_users(me: str = Depends(who)):
        is_admin = ROLES[me] == "admin"
        if guard == "secure" and not is_admin:
            raise HTTPException(403)
        if guard == "inverted" and is_admin:
            raise HTTPException(403)
        if guard == "soft_deny" and not is_admin:
            return {"detail": "ok"}
        return [{"username": u, "role": r} for u, r in ROLES.items()]

    return app


def scan(guard: str):
    app = make_app(guard)
    idents = [Identity("alice", "alice", "x", "user"), Identity("bob", "bob", "x", "user"),
              Identity("root", "root", "x", "admin", privileged=True), Identity("anonymous")]
    login = {"method": "POST", "path": "/login", "json": {"username": "{username}", "password": "{password}"},
             "token_path": "token", "header": "Authorization: Bearer {token}"}
    scope = Scope("t", "t", None, None, {}, login, None, idents, ["/admin/*"], [], set(), None, {"login": login})
    client = TestClient(app, base_url="http://target.local", raise_server_exceptions=False)
    result = Scanner(scope, client, doc=app.openapi()).run()
    result["scope"] = {"privileged_paths": ["/admin/*"], "public_paths": []}  # as authz.cli.scan_inproc attaches
    return {f"{f['rule']}|{f['actor']}" for f in findings(result) if f["op"] == "GET /admin/users"}


def test_inverted_guard_is_r3_for_both_users():
    assert scan("inverted") == {"R3|alice", "R3|bob"}


def test_secure_guard_has_no_finding():
    assert scan("secure") == set()


def test_soft_deny_benign_control_stays_silent():
    assert scan("soft_deny") == set()


# ------------------------------------------------------------------ F6 (corpus)
def test_tests_only_patch_is_a_valid_unchanged_version(tmp_path):
    from authz.patches import apply_patch

    patch = tmp_path / "t.patch"
    patch.write_text("diff --git a/tests/test_x.py b/tests/test_x.py\nnew file mode 100644\n--- /dev/null\n+++ b/tests/test_x.py\n@@ -0,0 +1 @@\n+x=1\n"
                     "diff --git a/app/__pycache__/m.pyc b/app/__pycache__/m.pyc\nBinary files /dev/null and b/app/__pycache__/m.pyc differ\n")
    ok, how = apply_patch(patch, tmp_path)
    assert ok and "no source change" in how
    assert apply_patch("", tmp_path)[0] is False  # a truly empty patch is still not a version
