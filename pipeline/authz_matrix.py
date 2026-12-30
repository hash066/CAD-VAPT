"""Differential access-control matrix probe (VAPT technique) for the project's own FastAPI apps.

What it is: the pentest technique of access-control matrix testing (identity x operation x object id),
run in-process with Starlette's TestClient against an app tree. No network socket, no third-party host.
It is generic: operations come from the app's own OpenAPI document, not from hand-written tests.

Per app version it records, for each (identity, operation, object ids) cell, an access class:
  DENIED (401/403), NOTFOUND (404), REACHED (anything else, including validation errors and 5xx).
Identities: anon (no token), badtoken (a clearly invalid bearer string), low (ordinary seeded user).
Static probes on the same version:
  mass-assign  - privileged fields added to a JSON create body must not change the stored owner
  cache        - authenticated 2xx GET responses must not be publicly cacheable
  upload-name  - filenames containing path separators on multipart operations must be rejected

Comparing two versions (parent, child) yields REGRESSIONS: a cell that was DENIED and is now not, or a
static probe that passes on the parent and fails on the child. Object ids 1..3 are enumerated (the standard
IDOR enumeration step). Not a scanner: it only talks to apps the repo ships, with the seeded test users.

CLI:  python -m pipeline.authz_matrix probe <app_dir> <app_id> <out.json>
      python -m pipeline.authz_matrix diff <parent.json> <child.json>
"""
from __future__ import annotations

import itertools
import json
import os
import re
import sys
import tempfile
from pathlib import Path

LOW = {
    "a1": ("alice", "alicepass"),
    "a2": ("alice", "alicepass"),
    "a3": ("alice", "alicepass"),
    "a4": ("alice", "alicepass"),
    "a5": ("alice", "alicepass"),
    "a6": ("alice", "alicepass"),
}
HIGH = {
    "a1": ("admin", "adminpass"),
    "a2": ("manager", "managerpass"),
    "a3": ("admin", "adminpass"),
    "a4": ("finance", "financepass"),
    "a5": ("librarian", "librarianpass"),
    "a6": ("agent", "agentpass"),
}
# object the low user owns, created through the app's own API (only for upload-name probes)
OWN_OBJECT = {
    "a1": ("/notes", {"title": "probe", "body": ""}),
    "a3": ("/cabinets", {"title": "probe"}),
}
SKIP_PATHS = {"/health", "/auth/login", "/docs", "/openapi.json", "/redoc", "/docs/oauth2-redirect"}
IDS = (1, 2, 3)
SECRET = "probe-secret-local-only"
BAD_TOKEN = "not.a.valid.token"
PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\x0f\x00"
    b"\x00\x01\x01\x00\x05\x18\xd8N\x00\x00\x00\x00IEND\xaeB`\x82"
)
BAD_NAMES = ("../probe.png", "a/../../probe.png", "sub/probe.png")


def _klass(code: int) -> str:
    if code in (401, 403):
        return "DENIED"
    if code == 404:
        return "NOTFOUND"
    return "REACHED"


def _resolve(schema, comps):
    while isinstance(schema, dict) and "$ref" in schema:
        schema = comps[schema["$ref"].split("/")[-1]]
    return schema or {}


def _value(schema, comps):
    schema = _resolve(schema, comps)
    if "default" in schema and schema["default"] is not None:
        return schema["default"]
    if "enum" in schema:
        return schema["enum"][0]
    for key in ("anyOf", "oneOf"):
        if key in schema:
            for sub in schema[key]:
                if _resolve(sub, comps).get("type") != "null":
                    return _value(sub, comps)
    t = schema.get("type")
    if t == "object":
        props = schema.get("properties", {})
        return {k: _value(v, comps) for k, v in props.items()}
    if t == "integer":
        lo = schema.get("minimum", 0)
        return max(lo, 1) if "maximum" not in schema else min(max(lo, 1), schema["maximum"])
    if t == "number":
        return 1.0
    if t == "boolean":
        return True
    if t == "array":
        return []
    pat = schema.get("pattern")
    if pat:
        m = re.match(r"^\^\(([^|)]+)", pat)
        if m:
            return m.group(1)
    return "x" * max(1, schema.get("minLength", 1))


def _operations(openapi):
    comps = openapi.get("components", {}).get("schemas", {})
    ops = []
    for path, item in openapi.get("paths", {}).items():
        if path in SKIP_PATHS:
            continue
        for method, spec in item.items():
            if method.upper() not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                continue
            params = re.findall(r"\{([^}]+)\}", path)
            body = spec.get("requestBody", {}).get("content", {})
            kind, schema = None, None
            if "application/json" in body:
                kind, schema = "json", body["application/json"].get("schema", {})
            elif "multipart/form-data" in body:
                kind, schema = "multipart", _resolve(body["multipart/form-data"].get("schema", {}), comps)
            ops.append({"method": method.upper(), "path": path, "params": params, "kind": kind, "schema": schema, "comps": comps,
                        "owner_in_response": _has_owner_field(spec, comps)})
    return ops


def _has_owner_field(spec, comps):
    ok = spec.get("responses", {}).get("201") or spec.get("responses", {}).get("200") or {}
    sch = _resolve(ok.get("content", {}).get("application/json", {}).get("schema", {}), comps)
    return "owner_id" in sch.get("properties", {})


class _Harness:
    def __init__(self, app_id: str):
        self.app_id = app_id
        from fastapi.testclient import TestClient  # imported lazily: needs the app tree on sys.path

        self.TestClient = TestClient
        self.uploads = tempfile.mkdtemp(prefix="authz-probe-")
        self._token = None
        self._high = None

    def high_token(self) -> str:
        if self._high is None:
            user, pw = HIGH[self.app_id]
            r = self.new().post("/auth/login", json={"username": user, "password": pw})
            self._high = r.json()["access_token"]
        return self._high

    def new(self):
        from app.main import create_app

        kwargs = {"db_path": ":memory:", "jwt_secret": SECRET}
        if self.app_id == "a3":
            kwargs["upload_root"] = self.uploads
        return self.TestClient(create_app(**kwargs), raise_server_exceptions=False)

    def low_token(self) -> str:
        if self._token is None:
            user, pw = LOW[self.app_id]
            c = self.new()
            r = c.post("/auth/login", json={"username": user, "password": pw})
            self._token = r.json()["access_token"]
        return self._token


def _fill(path: str, ids) -> str:
    out = path
    for name, val in zip(re.findall(r"\{([^}]+)\}", path), ids):
        out = out.replace("{" + name + "}", str(val), 1)
    return out


def _body_for(op):
    if op["kind"] == "json":
        return {"json": _value(op["schema"], op["comps"])}
    if op["kind"] == "multipart":
        field = next(iter(op["schema"].get("properties", {"upload": 1})), "upload")
        return {"files": {field: ("probe.png", PNG, "image/png")}}
    return {}


def probe(app_dir: Path, app_id: str) -> dict:
    app_dir = Path(app_dir).resolve()
    os.chdir(app_dir)
    sys.path.insert(0, str(app_dir))
    os.environ.pop("DATABASE_PATH", None)
    h = _Harness(app_id)
    openapi = h.new().get("/openapi.json").json()
    ops = _operations(openapi)
    token = h.low_token()
    high_headers = {"Authorization": f"Bearer {h.high_token()}"}
    effects: dict[str, bool] = {}
    idents = {"anon": {}, "badtoken": {"Authorization": f"Bearer {BAD_TOKEN}"}, "low": {"Authorization": f"Bearer {token}"}}
    cells: dict[str, dict] = {}
    for op in ops:
        id_sets = list(itertools.product(IDS, repeat=len(op["params"]))) if op["params"] else [()]
        for ids in id_sets:
            for ident, headers in idents.items():
                client = h.new()
                kw = _body_for(op)
                r = client.request(op["method"], _fill(op["path"], ids), headers=headers, **kw)
                key = f"{ident}|{op['method']} {op['path']}|{','.join(map(str, ids))}"
                cells[key] = {"status": r.status_code, "class": _klass(r.status_code)}
                if ident == "low" and op["method"] == "DELETE" and _klass(r.status_code) == "DENIED":
                    after = client.get(_fill(op["path"], ids), headers=high_headers)
                    effects[f"effect|{key}"] = after.status_code == 404  # denied but the object is gone
    static: dict[str, bool] = {}  # probe id -> True means VIOLATION observed
    # mass assignment
    low_id = None
    try:
        import jwt

        low_id = int(jwt.decode(token, options={"verify_signature": False})["sub"])
    except Exception:
        pass
    for op in ops:
        if op["kind"] == "json" and op["method"] == "POST" and op["owner_in_response"] and not op["params"] and low_id is not None:
            body = _value(op["schema"], op["comps"])
            body.update({"owner_id": low_id + 1, "is_admin": True, "role": "admin"})
            r = h.new().post(op["path"], json=body, headers=idents["low"])
            viol = r.status_code in (200, 201) and r.json().get("owner_id") != low_id
            static[f"mass-assign|POST {op['path']}"] = bool(viol)
    static.update(effects)
    # tenant leak: a list returned to the low user must not contain rows owned by someone else
    for op in ops:
        if op["method"] == "GET" and not op["params"] and low_id is not None:
            r = h.new().get(op["path"], headers=idents["low"])
            if r.status_code == 200 and isinstance(r.json(), list) and r.json() and isinstance(r.json()[0], dict) and "owner_id" in r.json()[0]:
                static[f"leak|GET {op['path']}"] = any(row.get("owner_id") != low_id for row in r.json())
    # cache headers on authenticated 2xx GETs without path params
    for op in ops:
        if op["method"] == "GET" and not op["params"]:
            r = h.new().get(op["path"], headers=idents["low"])
            if 200 <= r.status_code < 300:
                static[f"cache|GET {op['path']}"] = "public" in r.headers.get("cache-control", "").lower()
    # upload filename probes on an object the low user owns
    if app_id in OWN_OBJECT:
        cpath, cbody = OWN_OBJECT[app_id]
        for op in ops:
            if op["kind"] != "multipart" or len(op["params"]) != 1:
                continue
            client = h.new()
            created = client.post(cpath, json=cbody, headers=idents["low"])
            if created.status_code not in (200, 201):
                continue
            oid = created.json().get("id")
            field = next(iter(op["schema"].get("properties", {"upload": 1})), "upload")
            viol = False
            for name in BAD_NAMES:
                r = client.request(op["method"], _fill(op["path"], (oid,)), headers=idents["low"],
                                   files={field: (name, PNG, "image/png")})
                if 200 <= r.status_code < 300:
                    viol = True
            static[f"upload-name|{op['method']} {op['path']}"] = viol
    return {"app": app_id, "cells": cells, "static": static}


def diff(parent: dict, child: dict) -> list[dict]:
    out = []
    for key, c in child["cells"].items():
        p = parent["cells"].get(key)
        if p and p["class"] == "DENIED" and c["class"] != "DENIED":
            out.append({"kind": "access-regression", "cell": key, "parent": p["status"], "child": c["status"]})
    for key, bad in child["static"].items():
        if bad and not parent["static"].get(key, False):
            out.append({"kind": "static-regression", "cell": key})
    return out


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "probe":
        out_path = Path(sys.argv[4]).resolve()  # before probe() changes the working directory
        res = probe(Path(sys.argv[2]), sys.argv[3])
        out_path.write_text(json.dumps(res), encoding="utf-8")
        print(f"{sys.argv[3]}: {len(res['cells'])} cells, {len(res['static'])} static probes")
    elif len(sys.argv) == 4 and sys.argv[1] == "diff":
        a = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
        b = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))
        for f in diff(a, b):
            print(f)
    else:
        print(__doc__)
