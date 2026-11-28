"""Scope file loading and target transports.

A *scope file* is what a pentest engagement hands the tester: the base URL,
test accounts per role, how to log in, and which paths are privileged
surfaces. The engine never reads application source code.

Two transports share one interface (an ``httpx.Client``):

* ``live``: real HTTP to a running service (``--base-url http://127.0.0.1:8000``);
* ``inproc``: the ASGI app is booted in this process from an app directory with
  a fresh temporary database. Used for the large batch study, where hundreds of
  versions are scanned. The engine code path is identical.
"""

from __future__ import annotations

import importlib
import sqlite3
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import yaml


@dataclass
class Identity:
    name: str
    username: str | None = None
    password: str | None = None
    role: str = "anonymous"
    privileged: bool = False
    token: str | None = None
    user_id: Any = None

    @property
    def anonymous(self) -> bool:
        return self.username is None


@dataclass
class Scope:
    name: str
    title: str
    app_dir: Path | None
    factory: str | None
    factory_kwargs: dict[str, Any]
    login: dict[str, Any]
    whoami: str | None
    identities: list[Identity]
    privileged_paths: list[str]
    public_paths: list[str]
    exclude: set[str]
    provision: dict[str, Any] | None
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        path = Path(path)
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        root = path.resolve().parents[2]  # configs/targets/x.yaml -> repo root
        ids = [Identity(**i) for i in data.get("identities", [])]
        ids.append(Identity(name="anonymous"))
        app_dir = data.get("app_dir")
        return cls(
            name=data["name"],
            title=data.get("title", data["name"]),
            app_dir=(root / app_dir) if app_dir else None,
            factory=data.get("factory"),
            factory_kwargs=data.get("factory_kwargs", {}),
            login=data["login"],
            whoami=data.get("whoami"),
            identities=ids,
            privileged_paths=data.get("privileged_paths", []),
            public_paths=data.get("public_paths", []),
            exclude=set(data.get("exclude", [])),
            provision=data.get("provision"),
            raw=data,
        )


def _fill(template: Any, values: dict[str, Any]) -> Any:
    if isinstance(template, str):
        out = template
        for k, v in values.items():
            out = out.replace("{" + k + "}", str(v))
        return out
    if isinstance(template, dict):
        return {k: _fill(v, values) for k, v in template.items()}
    if isinstance(template, list):
        return [_fill(v, values) for v in template]
    return template


def _resolve(dotted: str):
    module, _, attr = dotted.partition(":")
    return getattr(importlib.import_module(module), attr)


def boot_inproc(scope: Scope, app_dir: Path | None = None) -> tuple[httpx.Client, Any]:
    """Import the ASGI app from ``app_dir`` with a fresh DB and test accounts."""
    from fastapi.testclient import TestClient

    app_dir = Path(app_dir or scope.app_dir).resolve()
    for name in list(sys.modules):
        if name == "app" or name.startswith("app."):
            del sys.modules[name]
    sys.path.insert(0, str(app_dir))
    work = Path(tempfile.mkdtemp(prefix="cadvapt-"))
    db = work / "target.db"
    kwargs = _fill(scope.factory_kwargs, {"db": db, "tmp": work, "secret": "cadvapt-scan-secret-" + "k" * 24})
    factory = _resolve(scope.factory)
    application = factory(**kwargs)
    if scope.provision:
        provision_accounts(scope, db)
    client = TestClient(application, base_url="http://target.local", raise_server_exceptions=False)
    client.__enter__()
    client.cadvapt_db = db  # used only by the white-box truth oracle
    return client, application


def provision_accounts(scope: Scope, db: Path) -> None:
    """Create additional test accounts, as a client would before an engagement."""
    spec = scope.provision or {}
    hash_fn = _resolve(spec["hash"])
    conn = sqlite3.connect(db)
    try:
        for username, password, role in spec.get("users", []):
            conn.execute(spec["sql"], (username, hash_fn(password), role))
        conn.commit()
    finally:
        conn.close()


def live_client(base_url: str) -> httpx.Client:
    return httpx.Client(base_url=base_url.rstrip("/"), timeout=20.0)


def login(client: httpx.Client, scope: Scope, ident: Identity) -> None:
    if ident.anonymous:
        return
    spec = scope.login
    values = {"username": ident.username, "password": ident.password}
    kwargs = {}
    if "json" in spec:
        kwargs["json"] = _fill(spec["json"], values)
    if "form" in spec:
        kwargs["data"] = _fill(spec["form"], values)
    resp = client.request(spec.get("method", "POST"), spec["path"], **kwargs)
    if resp.status_code >= 300:
        raise RuntimeError(f"login failed for {ident.name}: {resp.status_code} {resp.text[:200]}")
    token: Any = resp.json()
    for part in spec.get("token_path", "access_token").split("."):
        token = token[part]
    ident.token = token
    if scope.whoami:
        me = client.get(scope.whoami, headers=auth_headers(scope, ident))
        if me.status_code == 200:
            body = me.json()
            ident.user_id = body.get("id", body.get("user_id"))


def auth_headers(scope: Scope, ident: Identity) -> dict[str, str]:
    if ident.anonymous or not ident.token:
        return {}
    name, _, value = scope.login.get("header", "Authorization: Bearer {token}").partition(":")
    return {name.strip(): value.strip().replace("{token}", ident.token)}
