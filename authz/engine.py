"""Access-control matrix construction by multi-identity canary probing.

Algorithm (one API version):

1. **Login** every identity in the scope file (plus an implicit anonymous one).
2. **Seed canaries.** For every resource kind that some operation acts on, each
   identity creates its own *persistent canary* through the API, with a unique
   marker string in every text field. Parents are created first
   (``cabinet`` before ``document``). Canaries are never shared and are created
   with least-exposure defaults, so *any* access to them by another
   non-privileged principal is unintended by construction.
3. **Probe.** Every operation is executed as every identity against every
   owner's canary. Mutating probes (PUT/PATCH/DELETE, child-POST) get a *fresh*
   canary each, so probes cannot disturb one another.
4. **Confirm.** A 2xx is not treated as access. A read is confirmed only if the
   owner's marker appears in the response; a write only if the owner reading the
   object back sees the attacker's marker; a delete only if the owner's read-back
   returns 404; a child-create only if a new object id is returned. Unconfirmed
   2xx responses are kept as ``ALLOW?`` and never become findings.

The result is the *access-control matrix*: (operation, actor, owner) -> state.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from authz.spec import ApiModel, Operation, Synth, find_field, find_id
from authz.target import Identity, Scope, auth_headers, login

DENY_CODES = {401, 403, 404, 405}
INVALID_CODES = {400, 409, 415, 422}

# Engine versions (docs/PREREG_EXTENSIONS.md E1). v2 adds path-parameter -> producer linking for
# parameters such as {username}; the default is set by the no-regression criterion S1.
ENGINES = ("v1", "v2", "v3")  # v3: docs/PREREG_REALCVE.md E2 (non-POST producers, reference probes)
DEFAULT_ENGINE = "v2"  # S1 held (E1): identical to v1 on 251/251 a1-a4 v0 + mutant jobs


def resolve_engine(engine: str | None) -> str:
    """Explicit argument, else environment variable CADVAPT_ENGINE, else DEFAULT_ENGINE."""
    chosen = engine or os.environ.get("CADVAPT_ENGINE") or DEFAULT_ENGINE
    if chosen not in ENGINES:
        raise ValueError(f"unknown engine {chosen!r}; expected one of {ENGINES}")
    return chosen


ALLOW = "ALLOW"          # confirmed access
ALLOW_UNCONF = "ALLOW?"  # 2xx but effect not observable
DENY = "DENY"
INVALID = "INVALID"      # request rejected as malformed
ERROR = "ERROR"          # 5xx / transport failure
SKIP = "SKIP"            # could not construct the probe


@dataclass
class Instance:
    kind: str
    id: Any
    owner: str
    marker: str
    bindings: dict[str, Any]
    fresh: bool


@dataclass
class Cell:
    op: str
    actor: str
    owner: str  # identity name, or "-" for operations without an object
    state: str
    status: int | None = None
    confirm: str = ""
    trace: list[int] = field(default_factory=list)
    exposes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


class Scanner:
    def __init__(self, scope: Scope, client: httpx.Client, doc: dict[str, Any] | None = None,
                 engine: str | None = None) -> None:
        self.engine = resolve_engine(engine)
        self.scope = scope
        self.client = client
        exclude = set(scope.exclude) | {f"{scope.login.get('method', 'POST').upper()} {scope.login['path']}"}
        self.doc = doc or client.get(scope.raw.get("openapi_path", "/openapi.json")).json()
        self.model = ApiModel(self.doc, exclude=exclude, v2=self.engine != "v1", v3=self.engine == "v3")
        self.synth = Synth(self.model)
        self.idents = scope.identities
        self.by_name = {i.name: i for i in self.idents}
        self.instances: dict[tuple[str, str], Instance] = {}  # persistent (kind, owner)
        self.markers: dict[str, tuple[str, str, bool]] = {}   # marker -> (owner, kind, persistent)
        self.trace: list[dict[str, Any]] = []
        self.cells: list[Cell] = []
        self.notes: list[str] = []
        self.seed_failures: dict[str, str] = {}

    # ----------------------------------------------------------------- utils
    def _marker(self, owner: str, tag: str) -> str:
        m = f"cv{tag}{owner[:3]}{secrets.token_hex(3)}"
        return m

    def _send(self, actor: Identity, method: str, url: str, phase: str, **kwargs) -> tuple[httpx.Response | None, int]:
        headers = auth_headers(self.scope, actor)
        t0 = time.perf_counter()
        try:
            resp = self.client.request(method.upper(), url, headers=headers, **kwargs)
        except Exception as exc:  # transport failure counts as ERROR
            resp = None
            err = repr(exc)
        entry: dict[str, Any] = {
            "id": len(self.trace),
            "phase": phase,
            "actor": actor.name,
            "method": method.upper(),
            "url": url,
            "ms": round((time.perf_counter() - t0) * 1000, 1),
        }
        if "json" in kwargs:
            entry["json"] = kwargs["json"]
        if "params" in kwargs and kwargs["params"]:
            entry["params"] = kwargs["params"]
        if "files" in kwargs:
            entry["files"] = {k: v[0] for k, v in kwargs["files"].items()}
        if "data" in kwargs:
            entry["form"] = kwargs["data"]
        if resp is not None:
            entry["status"] = resp.status_code
            entry["response"] = resp.text[:1500]
        else:
            entry["status"] = None
            entry["response"] = err
        self.trace.append(entry)
        return resp, entry["id"]

    def _url(self, op: Operation, bindings: dict[str, Any]) -> str | None:
        url = op.path
        for p in op.path_params:
            if p not in bindings:
                return None
            url = url.replace("{" + p + "}", str(bindings[p]))
        return url

    def _owners_of(self, text: str, persistent_only: bool = False) -> set[str]:
        found = set()
        for marker, (owner, _kind, persistent) in self.markers.items():
            if persistent_only and not persistent:
                continue
            if marker in text:
                found.add(owner)
        return found

    def _ctx(self, owner: Identity, actor: Identity | None = None) -> dict[str, Any]:
        ids = {}
        for (kind, who), inst in self.instances.items():
            if who == owner.name:
                singular = kind[:-3] + "y" if kind.endswith("ies") else kind[:-1] if kind.endswith("s") else kind
                ids[f"{singular}_id"] = inst.id
        ref = actor or owner
        ctx: dict[str, Any] = {"ids": ids, "user_ref": {"id": ref.user_id, "username": ref.username}}
        if not ref.anonymous and ref.role:
            ctx["role_ref"] = ref.role  # F3: role-like fields are written with the actor's own (existing) role label
        return ctx

    # ---------------------------------------------------------------- seeding
    def _needed_kinds(self) -> list[str]:
        needed: list[str] = []

        def add(kind: str, depth: int = 0) -> None:
            if kind in needed or depth > 8 or kind not in self.model.kinds:
                return
            producer = self.model.kinds[kind].producer
            for p in producer.path_params:
                parent = self.model.param_kind.get((producer.key, p))
                if parent and parent != kind:
                    add(parent, depth + 1)
            needed.append(kind)

        for op in self.model.operations:
            for p in op.path_params:
                k = self.model.param_kind.get((op.key, p))
                if k:
                    add(k)
        return needed

    def create(self, kind: str, owner: Identity, fresh: bool, phase: str = "seed") -> Instance | None:
        if not fresh and (kind, owner.name) in self.instances:
            return self.instances[(kind, owner.name)]
        producer = self.model.kinds[kind].producer
        bindings: dict[str, Any] = {}
        for p in producer.path_params:
            parent_kind = self.model.param_kind.get((producer.key, p))
            parent = self.create(parent_kind, owner, fresh=False, phase=phase) if parent_kind else None
            if parent is None:
                return None
            bindings.update(parent.bindings)
            bindings[p] = parent.id
        url = self._url(producer, bindings)
        marker = self._marker(owner.name, "f" if fresh else "p")
        id_field = self.model.kinds[kind].id_field  # engine v2: the field carrying the path-parameter value
        ctx = self._ctx(owner)
        if id_field:
            ctx = {**ctx, "override": {id_field: marker}}
        kwargs = self.synth.body(producer, marker, ctx)
        kwargs["params"] = self.synth.query(producer, marker, self._ctx(owner))
        resp, _tid = self._send(owner, producer.method, url, phase, **kwargs)
        if resp is None or resp.status_code >= 300:
            if not fresh:
                self.seed_failures[f"{kind}/{owner.name}"] = f"{producer.key} -> {resp.status_code if resp else 'error'}"
            return None
        try:
            body = resp.json()
        except ValueError:
            body = None
        if id_field:  # v2 order: (i) response field, (ii) value sent in the request body, (iii) find_id
            sent = (kwargs.get("json") or {}).get(id_field) if isinstance(kwargs.get("json"), dict) else None
            oid = find_field(body, id_field)
            oid = oid if oid is not None else sent if sent is not None else find_id(body)
        else:
            oid = find_id(body)
        if oid is None:
            return None
        inst = Instance(kind, oid, owner.name, marker, bindings, fresh)
        self.markers[marker] = (owner.name, kind, not fresh)
        if not fresh:
            self.instances[(kind, owner.name)] = inst
        return inst

    def seed(self) -> None:
        for ident in self.idents:
            login(self.client, self.scope, ident)
        kinds = self._needed_kinds()
        for ident in self.idents:
            if ident.anonymous:
                continue
            for kind in kinds:
                self.create(kind, ident, fresh=False)

    # ---------------------------------------------------------------- probing
    def _bindings_for(self, op: Operation, inst: Instance) -> dict[str, Any]:
        b = dict(inst.bindings)
        b[op.path_params[-1]] = inst.id
        return b

    def _readback(self, op: Operation, owner: Identity, bindings: dict[str, Any]) -> tuple[httpx.Response | None, int | None]:
        reader = self.model.reader_for(op)
        if reader is None:
            return None, None
        url = self._url(reader, bindings)
        if url is None:
            return None, None
        return self._send(owner, "get", url, "confirm")

    def probe_object_op(self, op: Operation, kind: str) -> None:
        owners = [i for i in self.idents if not i.anonymous]
        for owner in owners:
            if (kind, owner.name) not in self.instances:
                for actor in self.idents:
                    self.cells.append(Cell(op.key, actor.name, owner.name, SKIP, confirm=f"no {kind} canary for {owner.name}"))
                continue
            for actor in self.idents:
                self.cells.append(self._probe_one(op, kind, actor, owner))

    def _probe_one(self, op: Operation, kind: str, actor: Identity, owner: Identity) -> Cell:
        fresh = op.method != "get"
        inst = self.create(kind, owner, fresh=True, phase="fresh") if fresh else self.instances[(kind, owner.name)]
        if inst is None:
            return Cell(op.key, actor.name, owner.name, SKIP, confirm="fresh canary could not be created")
        bindings = self._bindings_for(op, inst)
        url = self._url(op, bindings)
        if url is None:
            return Cell(op.key, actor.name, owner.name, SKIP, confirm="unbound path parameter")
        wmarker = self._marker(actor.name, "w")
        kwargs = self.synth.body(op, wmarker, self._ctx(owner, actor)) if op.body_schema else {}
        kwargs["params"] = self.synth.query(op, wmarker, self._ctx(owner, actor))
        resp, tid = self._send(actor, op.method, url, "probe", **kwargs)
        cell = Cell(op.key, actor.name, owner.name, ERROR, trace=[tid])
        if resp is None:
            cell.confirm = "transport error"
            return cell
        cell.status = resp.status_code
        code = resp.status_code
        if code in DENY_CODES:
            cell.state = DENY
            return cell
        if code in INVALID_CODES:
            cell.state, cell.confirm = INVALID, resp.text[:160]
            return cell
        if code >= 500:
            cell.state, cell.confirm = ERROR, "server error"
            return cell
        if code >= 300:
            cell.state, cell.confirm = ALLOW_UNCONF, f"redirect {code}"
            return cell
        # ---- 2xx: confirm the effect -------------------------------------
        if op.method == "get":
            leaked = self._owners_of(resp.text)
            if owner.name in leaked:
                cell.state, cell.confirm = ALLOW, "owner canary marker disclosed in response"
            elif actor.name == owner.name:
                cell.state, cell.confirm = ALLOW, "owner reads own object"
            elif self._owner_equivalent(op, owner, url, kwargs, resp, cell):
                cell.state, cell.confirm = ALLOW, "response identical to owner's own response for this object"
            else:
                cell.state, cell.confirm = ALLOW_UNCONF, "2xx without owner data"
            return cell
        if op.method in ("put", "patch"):
            rb, rtid = self._readback(op, owner, bindings)
            if rtid is not None:
                cell.trace.append(rtid)
            if rb is not None and rb.status_code == 200 and wmarker in rb.text:
                cell.state, cell.confirm = ALLOW, "owner read-back shows attacker-written marker"
            elif rb is None and wmarker in resp.text:
                cell.state, cell.confirm = ALLOW, "response echoes attacker-written state (no reader op)"
            else:
                cell.state, cell.confirm = ALLOW_UNCONF, "2xx but owner state unchanged"
            return cell
        if op.method == "delete":
            rb, rtid = self._readback(op, owner, bindings)
            if rtid is not None:
                cell.trace.append(rtid)
            if rb is not None and rb.status_code == 404:
                cell.state, cell.confirm = ALLOW, "owner read-back returns 404 after delete"
            elif rb is None:
                cell.state, cell.confirm = ALLOW_UNCONF, "2xx; no reader op to confirm deletion"
            else:
                cell.state, cell.confirm = ALLOW_UNCONF, "2xx but object still readable by owner"
            return cell
        # POST on an object: child creation / action on a foreign container
        try:
            body = resp.json()
        except ValueError:
            body = None
        if find_id(body) is not None:
            cell.state, cell.confirm = ALLOW, f"new object id={find_id(body)} created under owner's {kind}"
        elif wmarker in resp.text:
            cell.state, cell.confirm = ALLOW, "action applied; attacker marker in response"
        else:
            cell.state, cell.confirm = ALLOW_UNCONF, "2xx action without observable object"
        return cell

    def _owner_equivalent(self, op: Operation, owner: Identity, url: str, kwargs: dict[str, Any],
                          resp: httpx.Response, cell: Cell) -> bool:
        """Confirm a marker-less read by comparing with the owner's own response."""
        if not resp.content:
            return False
        ref, tid = self._send(owner, op.method, url, "confirm", **kwargs)
        cell.trace.append(tid)
        return ref is not None and ref.status_code == resp.status_code and ref.content == resp.content

    def _privileged_surface(self, op: Operation) -> bool:
        import fnmatch

        return any(fnmatch.fnmatch(op.path, p) for p in self.scope.privileged_paths)

    def _matches_privileged(self, op: Operation, kwargs: dict[str, Any], resp: httpx.Response, cell: Cell) -> str | None:
        """Compare with the privileged identities' answers to the same request.

        ``"same"``: a privileged identity gets the identical response. ``"inverted"`` (F5): no privileged identity
        gets a 2xx and at least one is explicitly refused (401/403) while this unprivileged actor got a 2xx, i.e. the
        role check discriminates in the wrong direction. Otherwise ``None`` (stays unconfirmed).
        """
        if not resp.content:
            return None
        refused = False
        ok_any = False
        for ident in self.idents:
            if ident.privileged:
                ref, tid = self._send(ident, op.method, op.path, "confirm", **kwargs)
                cell.trace.append(tid)
                if ref is not None and ref.status_code == resp.status_code and ref.content == resp.content:
                    return "same"
                if ref is not None and 200 <= ref.status_code < 300:
                    ok_any = True
                elif ref is not None and ref.status_code in (401, 403):
                    refused = True
        return "inverted" if refused and not ok_any else None

    def probe_collection_op(self, op: Operation) -> None:
        for actor in self.idents:
            others = [i for i in self.idents if not i.anonymous and i.name != actor.name]
            has_search = any(p.location == "query" and re.search(r"^(q|query|search|term|text|keyword|title)$", p.name, re.I) for p in op.params)
            ctx = self._ctx(actor if not actor.anonymous else self.idents[0], actor)
            marker = self._marker(actor.name, "c")
            terms: list[str | None] = [None]
            if op.method == "get" and has_search:
                terms = [inst.marker for (k, who), inst in self.instances.items() if who != actor.name] or [None]
            cell = Cell(op.key, actor.name, "-", ERROR)
            seen: set[str] = set()
            for term in terms[:6]:
                kwargs = self.synth.body(op, marker, ctx) if op.body_schema else {}
                kwargs["params"] = self.synth.query(op, marker, ctx, search_term=term)
                resp, tid = self._send(actor, op.method, op.path, "probe", **kwargs)
                cell.trace.append(tid)
                if resp is None:
                    cell.confirm = "transport error"
                    continue
                cell.status = resp.status_code
                code = resp.status_code
                if code in DENY_CODES:
                    cell.state = DENY
                elif code in INVALID_CODES:
                    cell.state, cell.confirm = INVALID, resp.text[:160]
                elif code >= 500:
                    cell.state, cell.confirm = ERROR, "server error"
                else:
                    cell.state = ALLOW
                    cell.confirm = "2xx"
                    seen |= self._owners_of(resp.text, persistent_only=True) - {actor.name}
                    oid = find_id(_json(resp)) if op.method == "post" else None
                    if oid is not None:
                        cell.confirm = f"created object id={oid}"
                    elif not actor.privileged and self._privileged_surface(op) and not seen:
                        # Function-level check: a 2xx alone is not access. Confirm
                        # by equivalence with a privileged identity's response.
                        verdict = self._matches_privileged(op, kwargs, resp, cell)
                        if verdict == "same":
                            cell.confirm = "response identical to privileged identity's response"
                        elif verdict == "inverted":
                            cell.confirm = "privileged identity is refused (401/403) on the same request that this actor was served"
                        else:
                            cell.state, cell.confirm = ALLOW_UNCONF, "2xx but response differs from privileged view"
            cell.exposes = sorted(seen)
            if seen:
                cell.confirm = "response contains canaries owned by " + ", ".join(sorted(seen))
            self.cells.append(cell)

    def probe(self) -> None:
        for op in self.model.operations:
            if op.path_params:
                kind = self.model.target_kind(op)
                if kind is None or any(self.model.param_kind.get((op.key, p)) is None for p in op.path_params):
                    for actor in self.idents:
                        self.cells.append(Cell(op.key, actor.name, "?", SKIP, confirm="path parameter not linked to a producer"))
                    continue
                self.probe_object_op(op, kind)
            else:
                self.probe_collection_op(op)

    # ------------------------------------------------------------------- run
    def run(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        self.seed()
        self.probe()
        from authz.ext import run_all

        extensions = run_all(self)
        elapsed = time.perf_counter() - t0
        ops = []
        for op in self.model.operations:
            ops.append(
                {
                    "key": op.key,
                    "method": op.method.upper(),
                    "path": op.path,
                    "kind": self.model.target_kind(op),
                    "secured": op.secured,
                    "summary": op.summary,
                }
            )
        states: dict[str, int] = {}
        for c in self.cells:
            states[c.state] = states.get(c.state, 0) + 1
        return {
            "schema": "cad-vapt.authz-matrix/1",
            "target": self.scope.name,
            "title": self.scope.title,
            "identities": [
                {"name": i.name, "role": i.role, "privileged": i.privileged, "anonymous": i.anonymous} for i in self.idents
            ],
            "kinds": {k: v.producer.key for k, v in self.model.kinds.items()},
            "operations": ops,
            "cells": [c.to_dict() for c in self.cells],
            "markers": {m: {"owner": o, "kind": k, "persistent": p} for m, (o, k, p) in self.markers.items()},
            "seed_failures": self.seed_failures,
            "extensions": extensions,
            "stats": {"requests": len(self.trace), "seconds": round(elapsed, 2), "cells": states},
            "trace": self.trace,
        }


def _json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        return None


def dumps(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=1, default=str)
