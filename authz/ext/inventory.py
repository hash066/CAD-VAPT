"""API9:2023 improper inventory management: shadow (R8) and zombie (R9) operations.

An *undocumented* operation is a (method, path template) the target serves but
its OpenAPI document does not list. Being undocumented is not by itself an
access-control failure, so this probe reports nothing on discovery alone. It
re-runs the core engine's effect-confirmed matrix (actor x owner canaries) on
every discovered operation and reports only confirmed cross-identity access:

* **R8 shadow operation** (CWE-1059, API9:2023): an operation absent from the
  OpenAPI document gives a non-privileged or anonymous identity *confirmed*
  access to another identity's canary, or to a privileged surface of the scope
  (response identical to the privileged identity's response).
* **R9 zombie operation** (CWE-1059, API9:2023): an operation documented in the
  parent version, absent from the child's document, still served by the child
  with the same kind of confirmed access. ``run(scanner)`` sees one version only,
  so R9 comes from :func:`zombies` / :func:`with_zombies`, called with two
  versions (see ``docs/ext/inventory.md`` for the ``oracles.diff`` hook).

Discovery is derived from the spec, not from a wordlist:

1. *black-box, undocumented methods*: every documented path is sent every
   method it does not document (anonymous, placeholder ids, so nothing is
   touched). ``405`` means the router knows the path but not the method; any
   other answer means some route serves it.
2. *black-box, structural variants*: each documented path gets a few siblings
   (version / ``internal`` / ``debug`` / privileged-segment prefixes, ``all`` /
   ``export`` / ``raw`` style suffixes, version swaps). Each shape is compared
   with a *control* request in which the inserted word is a random token, so a
   variant that a documented template captures (``/notes/export`` hitting
   ``/notes/{note_id}``) is not mistaken for a new route.
3. *grey-box (optional)*: when the in-process ASGI app is reachable through the
   scanner's client, its route table is listed and every route missing from
   the OpenAPI document (``include_in_schema=False``) becomes a candidate; its
   request schema is regenerated from the route object.

Every discovered operation records which mode found it (``stats.operations``).
Mode is chosen by ``CADVAPT_INVENTORY_MODE`` (``both`` | ``blackbox`` |
``greybox``) or ``inventory: {mode: ...}`` in the scope file; default ``both``.
"""

from __future__ import annotations

import ast
import builtins
import copy
import fnmatch
import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from authz.spec import HTTP_METHODS, ApiModel, Operation, Param, Synth, find_id

NAME = "inventory"
CWE = "CWE-1059"
OWASP = "API9:2023"
RULES = {
    "R8": (CWE, OWASP, "Shadow operation: an operation absent from the OpenAPI document gives a non-privileged "
                       "or anonymous identity confirmed access to another identity's canary or a privileged surface"),
    "R9": (CWE, OWASP, "Zombie operation: an operation documented in the parent version and removed from the "
                       "child's document is still served with confirmed cross-identity access"),
}

PHASE = "inventory"
PREFIXES = ("internal", "debug", "v1", "v2", "api", "legacy")
SUFFIXES = ("all", "export", "internal", "debug", "raw")
# F4: fixed, generic top-level operational names (debug/admin/monitoring endpoints, OWASP API9). Same for every target.
BARE_PATHS = ("/debug", "/internal", "/admin", "/metrics", "/status", "/health")
MUTATING = ("post", "put", "patch", "delete")
PLACEHOLDER_ID = "987654321"
MAX_REQUESTS = 400  # hard stop for one scan (typical: 100-200)

DENY_CODES = {401, 403, 404, 405}
INVALID_CODES = {400, 409, 415, 422}
ALLOW, ALLOW_UNCONF, DENY, INVALID, ERROR, SKIP = "ALLOW", "ALLOW?", "DENY", "INVALID", "ERROR", "SKIP"


# ------------------------------------------------------------------ helpers
def norm_path(path: str) -> str:
    """Template with parameter names erased: ``/a/{x}/b`` -> ``/a/{}/b``."""
    return re.sub(r"{[^}]+}", "{}", path.rstrip("/") or "/")


def norm_key(key: str) -> str:
    method, _, path = key.partition(" ")
    return f"{method.upper()} {norm_path(path)}"


def _segs(path: str) -> list[str]:
    return [s for s in path.strip("/").split("/") if s]


def _join(segs: list[str]) -> str:
    return "/" + "/".join(segs)


def _params(path: str) -> list[str]:
    return re.findall(r"{([^}]+)}", path)


def _fill(path: str, bindings: dict[str, Any]) -> str:
    for k, v in bindings.items():
        path = path.replace("{" + k + "}", str(v))
    return path


def _bind(params: list[str], inst: Any) -> dict[str, Any] | None:
    """Bind a template's parameters to an instance: last = object, rest = parents."""
    if not params:
        return {}
    out = {params[-1]: inst.id}
    parents = list(inst.bindings.values())
    for i, p in enumerate(params[:-1]):
        if p in inst.bindings:
            out[p] = inst.bindings[p]
        elif i < len(parents):
            out[p] = parents[i]
        else:
            return None
    return out


def _fingerprint(resp: Any, words: list[str]) -> tuple[Any, str]:
    """Status plus body with the varied path word echoes erased."""
    if resp is None:
        return (None, "")
    text = resp.text
    for w in words:
        if w:
            text = text.replace(f'"{w}"', '"{}"').replace(f"/{w}", "/{}")
    return (resp.status_code, text)


def _mode(scanner: Any) -> tuple[bool, bool]:
    raw = (getattr(scanner.scope, "raw", None) or {}).get("inventory") or {}
    mode = (os.environ.get("CADVAPT_INVENTORY_MODE") or raw.get("mode") or "both").lower()
    return mode in ("both", "blackbox"), mode in ("both", "greybox")


def _is_scanner(obj: Any) -> bool:
    return hasattr(obj, "_send") and hasattr(obj, "model") and hasattr(obj, "trace")


def _asgi_app(client: Any) -> Any:
    """The in-process ASGI app behind a TestClient / ASGITransport, if any."""
    for start in (getattr(client, "app", None), getattr(getattr(client, "_transport", None), "app", None)):
        app = start
        for _ in range(12):
            if app is None:
                break
            if isinstance(getattr(app, "routes", None), list):
                return app
            app = getattr(app, "app", None)
    return None


def _route_table(app: Any, prefix: str = "", depth: int = 0):
    for r in list(getattr(app, "routes", None) or []):
        methods = getattr(r, "methods", None)
        path = getattr(r, "path_format", None) or getattr(r, "path", None)
        if methods and path:
            yield r, prefix + path, methods
        elif depth < 4 and isinstance(getattr(r, "routes", None), list):  # Mount / Router
            yield from _route_table(r, prefix + (getattr(r, "path", "") or ""), depth + 1)


@dataclass
class Candidate:
    method: str                       # lower case
    path: str                         # template
    base: str | None = None           # documented template it was derived from
    found_by: set[str] = field(default_factory=set)
    status: int | None = None         # discovery answer
    schema_op: Operation | None = None
    schema_synth: Synth | None = None

    @property
    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"


# ------------------------------------------------------------------- probe
class _Probe:
    def __init__(self, scanner: Any) -> None:
        from authz.target import Identity

        self.s = scanner
        self.n0 = len(scanner.trace)
        self.model: ApiModel = scanner.model
        doc_paths = (scanner.doc or {}).get("paths") or {}
        self.doc_keys = {norm_key(f"{m} {p}") for p, item in doc_paths.items() for m in item if m in HTTP_METHODS}
        self.doc_norm = {norm_path(p): p for p in doc_paths}
        self.doc_methods = {norm_path(p): {m for m in item if m in HTTP_METHODS} for p, item in doc_paths.items()}
        self.idents = list(scanner.idents)
        self.anon = next((i for i in self.idents if i.anonymous), None) or Identity(name="anonymous")
        owners = [i for i in self.idents if not i.anonymous]
        with_canary = [i for i in owners if any(who == i.name for (_k, who) in scanner.instances)]
        unpriv = [i for i in with_canary if not i.privileged]
        self.disc = (unpriv or with_canary or owners or [self.anon])[0]
        self.tok = "cvz" + secrets.token_hex(4)
        self.controls: dict[tuple[str, str, str], tuple[Any, str]] = {}
        self.notes: list[str] = []
        self.truncated = False
        self.candidates_sent = 0

    # ---------------------------------------------------------------- utils
    def left(self) -> bool:
        if len(self.s.trace) - self.n0 >= MAX_REQUESTS:
            self.truncated = True
            return False
        return True

    def send(self, actor: Any, method: str, url: str, **kw: Any):
        return self.s._send(actor, method, url, phase=PHASE, **kw)

    def control(self, method: str, url: str, actor: Any) -> tuple[Any, str]:
        key = (method, url, actor.name)
        if key not in self.controls:
            resp, _ = self.send(actor, method, url)
            self.controls[key] = _fingerprint(resp, [self.tok])
        return self.controls[key]

    def _kind(self, op: Operation) -> str | None:
        params = op.path_params
        return self.model.kind_for_param(op, params[-1]) if params else None

    def bound(self, template: str, who: Any | None) -> str:
        """Concrete URL: params bound to ``who``'s persistent canary, else placeholders."""
        params = _params(template)
        if not params:
            return template
        if who is not None and not who.anonymous:
            kind = self._kind(Operation("get", template, [], None, None, False, "x"))
            inst = self.s.instances.get((kind, who.name)) if kind else None
            b = _bind(params, inst) if inst is not None else None
            if b is not None:
                return _fill(template, b)
        return _fill(template, {p: PLACEHOLDER_ID for p in params})

    def privileged(self, path: str, base: str | None) -> bool:
        pats = list(getattr(self.s.scope, "privileged_paths", []) or [])

        def hit(p: str) -> bool:
            return any(fnmatch.fnmatch(p, g) or fnmatch.fnmatch(p, "*" + g) for g in pats)

        return hit(path) or (base is not None and hit(base))

    def owners_of(self, text: str, persistent_only: bool = False) -> set[str]:
        return {o for m, (o, _k, pers) in self.s.markers.items() if (pers or not persistent_only) and m in text}

    # ------------------------------------------------------------ discovery
    def prefixes(self) -> list[str]:
        words = list(PREFIXES)
        for pat in getattr(self.s.scope, "privileged_paths", []) or []:
            segs = _segs(pat)
            if segs and re.fullmatch(r"[A-Za-z0-9_\-]+", segs[0]) and segs[0] not in words:
                words.append(segs[0])
        return words

    def variants(self, path: str, prefixes: list[str]) -> list[tuple[str, str, Any]]:
        """(how, word, transform) where transform(segments, word) -> segments."""
        segs = _segs(path)
        out: list[tuple[str, str, Any]] = []
        for w in prefixes:
            if not segs or segs[0] != w:
                out.append(("prefix", w, lambda s, x: [x] + s))
        for w in SUFFIXES:
            if not segs or segs[-1] != w:
                out.append(("suffix", w, lambda s, x: s + [x]))
        for i, sg in enumerate(segs):
            m = re.fullmatch(r"v(\d+)", sg)
            if m:
                n = int(m.group(1))
                for alt in sorted({f"v{n - 1}" if n > 1 else "", f"v{n + 1}"} - {""}):
                    out.append(("version", alt, lambda s, x, i=i: s[:i] + [x] + s[i + 1:]))
        return [v for v in out if norm_path(_join(v[2](segs, v[1]))) not in self.doc_norm]

    def blackbox(self) -> dict[str, Candidate]:
        found: dict[str, Candidate] = {}

        def add(method: str, template: str, base: str, how: str, status: int | None) -> None:
            c = found.setdefault(norm_key(f"{method} {template}"), Candidate(method, template, base))
            c.found_by.add(how)
            c.status = c.status if c.status is not None else status

        paths = sorted({op.path for op in self.model.operations})
        prefixes = self.prefixes()
        for path in paths:
            documented = self.doc_methods.get(norm_path(path), set())
            placeholder = self.bound(path, None)
            for m in HTTP_METHODS:  # 1) undocumented methods on a documented path
                if m in documented or not self.left():
                    continue
                resp, _ = self.send(self.anon, m, placeholder)
                self.candidates_sent += 1
                if resp is not None and resp.status_code != 405:
                    add(m, path, path, "blackbox:method", resp.status_code)
            own_segs = _segs(self.bound(path, self.disc))
            ph_segs = _segs(placeholder)
            tsegs = _segs(path)
            for how, word, tf in self.variants(path, prefixes):  # 2) structural variants
                if not self.left():
                    break
                template = _join(tf(tsegs, word))
                ctrl = self.control("get", _join(tf(own_segs, self.tok)), self.disc)
                resp, _ = self.send(self.disc, "get", _join(tf(own_segs, word)))
                self.candidates_sent += 1
                if resp is None or _fingerprint(resp, [word]) == ctrl:
                    continue  # indistinguishable from a path nobody serves
                tag = f"blackbox:{how}:{word}"
                if resp.status_code != 405:
                    add("get", template, path, tag, resp.status_code)
                for m in MUTATING:  # the path exists: which methods does it serve?
                    if not self.left():
                        break
                    r, _ = self.send(self.anon, m, _join(tf(ph_segs, word)))
                    if r is None or r.status_code == 405:
                        continue
                    if _fingerprint(r, [word]) == self.control(m, _join(tf(ph_segs, self.tok)), self.anon):
                        continue
                    add(m, template, path, tag, r.status_code)
        for bare in BARE_PATHS:  # 3) bare well-known paths (F4), compared with a random-token control
            word = bare.strip("/")
            if not self.left():
                break
            if norm_path(bare) in self.doc_norm:
                continue
            ctrl = self.control("get", "/" + self.tok, self.disc)
            resp, _ = self.send(self.disc, "get", bare)
            self.candidates_sent += 1
            if resp is None or _fingerprint(resp, [word]) == ctrl:
                continue
            tag = f"blackbox:bare:{word}"
            if resp.status_code != 405:
                add("get", bare, bare, tag, resp.status_code)
            for m in MUTATING:
                if not self.left():
                    break
                r, _ = self.send(self.anon, m, bare)
                if r is None or r.status_code == 405:
                    continue
                if _fingerprint(r, [word]) == self.control(m, "/" + self.tok, self.anon):
                    continue
                add(m, bare, bare, tag, r.status_code)
        return found

    def greybox(self) -> dict[str, Candidate] | None:
        app = _asgi_app(self.s.client)
        if app is None:
            return None
        builtin = {getattr(app, a, None) for a in ("openapi_url", "docs_url", "redoc_url",
                                                   "swagger_ui_oauth2_redirect_url")} - {None}
        hidden: list[tuple[str, str, Any]] = []
        for route, path, methods in _route_table(app):
            module = getattr(getattr(route, "endpoint", None), "__module__", "") or ""
            if path in builtin or module.startswith(("fastapi.", "starlette.")):
                continue
            for m in sorted(methods):
                m = m.lower()
                if m in HTTP_METHODS and norm_key(f"{m} {path}") not in self.doc_keys:
                    hidden.append((m, path, route))
        hmodel = None
        try:
            from fastapi.openapi.utils import get_openapi

            copies, seen = [], set()
            for _m, _p, r in hidden:
                if id(r) not in seen and hasattr(r, "body_field"):
                    seen.add(id(r))
                    c = copy.copy(r)
                    c.include_in_schema = True
                    copies.append(c)
            if copies:
                hmodel = ApiModel(get_openapi(title="cad-vapt hidden routes", version="0", routes=copies))
        except Exception as exc:  # schema regeneration is best effort
            self.notes.append(f"grey-box schema regeneration failed: {exc!r}")
        found: dict[str, Candidate] = {}
        for m, path, _r in hidden:
            c = found.setdefault(norm_key(f"{m} {path}"), Candidate(m, path, self.derive_base(path)))
            c.found_by.add("greybox:route-table")
            if hmodel is not None:
                op = next((o for o in hmodel.operations if o.method == m and o.path == path), None)
                if op is not None:
                    c.schema_op, c.schema_synth = op, Synth(hmodel)
        return found

    def derive_base(self, path: str) -> str | None:
        """Longest documented template contained (contiguously) in ``path``."""
        segs = _segs(norm_path(path))
        best: tuple[int, str] | None = None
        for npath, original in self.doc_norm.items():
            ds = _segs(npath)
            if not ds or len(ds) > len(segs):
                continue
            for i in range(len(segs) - len(ds) + 1):
                if segs[i:i + len(ds)] == ds and (best is None or len(ds) > best[0]):
                    best = (len(ds), original)
        return best[1] if best else None

    def exists(self, method: str, template: str) -> tuple[bool, int | None]:
        """Is (method, template) served? Used for parent-documented (zombie) operations."""
        safe = method == "get"
        who = self.disc if safe else self.anon
        url = self.bound(template, who)
        resp, _ = self.send(who, method, url)
        if resp is None or resp.status_code == 405:
            return False, resp.status_code if resp is not None else None
        segs, tsegs = _segs(url), _segs(template)
        lits = [i for i, t in enumerate(tsegs) if not t.startswith("{")]
        if not lits:
            return resp.status_code not in (404, 405), resp.status_code
        i = lits[-1]
        ctrl = self.control(method, _join(segs[:i] + [self.tok] + segs[i + 1:]), who)
        return _fingerprint(resp, [segs[i]]) != ctrl, resp.status_code

    # ------------------------------------------------------------ judgement
    def borrow(self, method: str, base: str | None) -> Operation | None:
        if base is None:
            return None
        ops = [o for o in self.model.operations if norm_path(o.path) == norm_path(base)]
        for m in [method] + {"patch": ["put"], "put": ["patch"]}.get(method, []):
            for o in ops:
                if o.method == m:
                    return o
        return None

    def operation(self, c: Candidate) -> tuple[Operation, Synth, str]:
        if c.schema_op is not None and c.schema_synth is not None:
            return c.schema_op, c.schema_synth, "greybox"
        lender = self.borrow(c.method, c.base)
        params = [Param(p, "path", True, {"type": "integer"}) for p in _params(c.path)]
        if lender is not None:
            params += [p for p in lender.params if p.location == "query"]
        op = Operation(c.method, c.path, params, lender.body_schema if lender else None,
                       lender.content_type if lender else None, False, f"inventory:{c.key}", "undocumented")
        return op, self.s.synth, f"borrowed:{lender.key}" if lender else "none"

    def reader(self, kind: str) -> Operation | None:
        cands = [o for o in self.model.operations
                 if o.method == "get" and o.path_params and self.model.target_kind(o) == kind]
        return min(cands, key=lambda o: (len(_segs(o.path)), o.path)) if cands else None

    def judge(self, c: Candidate) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        op, synth, schema = self.operation(c)
        entry: dict[str, Any] = {"op": c.key, "found_by": sorted(c.found_by), "base": c.base, "status": c.status,
                                 "schema": schema, "privileged_surface": self.privileged(op.path, c.base)}
        cells: list[dict[str, Any]] = []
        kind = None
        if op.path_params:
            kind = self._kind(op)
            if kind is None:
                entry.update(verdict="skipped", reason="path parameter not linked to a producer", cells=[])
                return entry, []
            for owner in [i for i in self.idents if not i.anonymous]:
                if (kind, owner.name) not in self.s.instances:
                    continue
                for actor in self.idents:
                    if not self.left():
                        break
                    cells.append(self.object_cell(op, synth, kind, actor, owner))
        else:
            cells = self.collection_cells(op, synth, entry["privileged_surface"])
        entry["kind"] = kind
        by_name = {i.name: i for i in self.idents}
        violations = [cl for cl in cells if cl["state"] == ALLOW and self.violation(cl, by_name)]
        cross = [cl for cl in cells if self.cross(cl, by_name)]
        if violations:
            verdict = "vulnerable"
        elif not cells:
            verdict = "skipped"
        elif cross and all(cl["state"] in (DENY, INVALID) for cl in cross):
            verdict = "protected"
        else:
            verdict = "unconfirmed"
        entry["verdict"] = verdict
        entry["cells"] = [{k: cl[k] for k in ("actor", "owner", "state", "status", "confirm")} for cl in cells]
        for cl in violations:
            cl["kind"] = kind
        return entry, violations

    @staticmethod
    def cross(cell: dict[str, Any], by_name: dict[str, Any]) -> bool:
        actor = by_name.get(cell["actor"])
        if actor is None or actor.privileged:
            return False
        return actor.anonymous or cell["owner"] == "-" or cell["owner"] != cell["actor"]

    @staticmethod
    def violation(cell: dict[str, Any], by_name: dict[str, Any]) -> bool:
        actor = by_name.get(cell["actor"])
        if actor is None or actor.privileged:
            return False
        if cell["owner"] == "-":
            return bool(cell.get("exposes")) or bool(cell.get("priv_equal"))
        return actor.anonymous or cell["owner"] != cell["actor"]

    def object_cell(self, op: Operation, synth: Synth, kind: str, actor: Any, owner: Any) -> dict[str, Any]:
        s = self.s
        cell: dict[str, Any] = {"op": op.key, "actor": actor.name, "owner": owner.name, "state": ERROR,
                                "status": None, "confirm": "", "trace": []}
        fresh = op.method != "get"
        inst = s.create(kind, owner, fresh=True, phase=PHASE) if fresh else s.instances[(kind, owner.name)]
        if inst is None:
            cell.update(state=SKIP, confirm="fresh canary could not be created")
            return cell
        b = _bind(op.path_params, inst)
        if b is None:
            cell.update(state=SKIP, confirm="unbound path parameter")
            return cell
        url = _fill(op.path, b)
        wmarker = s._marker(actor.name, "w")
        ctx = s._ctx(owner, actor)
        kwargs = synth.body(op, wmarker, ctx) if op.body_schema else {}
        kwargs["params"] = synth.query(op, wmarker, ctx)
        resp, tid = self.send(actor, op.method, url, **kwargs)
        cell["trace"].append(tid)
        if resp is None:
            cell["confirm"] = "transport error"
            return cell
        code = cell["status"] = resp.status_code
        if code in DENY_CODES:
            cell["state"] = DENY
            return cell
        if code in INVALID_CODES:
            cell.update(state=INVALID, confirm=resp.text[:160])
            return cell
        if code >= 500:
            cell.update(state=ERROR, confirm="server error")
            return cell
        if code >= 300:
            cell.update(state=ALLOW_UNCONF, confirm=f"redirect {code}")
            return cell
        if op.method == "get":
            if owner.name in self.owners_of(resp.text):
                cell.update(state=ALLOW, confirm="owner canary marker disclosed in response")
            elif actor.name == owner.name:
                cell.update(state=ALLOW, confirm="owner reads own object")
            elif resp.content and self.owner_equivalent(owner, op.method, url, kwargs, resp, cell):
                cell.update(state=ALLOW, confirm="response identical to owner's own response for this object")
            else:
                cell.update(state=ALLOW_UNCONF, confirm="2xx without owner data")
            return cell
        reader = self.reader(kind)
        rb = None
        if reader is not None:
            rb_b = _bind(reader.path_params, inst)
            if rb_b is not None:
                rb, rtid = self.send(owner, "get", _fill(reader.path, rb_b))
                cell["trace"].append(rtid)
        if op.method in ("put", "patch"):
            if rb is not None and rb.status_code == 200 and wmarker in rb.text:
                cell.update(state=ALLOW, confirm="owner read-back (documented reader) shows attacker-written marker")
            elif rb is None and wmarker in resp.text:
                cell.update(state=ALLOW, confirm="response echoes attacker-written state (no documented reader)")
            else:
                cell.update(state=ALLOW_UNCONF, confirm="2xx but owner state unchanged")
            return cell
        if op.method == "delete":
            if rb is not None and rb.status_code == 404:
                cell.update(state=ALLOW, confirm="owner read-back (documented reader) returns 404 after delete")
            else:
                cell.update(state=ALLOW_UNCONF, confirm="2xx but deletion not observable")
            return cell
        try:
            body = resp.json()
        except ValueError:
            body = None
        if find_id(body) is not None:
            cell.update(state=ALLOW, confirm=f"new object id={find_id(body)} created under owner's {kind}")
        elif wmarker in resp.text:
            cell.update(state=ALLOW, confirm="action applied; attacker marker in response")
        else:
            cell.update(state=ALLOW_UNCONF, confirm="2xx action without observable object")
        return cell

    def owner_equivalent(self, owner: Any, method: str, url: str, kwargs: dict[str, Any], resp: Any,
                         cell: dict[str, Any]) -> bool:
        ref, tid = self.send(owner, method, url, **kwargs)
        cell["trace"].append(tid)
        return ref is not None and ref.status_code == resp.status_code and ref.content == resp.content

    def collection_cells(self, op: Operation, synth: Synth, privileged: bool) -> list[dict[str, Any]]:
        s = self.s
        order = sorted(self.idents, key=lambda i: (not i.anonymous, i.privileged))
        named = [i for i in self.idents if not i.anonymous]
        priv_ref: dict[str, tuple[int, bytes]] = {}
        cells = []
        for actor in order:
            if not self.left():
                break
            ctx = s._ctx(actor if not actor.anonymous else (named[0] if named else actor), actor)
            marker = s._marker(actor.name, "c")
            kwargs = synth.body(op, marker, ctx) if op.body_schema else {}
            kwargs["params"] = synth.query(op, marker, ctx)
            resp, tid = self.send(actor, op.method, op.path, **kwargs)
            cell: dict[str, Any] = {"op": op.key, "actor": actor.name, "owner": "-", "state": ERROR,
                                    "status": None, "confirm": "", "trace": [tid], "exposes": []}
            cells.append(cell)
            if resp is None:
                cell["confirm"] = "transport error"
                continue
            code = cell["status"] = resp.status_code
            if code in DENY_CODES:
                cell["state"] = DENY
                continue
            if code in INVALID_CODES:
                cell.update(state=INVALID, confirm=resp.text[:160])
                continue
            if code >= 500:
                cell.update(state=ERROR, confirm="server error")
                continue
            if code >= 300:
                cell.update(state=ALLOW_UNCONF, confirm=f"redirect {code}")
                continue
            exposes = sorted(self.owners_of(resp.text, persistent_only=True) - {actor.name})
            cell["exposes"] = exposes
            if exposes:
                cell.update(state=ALLOW, confirm="response contains canaries owned by " + ", ".join(exposes))
            elif actor.privileged:
                cell.update(state=ALLOW, confirm="2xx (privileged identity)")
            elif privileged and op.method == "get" and resp.content:
                for ident in [i for i in self.idents if i.privileged]:
                    if ident.name not in priv_ref:
                        ref, rtid = self.send(ident, op.method, op.path, **kwargs)
                        cell["trace"].append(rtid)
                        priv_ref[ident.name] = (ref.status_code, ref.content) if ref is not None else (0, b"")
                    if priv_ref[ident.name] == (resp.status_code, resp.content):
                        cell.update(state=ALLOW, priv_equal=True,
                                    confirm=f"response identical to privileged identity {ident.name}'s response")
                        break
                else:
                    cell.update(state=ALLOW_UNCONF, confirm="2xx but response differs from privileged view")
            else:
                oid = find_id(_json(resp)) if op.method == "post" else None
                cell.update(state=ALLOW_UNCONF, confirm=f"created own object id={oid}" if oid is not None
                            else "2xx without other identities' data")
        return cells

    # -------------------------------------------------------------- reports
    def finding(self, rule: str, entry: dict[str, Any], cell: dict[str, Any], parent_key: str | None = None
                ) -> list[dict[str, Any]]:
        by_name = {i.name: i for i in self.idents}
        actor = by_name[cell["actor"]]
        method, _, path = entry["op"].partition(" ")
        write = method != "GET"
        sev = "critical" if actor.anonymous or write else "high"
        kind = cell.get("kind") or "object"
        modes = ", ".join(entry["found_by"])
        if rule == "R9":
            head = f"Zombie operation {entry['op']}"
            why = (f"{parent_key or entry['op']} is documented in the parent version, absent from this version's "
                   f"OpenAPI document, and still served (found by {modes})")
        else:
            head = f"Shadow operation {entry['op']}"
            why = f"{entry['op']} is not in the OpenAPI document (found by {modes}" + (
                f"; derived from {entry['base']})" if entry.get("base") else ")")
        role = "anonymous" if actor.anonymous else actor.role
        out = []
        if cell["owner"] != "-":
            verb = "modify" if write else "read"
            out.append({"owner": cell["owner"],
                        "title": f"{head}: {actor.name} can {method} {path} on {cell['owner']}'s {kind}",
                        "detail": f"{why}. {actor.name} ({role}) could {verb} {cell['owner']}'s canary: {cell['confirm']}."})
        elif cell.get("exposes"):
            for victim in cell["exposes"]:
                out.append({"owner": victim, "title": f"{head} exposes other identities' data to {actor.name}",
                            "detail": f"{why}. Response to {actor.name} ({role}) contained canaries of {victim}."})
        else:
            sev = "critical" if actor.anonymous else "high"
            out.append({"owner": "-", "title": f"{head}: privileged surface reachable by {actor.name}",
                        "detail": f"{why}. {actor.name} ({role}) got the privileged view: {cell['confirm']}."})
        for f in out:
            f.update(rule=rule, cwe=CWE, owasp=OWASP, severity=sev, op=entry["op"], actor=actor.name,
                     confirm=cell["confirm"], trace=list(cell["trace"]))
        return out


def _json(resp: Any) -> Any:
    try:
        return resp.json()
    except ValueError:
        return None


# --------------------------------------------------------------------- run
def run(scanner: Any) -> dict[str, Any]:
    probe = _Probe(scanner)
    use_bb, use_gb = _mode(scanner)
    found: dict[str, Candidate] = {}
    by_mode: dict[str, list[str]] = {"blackbox": [], "greybox": []}
    if use_bb:
        for k, c in probe.blackbox().items():
            found[k] = c
            by_mode["blackbox"].append(c.key)
    greybox_state = "disabled"
    if use_gb:
        gb = probe.greybox()
        greybox_state = "unavailable" if gb is None else "available"
        for k, c in (gb or {}).items():
            by_mode["greybox"].append(c.key)
            if k in found:
                found[k].found_by |= c.found_by
                found[k].schema_op, found[k].schema_synth = c.schema_op, c.schema_synth
                found[k].base = found[k].base or c.base
            else:
                found[k] = c
    discovery_requests = len(scanner.trace) - probe.n0
    # read-only operations first, then mutating object operations, collection writes last
    order = sorted(found.values(), key=lambda c: (c.method != "get", not _params(c.path), c.path, c.method))
    operations, findings = [], []
    entries: dict[str, tuple[dict[str, Any], list[dict[str, Any]]]] = {}
    for c in order:
        if not probe.left():
            break
        entry, violations = probe.judge(c)
        operations.append(entry)
        entries[norm_key(c.key)] = (entry, violations)
        for cell in violations:
            findings.extend(probe.finding("R8", entry, cell))
    scanner.__dict__["_inventory_entries"] = entries
    stats: dict[str, Any] = {
        "modes": {"blackbox": "enabled" if use_bb else "disabled", "greybox": greybox_state},
        "discovery_requests": discovery_requests,
        "candidates": probe.candidates_sent,
        "discovered": len(found),
        "by_mode": {k: sorted(v) for k, v in by_mode.items()},
        "operations": operations,
        "verdicts": _count(e["verdict"] for e in operations),
        "documented": sorted(o.key for o in scanner.model.operations),
        "spec": {"paths": (scanner.doc or {}).get("paths", {}),
                 "components": {"schemas": ((scanner.doc or {}).get("components") or {}).get("schemas", {})}},
    }
    parent = getattr(scanner, "inventory_parent", None)
    if parent:
        z = zombies(parent, scanner)
        zops = {norm_key(f["op"]) for f in z["findings"]}
        findings = [f for f in findings if norm_key(f["op"]) not in zops] + z["findings"]
        stats["zombies"] = z["stats"]
    if probe.notes:
        stats["notes"] = probe.notes
    if probe.truncated:
        stats["truncated"] = f"request budget of {MAX_REQUESTS} reached"
    return {"findings": findings, "stats": stats}


def _count(items) -> dict[str, int]:
    out: dict[str, int] = {}
    for x in items:
        out[x] = out.get(x, 0) + 1
    return out


# ----------------------------------------------------------------- zombies
def _documented(result_or_scanner: Any) -> dict[str, str]:
    if _is_scanner(result_or_scanner):
        keys = [o.key for o in result_or_scanner.model.operations]
        paths = (result_or_scanner.doc or {}).get("paths") or {}
        keys += [f"{m.upper()} {p}" for p, item in paths.items() for m in item if m in HTTP_METHODS]
    else:
        keys = [o["key"] for o in result_or_scanner.get("operations", [])]
    return {norm_key(k): k for k in keys}


def zombies(parent: dict[str, Any], child: Any, parent_doc: dict[str, Any] | None = None) -> dict[str, Any]:
    """R9: operations documented in ``parent`` and removed from ``child``'s spec, still served with access.

    ``parent`` is a finished scan result. ``child`` is either

    * a finished scan result: judged from the child's own inventory run (its
      discovered operations and R8 findings); a removed operation the child's
      discovery did not observe is listed as ``unverified``; or
    * a live, seeded ``authz.engine.Scanner``: every removed operation is
      probed directly on the child (existence check, then the effect-confirmed
      matrix), using the parent's request schema when the parent result
      carries it (``extensions.inventory.stats.spec``) or ``parent_doc``.

    Returns ``{"findings": [ExtFinding R9...], "stats": {...}}``.
    """
    pdoc = _documented(parent)
    cdoc = _documented(child)
    removed = {nk: key for nk, key in pdoc.items() if nk not in cdoc}
    stats: dict[str, Any] = {"removed": sorted(removed.values()), "vulnerable": [], "protected": [],
                             "unconfirmed": [], "not_served": [], "unverified": []}
    findings: list[dict[str, Any]] = []
    if _is_scanner(child):
        if not child.instances:
            child.seed()
        probe = _Probe(child)
        cached = child.__dict__.get("_inventory_entries", {})
        spec = parent_doc or (((parent.get("extensions") or {}).get(NAME) or {}).get("stats") or {}).get("spec")
        pmodel = ApiModel(spec) if spec else None
        for nk, pkey in sorted(removed.items()):
            if nk in cached:
                entry, violations = cached[nk]
            else:
                method, _, path = pkey.partition(" ")
                served, status = probe.exists(method.lower(), path)
                if not served:
                    stats["not_served"].append(pkey)
                    continue
                c = Candidate(method.lower(), path, probe.derive_base(path), {"zombie:parent-spec"}, status)
                pop = next((o for o in pmodel.operations if o.key == pkey), None) if pmodel else None
                if pop is not None:
                    c.schema_op, c.schema_synth = pop, Synth(pmodel)
                entry, violations = probe.judge(c)
            stats[_bucket(entry["verdict"])].append(pkey)
            for cell in violations:
                findings.extend(probe.finding("R9", entry, cell, parent_key=pkey))
        return {"findings": findings, "stats": stats}
    inv = ((child.get("extensions") or {}).get(NAME)) or {}
    entries = {norm_key(e["op"]): e for e in (inv.get("stats") or {}).get("operations", [])}
    r8 = [f for f in inv.get("findings", []) if f.get("rule") == "R8"]
    for nk, pkey in sorted(removed.items()):
        entry = entries.get(nk)
        if entry is None:
            stats["unverified"].append(pkey)
            continue
        hits = [f for f in r8 if norm_key(f["op"]) == nk]
        stats["vulnerable" if hits else _bucket(entry.get("verdict", "unconfirmed"))].append(pkey)
        for f in hits:
            findings.append(_as_zombie(f, pkey))
    return {"findings": findings, "stats": stats}


def _bucket(verdict: str) -> str:
    return {"vulnerable": "vulnerable", "protected": "protected"}.get(verdict, "unconfirmed")


def _as_zombie(f: dict[str, Any], parent_key: str) -> dict[str, Any]:
    z = dict(f)
    z["rule"] = "R9"
    z["cwe"], z["owasp"] = CWE, OWASP
    z["title"] = f["title"].replace("Shadow operation", "Zombie operation", 1)
    z["detail"] = (f"{parent_key} is documented in the parent version and absent from this version's OpenAPI "
                   f"document, but still served. " + f["detail"])
    return z


def with_zombies(parent: dict[str, Any], child: dict[str, Any]) -> dict[str, Any]:
    """Copy of ``child`` whose inventory findings on parent-documented operations are R9, not R8.

    Intended for ``authz.oracles.diff``: call it on the child result before
    computing findings. Inputs are not modified.
    """
    if not isinstance(child, dict) or "operations" not in child:
        return child
    z = zombies(parent, child)
    exts = dict(child.get("extensions") or {})
    inv = dict(exts.get(NAME) or {"findings": [], "stats": {}, "error": None})
    zops = {norm_key(f["op"]) for f in z["findings"]}
    kept = [f for f in inv.get("findings", []) if not (f.get("rule") == "R8" and norm_key(f["op"]) in zops)]
    inv["findings"] = kept + z["findings"]
    inv["stats"] = {**(inv.get("stats") or {}), "zombies": z["stats"]}
    exts[NAME] = inv
    out = dict(child)
    out["extensions"] = exts
    if "findings" in child:
        from authz.oracles import findings as _findings

        out["findings"] = _findings(out, out.get("scope"))
    return out


# ------------------------------------------------------- fault injection
# Operators (AST-generated, one text replacement each; insertion = anchor + new code):
#   SHADOW_DUP     hidden (include_in_schema=False) duplicate of an owner-checked route under /internal,
#                  with the owner check replaced by the plain fetch it wraps (debug endpoint left behind)
#   SHADOW_METHOD  hidden PATCH next to an owner-checked PUT, same path, without the owner check
#   SHADOW_EXPORT  hidden <collection>/export that takes the privileged branch of the list filter
#   SHADOW_PRIV    hidden /internal duplicate of a role-checked (privileged) route without the role check
#   ZOMBIE         an owner-checked GET is dropped from the spec and loses its check (removed, still served)
#   benign controls:
#   SHADOW_GUARDED hidden /internal duplicate of an owner-checked GET that keeps its check
#   SHADOW_PUBLIC  hidden /internal duplicate of a parameterless public route (health)
#   ZOMBIE_GUARDED an owner-checked GET is dropped from the spec but keeps its check
BENIGN = {"SHADOW_GUARDED", "SHADOW_PUBLIC", "ZOMBIE_GUARDED"}
OPERATORS = ("SHADOW_DUP", "SHADOW_METHOD", "SHADOW_EXPORT", "SHADOW_PRIV", "ZOMBIE",
             "SHADOW_GUARDED", "SHADOW_PUBLIC", "ZOMBIE_GUARDED")


class _Src:
    def __init__(self, text: str) -> None:
        self.text = text
        self.lines = text.splitlines(keepends=True)
        self.starts = [0]
        for line in self.lines:
            self.starts.append(self.starts[-1] + len(line))

    def off(self, lineno: int, col: int) -> int:
        line = self.lines[lineno - 1]
        return self.starts[lineno - 1] + len(line.encode("utf-8")[:col].decode("utf-8", errors="ignore"))

    def span(self, node: ast.AST) -> tuple[int, int]:
        return self.off(node.lineno, node.col_offset), self.off(node.end_lineno, node.end_col_offset)

    def line_end(self, lineno: int) -> int:
        return self.starts[lineno - 1] + len(self.lines[lineno - 1].rstrip("\r\n"))


def _mentions(node: ast.AST, words: tuple[str, ...]) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str) and any(w in sub.value for w in words):
            return True
        if isinstance(sub, ast.Attribute) and any(w in sub.attr for w in words):
            return True
    return False


def _raises_http(body: list[ast.stmt]) -> bool:
    return len(body) == 1 and isinstance(body[0], ast.Raise) and "HTTPException" in ast.dump(body[0])


def _route_decorator(fn: ast.AST) -> ast.Call | None:
    for dec in getattr(fn, "decorator_list", []):
        if (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in HTTP_METHODS
                and dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str)):
            return dec
    return None


def _owner_guard(fn: ast.AST) -> tuple[list[str], ast.Call] | None:
    """``def require_x(id, user, ...): obj = <fetch>; ...; if <owner test>: raise; return obj``."""
    body = fn.body
    for i, st in enumerate(body):
        if isinstance(st, ast.If) and _raises_http(st.body) and _mentions(st.test, ("owner",)):
            fetch = None
            for prev in body[:i]:
                if (isinstance(prev, ast.Assign) and len(prev.targets) == 1 and isinstance(prev.targets[0], ast.Name)
                        and isinstance(prev.value, ast.Call)
                        and any(isinstance(n, ast.Name) and n.id == prev.targets[0].id for n in ast.walk(st.test))):
                    fetch = prev
            if fetch is None:
                return None
            name = fetch.targets[0].id
            if any(isinstance(r, ast.Return) and isinstance(r.value, ast.Name) and r.value.id == name
                   for r in ast.walk(fn)):
                return [a.arg for a in fn.args.args], fetch.value
            return None
    return None


def _role_guard(body: list[ast.stmt]) -> ast.If | None:
    for st in body:
        if (isinstance(st, ast.If) and _raises_http(st.body) and _mentions(st.test, ("role",))
                and not _mentions(st.test, ("owner",))):
            return st
    return None


def _substitute(fetch: ast.Call, params: list[str], call: ast.Call) -> ast.AST:
    mapping: dict[str, ast.AST] = {}
    for i, a in enumerate(call.args):
        if i < len(params):
            mapping[params[i]] = a
    for kw in call.keywords:
        if kw.arg in params:
            mapping[kw.arg] = kw.value

    class _T(ast.NodeTransformer):
        def visit_Name(self, node: ast.Name) -> ast.AST:
            return copy.deepcopy(mapping[node.id]) if node.id in mapping else node

    return ast.fix_missing_locations(_T().visit(copy.deepcopy(fetch)))


def _module_names(tree: ast.Module) -> set[str]:
    out: set[str] = set()
    for st in tree.body:
        if isinstance(st, (ast.Import, ast.ImportFrom)):
            out |= {(a.asname or a.name).split(".")[0] for a in st.names}
        elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(st.name)
        elif isinstance(st, (ast.Assign, ast.AnnAssign)):
            for t in (st.targets if isinstance(st, ast.Assign) else [st.target]):
                out |= {n.id for n in ast.walk(t) if isinstance(n, ast.Name)}
    return out


def _scope_names(fn: ast.AST, parents: dict[ast.AST, ast.AST], module: set[str]) -> set[str]:
    def args(f: ast.AST) -> set[str]:
        a = f.args
        return {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}

    out = args(fn) | module | set(dir(builtins))
    p = parents.get(fn)
    while p is not None and not isinstance(p, ast.Module):
        if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out |= args(p)
            for sub in ast.walk(p):
                if isinstance(sub, ast.Assign):
                    for t in sub.targets:
                        out |= {n.id for n in ast.walk(t) if isinstance(n, ast.Name)}
                elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    out.add(sub.name)
        p = parents.get(p)
    return out


def _capture(template: str) -> re.Pattern[str]:
    return re.compile("^" + "[^/]+".join(re.escape(p) for p in re.split(r"{[^}]+}", template)) + "$")


def mutants(app_dir: Path) -> list:
    from authz.mutate import Mutant

    app_dir = Path(app_dir)
    files = []
    for path in sorted(app_dir.rglob("*.py")):
        rel = path.relative_to(app_dir).as_posix()
        if rel.startswith(("tests/", "data/")) or "__pycache__" in rel:
            continue
        text = path.read_text(encoding="utf-8")
        try:
            files.append((rel, text, ast.parse(text)))
        except SyntaxError:
            continue
    owner_guards: dict[str, tuple[list[str], ast.Call]] = {}
    role_helpers: set[str] = set()
    for _rel, _text, tree in files:
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and _route_decorator(fn) is None:
                g = _owner_guard(fn)
                if g is not None:
                    owner_guards.setdefault(fn.name, g)
                elif _role_guard(fn.body) is not None:
                    role_helpers.add(fn.name)
    out: list = []
    for rel, text, tree in files:
        try:
            out.extend(_file_mutants(rel, text, tree, owner_guards, role_helpers, Mutant))
        except Exception:  # a file the generator does not understand yields no mutants
            continue
    return out


def _file_mutants(rel: str, text: str, tree: ast.Module, owner_guards: dict[str, Any], role_helpers: set[str],
                  Mutant: Any) -> list:
    src = _Src(text)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    module = _module_names(tree)
    handlers = sorted((fn for fn in ast.walk(tree) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
                       and _route_decorator(fn) is not None), key=lambda f: f.lineno)
    routes = [(f.lineno, _route_decorator(f).func.attr, _route_decorator(f).args[0].value) for f in handlers]
    paths = {p for _l, _m, p in routes}
    out = []
    for fn in handlers:
        dec = _route_decorator(fn)
        method, path = dec.func.attr, dec.args[0].value
        first = min(d.lineno for d in fn.decorator_list)
        s0, s1 = src.starts[first - 1], src.line_end(fn.end_lineno)
        span = text[s0:s1]
        sep = "\n\n\n" if fn.col_offset == 0 else "\n\n"

        def dec_edit(new_path: str = path, new_method: str = method) -> tuple[int, int, str]:
            nd = copy.deepcopy(dec)
            nd.args[0] = ast.Constant(new_path)
            nd.func.attr = new_method
            nd.keywords = [k for k in nd.keywords if k.arg != "include_in_schema"]
            nd.keywords.append(ast.keyword(arg="include_in_schema", value=ast.Constant(False)))
            a, b = src.span(dec)
            return a, b, ast.unparse(ast.fix_missing_locations(nd))

        def rename(op: str) -> tuple[int, int, str]:
            line = src.lines[fn.lineno - 1]
            m = re.search(r"\bdef\s+(" + re.escape(fn.name) + r")\b", line)
            a = src.starts[fn.lineno - 1] + m.start(1)
            return a, a + len(fn.name), f"{fn.name}_{op.lower()}"

        def edited(edits: list[tuple[int, int, str]]) -> str:
            seg = span
            for a, b, new in sorted(edits, reverse=True):
                seg = seg[:a - s0] + new + seg[b - s0:]
            return seg

        def mutant(op: str, replacement: str, desc: str):
            return Mutant(f"{rel}:{first}:{op}", rel, first, op, span, replacement, desc)

        def insert(op: str, edits: list[tuple[int, int, str]], desc: str):
            return mutant(op, span + sep + edited([rename(op)] + edits), desc)

        # owner check -> the plain fetch it wraps, if every name it uses is in scope here
        fetch_edits: list[tuple[int, int, str]] | None = None
        calls = [c for c in ast.walk(fn) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
                 and c.func.id in owner_guards]
        if calls:
            avail = _scope_names(fn, parents, module)
            fetch_edits = []
            for call in calls:
                params, fetch = owner_guards[call.func.id]
                sub = _substitute(fetch, params, call)
                if not {n.id for n in ast.walk(sub) if isinstance(n, ast.Name)} <= avail:
                    fetch_edits = None
                    break
                a, b = src.span(call)
                fetch_edits.append((a, b, ast.unparse(sub)))
        hidden = "/internal" + path
        if fetch_edits is not None:
            if hidden not in paths:
                out.append(insert("SHADOW_DUP", [dec_edit(hidden)] + fetch_edits,
                                  f"hidden unguarded duplicate {method.upper()} {hidden} of `{fn.name}`"))
            if method == "get":
                if hidden not in paths:
                    out.append(insert("SHADOW_GUARDED", [dec_edit(hidden)],
                                      f"hidden duplicate {method.upper()} {hidden} of `{fn.name}` keeping its owner check"))
                out.append(mutant("ZOMBIE", edited([dec_edit()] + fetch_edits),
                                  f"GET {path} removed from the spec but still served, without its owner check"))
                out.append(mutant("ZOMBIE_GUARDED", edited([dec_edit()]),
                                  f"GET {path} removed from the spec but still served with its owner check"))
            if method == "put" and ("patch", path) not in {(m, p) for _l, m, p in routes}:
                out.append(insert("SHADOW_METHOD", [dec_edit(path, "patch")] + fetch_edits,
                                  f"hidden PATCH {path} next to `{fn.name}` without its owner check"))
        if method == "get" and "{" not in path:
            exps = [n for n in ast.walk(fn) if isinstance(n, ast.IfExp) and _mentions(n.test, ("role",))]
            export = path.rstrip("/") + "/export"
            captured = any(_capture(p).match(export) for line, _m, p in routes if line < fn.lineno)
            if exps and export not in paths and not captured:
                e = exps[0]
                test = ast.unparse(e.test)
                privileged = e.orelse if "!=" in test and "==" not in test else e.body
                a, b = src.span(e)
                out.append(insert("SHADOW_EXPORT", [dec_edit(export), (a, b, ast.unparse(privileged))],
                                  f"hidden GET {export} returning every caller the privileged branch of `{test}`"))
            guard = _role_guard(fn.body) or next(
                (st for st in fn.body if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call)
                 and isinstance(st.value.func, ast.Name) and st.value.func.id in role_helpers), None)
            if guard is not None and hidden not in paths:
                a, b = src.span(guard)
                out.append(insert("SHADOW_PRIV", [dec_edit(hidden), (a, b, "pass")],
                                  f"hidden GET {hidden} duplicate of privileged `{fn.name}` without its role check"))
            a_ = fn.args
            if not (a_.posonlyargs or a_.args or a_.kwonlyargs or a_.vararg or a_.kwarg) and hidden not in paths:
                out.append(insert("SHADOW_PUBLIC", [dec_edit(hidden)],
                                  f"hidden public duplicate GET {hidden} of `{fn.name}` (no data)"))
    return out
