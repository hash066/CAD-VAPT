"""Extension probe: OWASP API3:2023 mass assignment / excessive writable properties (rule R7, CWE-915).

The matrix engine asks *who* may touch an object (API1/API5). This probe asks the
property-level write question: when a client adds fields the operation never asked
for (an owner, a role flag, an id, ...), does the server bind them into the stored
object? It is black-box (OpenAPI document + scope file only) and effect-confirmed:
a 2xx answer, or a response that merely echoes the extra field, is **never** a
finding. Only a follow-up read of the object proves the property was stored.

Algorithm, for every writable JSON operation (POST/PUT/PATCH):

1. **Sandbox.** The writes run as one non-privileged identity (the *actor*); a
   second non-privileged identity is the *victim* whose user id serves as the
   injected value for ownership fields. PUT/PATCH use a *fresh* canary of the
   actor (never a persistent one), POST creates new objects. Nothing of any other
   identity is touched.
2. **Candidates.** Properties of the operation's read-back / response schema
   that its request schema does not declare, plus privileged-looking names
   (``owner_id``, ``role``, ``is_admin``, ...) that the request schema declares.
   A field that is the operation's own path parameter is skipped.
3. **Baseline.** POST: a control create without extras, read back. PUT/PATCH: a
   read of the fresh canary before the write.
4. **Test write.** An otherwise valid body (``Synth.body``) plus one harmless,
   unique marker value per candidate (a unique large integer, a marker string,
   ``True``, or the victim's user id for ownership fields). If the combined
   write is refused, each candidate is retried alone.
5. **Confirm** (the only path to a finding): a follow-up GET, sent by the actor,
   else the victim, else a privileged identity (an ownership change makes the
   object unreadable for the actor), shows the object (carrying this write's
   marker) with ``field == injected value`` while the baseline did not have that
   value. Values echoed in the write response but absent from the stored object
   are counted in ``stats`` (``echoed_not_stored``) and never reported.

Rule: ``R7`` (CWE-915, API3:2023). Severity: privilege fields (role, admin flags)
-> critical; ownership/tenant fields -> high; anything else (id, timestamps) -> medium.

Known misses (honestly undetectable black-box): a property that is stored but never
returned by any read operation (write-only/blind assignment), multipart bodies,
and a value rejected by a database constraint (e.g. a CHECK on ``role``) because
only harmless marker values are sent.
"""

from __future__ import annotations

import ast
import json
import re
import secrets
from pathlib import Path
from typing import Any

from authz.mutate import Mutant
from authz.spec import norm_name

NAME = "massassign"

RULES = {
    "R7": ("CWE-915", "API3:2023",
           "mass assignment: a property the client was not meant to set is bound into the stored object "
           "(confirmed by a follow-up read)"),
}

# Benign controls: handlers that read the extra fields and then ignore them
# (IGNORE_EXTRA) or echo them in the write response without storing them (ECHO_EXTRA).
BENIGN = {"IGNORE_EXTRA", "ECHO_EXTRA"}

ROLE_FIELDS = {"role", "roles", "is_admin", "admin", "is_staff", "is_superuser", "permissions", "scopes", "scope",
               "is_verified", "verified", "plan", "balance", "credit", "credits"}
OWNER_FIELDS = {"owner_id", "user_id", "org_id", "organization_id", "tenant_id", "account_id", "created_by",
                "author_id", "owner"}
PRIV_NAMES = ROLE_FIELDS | OWNER_FIELDS | {"id"}
ROLE_LABEL_FIELDS = {"role", "roles", "userrole", "usertype", "accounttype", "permission", "permissions", "privilege",
                     "privileges", "accesslevel"}  # normalised names whose value is a role label (F3)
WRITE_METHODS = ("post", "put", "patch")


# ================================================================== helpers
def _props(model, schema: dict[str, Any] | None, depth: int = 0) -> dict[str, Any]:
    """Merged ``properties`` of an object schema (arrays: of their items)."""
    schema = model.deref(schema or {})
    if not schema or depth > 6:
        return {}
    if schema.get("type") == "array" or "items" in schema:
        return _props(model, schema.get("items"), depth + 1)
    out: dict[str, Any] = {}
    for combo in ("allOf", "anyOf", "oneOf"):
        for part in schema.get(combo, []):
            out.update(_props(model, part, depth + 1))
    out.update(schema.get("properties") or {})
    return out


def _response_schema(doc: dict[str, Any], method: str, path: str) -> dict[str, Any] | None:
    responses = ((doc.get("paths") or {}).get(path) or {}).get(method, {}).get("responses") or {}
    for code in sorted(responses):
        if str(code).startswith("2"):
            content = (responses[code] or {}).get("content") or {}
            schema = (content.get("application/json") or {}).get("schema")
            return schema or None
    return None


def _type_of(model, schema: dict[str, Any]) -> str | None:
    schema = model.deref(schema or {})
    for combo in ("anyOf", "oneOf"):
        if combo in schema:
            opts = [model.deref(s) for s in schema[combo] if model.deref(s).get("type") != "null"]
            return _type_of(model, opts[0]) if opts else None
    return schema.get("type")


def _json(resp) -> Any:
    try:
        return resp.json()
    except ValueError:
        return None


def severity_of(field: str) -> str:
    if field in ROLE_FIELDS:
        return "critical"
    if field in OWNER_FIELDS:
        return "high"
    return "medium"


# ====================================================================== probe
class _Probe:
    def __init__(self, scanner) -> None:
        self.s = scanner
        self.model = scanner.model
        plain = [i for i in scanner.idents if not i.anonymous and not i.privileged and i.token]
        self.actor = plain[0] if plain else None
        self.victim = plain[1] if len(plain) > 1 else None
        self.privileged = [i for i in scanner.idents if i.privileged and i.token]
        self.stats: dict[str, Any] = {
            "ops_tested": 0, "fields_sent": 0, "accepted_2xx": 0, "rejected": 0, "unreadable": 0,
            "echoed_not_stored": 0, "ignored": 0, "confirmed": 0, "skipped": {},
        }
        self.findings: list[dict[str, Any]] = []

    # ---------------------------------------------------------- read-back
    def _linked_field(self, op) -> tuple[Any, str] | None:
        """(reader, id field) when engine v2 made ``op`` the producer of a kind that a GET operation reads (F2)."""
        for kname, kind in self.model.kinds.items():
            if kind.producer.key != op.key or not kind.id_field:
                continue
            for cand in self.model.operations:
                if cand.method == "get" and len(cand.path_params) == 1 \
                        and self.model.param_kind.get((cand.key, cand.path_params[0])) == kname:
                    return cand, kind.id_field
        return None

    def _reader(self, op) -> tuple[Any, str] | None:
        """(GET operation, mode) used to read an object written by ``op``."""
        if op.method in ("put", "patch"):
            r = self.model.reader_for(op)
            return (r, "item") if r else None
        pat = re.compile("^" + re.escape(op.path) + r"/\{[^}/]+\}$")
        for cand in self.model.operations:
            if cand.method == "get" and pat.match(cand.path):
                return cand, "item"
        for cand in self.model.operations:
            if cand.method == "get" and cand.path == op.path:
                return cand, "list"
        linked = self._linked_field(op)
        return (linked[0], "item") if linked else None

    def _read(self, op, bindings: dict[str, Any], ids: list[Any], marker: str) -> tuple[dict | None, list[int]]:
        """Read the written object back; it must carry ``marker`` (so it is the object we wrote)."""
        found = self._reader(op)
        traces: list[int] = []
        if found is None:
            return None, traces
        reader, mode = found
        readers = [self.actor] + ([self.victim] if self.victim else []) + self.privileged
        for oid in ids:
            if oid is None:
                continue
            b = dict(bindings)
            if mode == "item":
                b[reader.path_params[-1]] = oid
            url = self.s._url(reader, b)
            if url is None:
                continue
            for who in readers:
                resp, tid = self.s._send(who, "get", url, NAME)
                traces.append(tid)
                if resp is None or resp.status_code != 200 or marker not in resp.text:
                    continue
                body = _json(resp)
                if mode == "list" and isinstance(body, list):
                    body = next((x for x in body if isinstance(x, dict) and x.get("id") == oid), None)
                if isinstance(body, dict) and marker in json.dumps(body):
                    return body, traces
        # The id a write response reports may itself be untrustworthy (an echoed
        # value): look the object up by its marker in the collection read.
        lister = next((c for c in self.model.operations if c.method == "get" and c.path == op.path), None) \
            if op.method == "post" else None
        if lister is not None:
            url = self.s._url(lister, bindings)
            for who in readers if url else []:
                resp, tid = self.s._send(who, "get", url, NAME)
                traces.append(tid)
                body = _json(resp) if resp is not None and resp.status_code == 200 else None
                item = next((x for x in body if isinstance(x, dict) and marker in json.dumps(x)), None) \
                    if isinstance(body, list) else None
                if item is not None:
                    return item, traces
        return None, traces

    # ------------------------------------------------------------ values
    def _value(self, name: str, schema: dict[str, Any]) -> Any:
        typ = _type_of(self.model, schema)
        if norm_name(name) in ROLE_LABEL_FIELDS and typ == "string":
            # F3: an existing role label (privileged identity's) instead of a random string that could corrupt accounts
            enum = self.model.deref(schema).get("enum")
            roles = [i.role for i in self.privileged if i.role]
            if enum:
                return next((r for r in roles if r in enum), enum[0])
            if roles:
                return roles[0]
        if typ == "integer":
            if name in OWNER_FIELDS and self.victim is not None and self.victim.user_id is not None:
                return self.victim.user_id
            return 9_000_000 + secrets.randbelow(900_000)
        if typ == "boolean":
            return True
        if typ == "number":
            return 7777.5
        return f"cvmass{secrets.token_hex(4)}"

    # --------------------------------------------------------------- one op
    def skip(self, op, why: str) -> None:
        self.stats["skipped"][op.key] = why

    def test_op(self, op) -> None:
        s = self.s
        if op.method in ("put", "patch") and not op.path_params:
            return self.skip(op, "no seeded canary instance (singleton or unlinked resource)")
        base_props = _props(self.model, op.body_schema)
        resp_props = _props(self.model, _response_schema(s.doc, op.method, op.path))
        found = self._reader(op)
        if found is None:
            return self.skip(op, "no read operation to confirm the effect")
        reader_props = _props(self.model, _response_schema(s.doc, "get", found[0].path))
        view = {**resp_props, **reader_props}
        cands = {f: sch for f, sch in view.items()
                 if f not in op.path_params and (f not in base_props or f in PRIV_NAMES)}
        if not cands:
            return self.skip(op, "no candidate property (every readable property is a declared input)")

        bindings: dict[str, Any] = {}
        inst = None
        if op.path_params:
            kind = self.model.target_kind(op)
            if kind is None or any(self.model.param_kind.get((op.key, p)) is None for p in op.path_params):
                return self.skip(op, "path parameter not linked to a producer")
            inst = (s.instances.get((kind, self.actor.name)) if op.method == "post"
                    else s.create(kind, self.actor, fresh=True, phase=NAME))
            if inst is None:
                return self.skip(op, "no canary to write to")
            bindings = s._bindings_for(op, inst)
        if op.method in ("put", "patch") and inst is None:
            return self.skip(op, "no seeded canary instance (singleton or unlinked resource)")
        url = s._url(op, bindings)
        if url is None:
            return self.skip(op, "unbound path parameter")
        ctx = s._ctx(self.actor, self.actor)
        link = self._linked_field(op) if op.method == "post" else None
        link_field = link[1] if link and found[0] is link[0] else None  # reader is the v2-linked one (F2)

        def with_id(c: dict[str, Any], marker: str) -> dict[str, Any]:
            return {**c, "override": {link_field: marker}} if link_field else c

        sent_base = s.synth.body(op, "cvmassbase", with_id(ctx, "cvmassbase"))
        if not isinstance(sent_base.get("json"), dict):
            return self.skip(op, "request body is not a JSON object")
        self.stats["ops_tested"] += 1

        # ---- baseline --------------------------------------------------------
        if op.method == "post":
            m0 = s._marker(self.actor.name, "m")
            kw = s.synth.body(op, m0, with_id(ctx, m0))
            kw["params"] = s.synth.query(op, m0, ctx)
            r0, t0 = s._send(self.actor, op.method, url, NAME, **kw)
            if r0 is None or not 200 <= r0.status_code < 300:
                return self.skip(op, f"control write refused ({r0.status_code if r0 else 'error'})")
            from authz.spec import find_id
            base, _tr = self._read(op, bindings, [m0 if link_field else find_id(_json(r0))], m0)
        else:
            base, _tr = self._read(op, bindings, [inst.id], inst.marker)
        if base is None:
            return self.skip(op, "baseline object could not be read back")

        # ---- test writes -----------------------------------------------------
        injected = {f: self._value(f, sch) for f, sch in cands.items()}
        confirmed: dict[str, dict[str, Any]] = {}

        def attempt(extras: dict[str, Any]) -> bool:
            from authz.spec import find_id
            marker = s._marker(self.actor.name, "m")
            kw = s.synth.body(op, marker, with_id(ctx, marker))
            kw["params"] = s.synth.query(op, marker, ctx)
            kw["json"] = {**kw["json"], **extras}
            self.stats["fields_sent"] += len(extras)
            resp, tid = s._send(self.actor, op.method, url, NAME, **kw)
            if resp is None or not 200 <= resp.status_code < 300:
                self.stats["rejected"] += 1
                return False
            self.stats["accepted_2xx"] += 1
            body = _json(resp)
            ids = [(marker if link_field else find_id(body)) if op.method == "post" else (inst.id if inst else None),
                   extras.get("id")]
            if op.method == "post" and "id" not in extras:
                ids = ids[:1]
            stored, traces = self._read(op, bindings, [i for i in ids if i is not None], marker)
            if stored is None:
                self.stats["unreadable"] += 1
                return True
            for f, v in extras.items():
                if f in confirmed:
                    continue
                if stored.get(f) == v and base.get(f) != v:
                    confirmed[f] = {"value": v, "trace": [tid, *traces[-1:]], "stored": stored.get(f),
                                    "ownership": f in OWNER_FIELDS}
                elif isinstance(body, dict) and body.get(f) == v:
                    self.stats["echoed_not_stored"] += 1
                else:
                    self.stats["ignored"] += 1
            return True

        if not attempt(injected):
            for f, v in injected.items():
                attempt({f: v})

        for f, c in confirmed.items():
            self.stats["confirmed"] += 1
            owner = "-"
            if c["ownership"] and self.victim is not None and c["value"] == self.victim.user_id:
                owner = self.victim.name
            declared = "declared as input" if f in base_props else "not declared in the request schema"
            self.findings.append({
                "rule": "R7", "cwe": RULES["R7"][0], "owasp": RULES["R7"][1], "severity": severity_of(f),
                "op": op.key, "actor": self.actor.name, "owner": owner,
                "title": f"Mass assignment: {op.key} binds client-supplied `{f}` into the stored object",
                "detail": (f"{self.actor.name} sent an otherwise valid {op.method.upper()} body plus the property `{f}` "
                           f"({declared}) with the marker value {c['value']!r}. A follow-up GET shows the stored "
                           f"object with `{f}` = {c['stored']!r}; the value was {base.get(f)!r} before. "
                           f"The property was bound from the request, not just echoed."),
                "confirm": f"follow-up read shows {f} == injected {c['value']!r} (baseline {base.get(f)!r})",
                "trace": c["trace"],
            })


def run(scanner) -> dict[str, Any]:
    probe = _Probe(scanner)
    if probe.actor is None:
        probe.stats["skipped_all"] = "no non-privileged logged-in identity"
        return {"findings": [], "stats": probe.stats}
    for op in scanner.model.operations:
        if op.method not in WRITE_METHODS or op.content_type != "application/json" or not op.body_schema:
            continue
        try:
            probe.test_op(op)
        except Exception as exc:  # one broken operation must not hide the others
            probe.skip(op, f"error: {exc!r}")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    probe.findings.sort(key=lambda f: (order[f["severity"]], f["op"], f["title"]))
    probe.stats["known_misses"] = [
        "write-only properties that no read operation returns",
        "multipart/form bodies",
        "values refused by a database constraint (only harmless marker values are sent)",
    ]
    return {"findings": probe.findings, "stats": probe.stats}


# ===================================================== fault injection (truth)
_STORE_CALL = re.compile(r"^(create|add|update)_(\w+)$")
_ROUTE_METHODS = {"post", "put", "patch"}
_REQUEST = '__import__("fastapi").Request'
_EXTRAS = '__import__("json").loads(getattr(request, "_body", b"") or b"{}")'


class _Text:
    def __init__(self, text: str) -> None:
        self.text = text
        self.lines = text.split("\n")
        self.starts = [0]
        for line in self.lines:
            self.starts.append(self.starts[-1] + len(line) + 1)

    def off(self, lineno: int, col: int) -> int:
        line = self.lines[lineno - 1]
        return self.starts[lineno - 1] + len(line.encode("utf-8")[:col].decode("utf-8", "ignore"))


def _sources(app_dir: Path) -> list[Path]:
    out = []
    for path in sorted(Path(app_dir).rglob("*.py")):
        rel = path.relative_to(app_dir).as_posix()
        if rel.startswith("tests/") or "__pycache__" in rel:
            continue
        out.append(path)
    return out


def _models(trees: list[ast.AST]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and any(
                    (isinstance(b, ast.Name) and b.id == "BaseModel") or (isinstance(b, ast.Attribute) and b.attr == "BaseModel")
                    for b in node.bases):
                out.setdefault(node.name, set()).update(
                    s.target.id for s in node.body if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name))
    return out


def _is_write_route(fn: ast.AST) -> bool:
    return any(isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in _ROUTE_METHODS
               for d in fn.decorator_list)


def _body_arg(fn: ast.AST, models: dict[str, set[str]]) -> ast.arg | None:
    """The request-body parameter: model-typed, with only default-free parameters before it."""
    pos = fn.args.posonlyargs + fn.args.args
    plain = len(pos) - len(fn.args.defaults)
    for i, a in enumerate(pos):
        if isinstance(a.annotation, ast.Name) and a.annotation.id in models and i < plain:
            return a
    return None


def _table(sources: str, entity: str) -> str | None:
    m = re.search(rf"def\s+{re.escape(entity)}_by_id\b.*?FROM\s+(\w+)", sources, re.S)
    return m.group(1) if m else None


def mutants(app_dir: Path) -> list[Mutant]:
    """AST-generated mass-assignment faults at write handlers of the form
    ``row = store.<create|add|update>_<x>(...)`` whose body parameter is a pydantic model.

    MASS_OWNER    (vulnerable) bind a client-supplied ``owner_id`` into the stored row
    MASS_ANY      (vulnerable) bind every client-supplied property that is a column
                  of the row and not a declared field of the request model
    IGNORE_EXTRA  (BENIGN) read the extra properties and discard them
    ECHO_EXTRA    (BENIGN) echo the extra properties in the response, store nothing

    Ids are ``<relpath>:<line of the body parameter>:<OPERATOR>``. Operators are
    emitted only when the entity has a ``<x>_by_id`` reader and the row has the
    column the operator needs, so every vulnerable mutant is effective by construction.
    """
    app_dir = Path(app_dir)
    parsed: list[tuple[str, _Text, ast.AST]] = []
    for path in _sources(app_dir):
        text = path.read_text(encoding="utf-8")
        try:
            parsed.append((path.relative_to(app_dir).as_posix(), _Text(text), ast.parse(text)))
        except SyntaxError:
            continue
    models = _models([tree for _r, _t, tree in parsed])
    all_src = "\n".join(t.text for _r, t, _tr in parsed)
    out: list[Mutant] = []
    for rel, t, tree in parsed:
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not _is_write_route(fn):
                continue
            arg = _body_arg(fn, models)
            if arg is None:
                continue
            for stmt in fn.body:
                if not (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name)
                        and stmt.targets[0].id == "row" and isinstance(stmt.value, ast.Call)
                        and isinstance(stmt.value.func, ast.Attribute) and isinstance(stmt.value.func.value, ast.Name)):
                    continue
                m = _STORE_CALL.match(stmt.value.func.attr)
                if not m:
                    continue
                store = stmt.value.func.value.id
                entity = m.group(2)
                table = _table(all_src, entity)
                if table is None:
                    continue
                declared = tuple(sorted(models[arg.annotation.id]))
                a, a_end = t.off(arg.lineno, arg.col_offset), t.off(arg.end_lineno, arg.end_col_offset)
                b = t.off(stmt.end_lineno, stmt.end_col_offset)
                ind = " " * stmt.col_offset
                original = t.text[a:b]
                head = t.text[a:a_end] + f", request: {_REQUEST}" + t.text[a_end:b]

                def block(*lines: str) -> str:
                    return "".join("\n" + ind + ln for ln in lines)

                bind = lambda cond: block(  # noqa: E731
                    f"for _k, _v in dict({_EXTRAS}).items():",
                    f"    if _k in row.keys() and {cond}:",
                    "        try:",
                    f'            {store}.conn.execute(f"UPDATE {table} SET {{_k}} = ? WHERE id = ?", (_v, row["id"]))',
                    f"            {store}.conn.commit()",
                    f'            row = {store}.{entity}_by_id(_v if _k == "id" else row["id"])',
                    "        except Exception:",
                    f"            {store}.conn.rollback()",
                )
                fn_name, line = fn.name, arg.lineno
                out.append(Mutant(f"{rel}:{line}:MASS_OWNER", rel, line, "MASS_OWNER", original,
                                  head + bind('_k == "owner_id"'),
                                  f"{fn_name}: bind a client-supplied owner_id into the stored {entity}"))
                out.append(Mutant(f"{rel}:{line}:MASS_ANY", rel, line, "MASS_ANY", original,
                                  head + bind(f"_k not in {declared!r}"),
                                  f"{fn_name}: bind every client-supplied column of the {entity} row"))
                out.append(Mutant(f"{rel}:{line}:IGNORE_EXTRA", rel, line, "IGNORE_EXTRA", original,
                                  head + block(f"_extra = {{_k: _v for _k, _v in dict({_EXTRAS}).items() if _k in row.keys()}}"),
                                  f"{fn_name}: read the extra properties and discard them (benign)"))
                out.append(Mutant(f"{rel}:{line}:ECHO_EXTRA", rel, line, "ECHO_EXTRA", original,
                                  head + block(f"row = {{**dict(row), **{{_k: _v for _k, _v in dict({_EXTRAS}).items() if _k in row.keys()}}}}"),
                                  f"{fn_name}: echo the extra properties in the response, store nothing (benign)"))
    return out
