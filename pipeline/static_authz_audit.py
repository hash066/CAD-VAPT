"""Static (AST-only) authorization audit of a FastAPI application directory.

No application code is imported or executed. The audit parses every .py file under the app directory
(excluding tests/venv/data), builds a function table, enumerates routes and applies the rules below.
Each rule's false-positive risk is documented in docs/STATIC_AUDIT.md.

Rules (rule id -> what it looks for):
  missing-auth            route with no authentication dependency (Depends target that raises 401 / named current_user)
  missing-object-guard    handler with an object path parameter and no ownership/org guard reachable (depth <= 3)
  missing-role-guard      privileged path (/admin, /finance, ...) with no role guard reachable
  mass-assignment         request model with privileged field (owner_id, role, ...) flowing into a store/create call
  public-cache            Cache-Control containing "public" in a response/header/middleware
  check-after-effect      a guard call/inline guard placed AFTER a mutating store call in the same handler
  inverted-owner-compare  deny-branch compares owner/identity with the wrong polarity (== where != is needed)
  owner-compare-constant  owner field of the loaded object compared with a literal inside a guard
  dead-check              401/403/404 raise under a constant-false condition (unreachable authorization check)
  unscoped-list           collection endpoint returning owned objects whose store call is not scoped by the user

Usage: python -m pipeline.static_authz_audit <app_dir>   (prints a JSON list of findings)
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

HTTP_METHODS = {"get", "post", "put", "patch", "delete"}
MUTATING_HTTP = {"post", "put", "patch", "delete"}
OWNER_KEYS = {"owner_id", "org_id", "creator_id", "user_id", "author_id", "tenant_id", "owner", "account_id"}
ROLE_KEYS = {"role", "roles", "is_admin", "is_staff"}
PRIV_FIELDS = {"owner_id", "org_id", "role", "is_admin", "tenant_id", "user_id", "creator_id", "author_id"}
USER_NAMES = {"user", "current_user", "me", "admin", "principal", "actor", "current"}
STORE_WORDS = ("store", "db", "repo", "session", "conn", "cursor", "crud", "repository", "dao")
MUTATOR_ATTR = re.compile(
    r"^(create|add|insert|update|delete|remove|set|save|put|patch|renew|record|write|persist|mark|cancel|close|approve|upsert)",
    re.I,
)
MUTATOR_NAME = re.compile(r"^(persist|delete|remove|write|save|unlink|insert|update)_", re.I)
LIST_ATTR = re.compile(r"^(list|all|find|search|fetch|get_all)", re.I)
PRIVILEGED_PATH = re.compile(r"(^|/)(admin|finance|manage|management|internal|staff|superuser|root)(/|$)", re.I)
PUBLIC_PATH = re.compile(
    r"(^|/)(health\w*|ping|login|logout|signin|signup|register|token|docs|redoc|openapi\.json|version|metrics)$", re.I
)
AUTH_NAME = re.compile(r"^(get_)?current_(active_)?user$|^get_current|authenticate|^require_(auth|login|user)$|oauth2", re.I)
SKIP_DIRS = {"tests", "test", "__pycache__", ".venv", "venv", "site-packages", "node_modules", "data", ".git"}

RULE_META = {
    "missing-auth": ("CWE-306", "API2:2023"),
    "missing-object-guard": ("CWE-639", "API1:2023"),
    "missing-role-guard": ("CWE-285", "API5:2023"),
    "mass-assignment": ("CWE-915", "API3:2023"),
    "public-cache": ("CWE-524", "API8:2023"),
    "check-after-effect": ("CWE-863", "API1:2023"),
    "inverted-owner-compare": ("CWE-863", "API1:2023"),
    "owner-compare-constant": ("CWE-863", "API1:2023"),
    "dead-check": ("CWE-561", "API2:2023"),
    "unscoped-list": ("CWE-639", "API1:2023"),
}


# ----------------------------------------------------------------------------- small AST helpers
def _name(n) -> str | None:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return n.attr
    return None


def _chain(n) -> list[str]:
    """Names along an attribute chain: a.b.c() -> ['a','b','c'] (Calls/Subscripts are followed)."""
    out: list[str] = []
    while True:
        if isinstance(n, ast.Attribute):
            out.append(n.attr)
            n = n.value
        elif isinstance(n, ast.Call):
            n = n.func
        elif isinstance(n, ast.Subscript):
            n = n.value
        elif isinstance(n, ast.Name):
            out.append(n.id)
            break
        else:
            break
    return list(reversed(out))


def _const_false(t) -> bool:
    if isinstance(t, ast.Constant):
        return not t.value
    if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
        return _const_true(t.operand)
    if isinstance(t, ast.BoolOp):
        if isinstance(t.op, ast.And):
            return any(_const_false(v) for v in t.values)
        return all(_const_false(v) for v in t.values)
    return False


def _const_true(t) -> bool:
    if isinstance(t, ast.Constant):
        return bool(t.value)
    if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
        return _const_false(t.operand)
    if isinstance(t, ast.BoolOp):
        if isinstance(t.op, ast.Or):
            return any(_const_true(v) for v in t.values)
        return all(_const_true(v) for v in t.values)
    return False


def _status_code(n) -> int | None:
    if isinstance(n, ast.Constant) and isinstance(n.value, int):
        return n.value
    nm = _name(n)
    if nm:
        m = re.match(r"HTTP_(\d{3})", nm)
        if m:
            return int(m.group(1))
    return None


def _http_raise_code(r: ast.Raise) -> int | None:
    e = r.exc
    if isinstance(e, ast.Call) and _name(e.func) == "HTTPException":
        for kw in e.keywords:
            if kw.arg == "status_code":
                return _status_code(kw.value)
        if e.args:
            return _status_code(e.args[0])
    return None


def _key_of(n) -> str | None:
    """Key accessed by x['k'] / x.k / x.get('k')."""
    if isinstance(n, ast.Subscript):
        s = n.slice
        if isinstance(s, ast.Constant) and isinstance(s.value, str):
            return s.value
    if isinstance(n, ast.Attribute):
        return n.attr
    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get" and n.args:
        a = n.args[0]
        if isinstance(a, ast.Constant) and isinstance(a.value, str):
            return a.value
    return None


def _is_user_id_ref(n) -> bool:
    if _key_of(n) != "id":
        return False
    base = n.value if isinstance(n, (ast.Subscript, ast.Attribute)) else None
    return isinstance(base, ast.Name) and base.id in USER_NAMES


def live_walk(fn_node):
    """Yield (node, live) for every node of a function body, not descending into nested defs/lambdas.
    Branches guarded by a constant-false condition are reported live=False."""

    def rec(n, live):
        yield n, live
        if isinstance(n, ast.If):
            yield from rec(n.test, live)
            for c in n.body:
                yield from rec(c, live and not _const_false(n.test))
            for c in n.orelse:
                yield from rec(c, live and not _const_true(n.test))
            return
        for c in ast.iter_child_nodes(n):
            if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                continue
            yield from rec(c, live)

    for stmt in fn_node.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield from rec(stmt, True)


# ----------------------------------------------------------------------------- model
class Fn:
    def __init__(self, node, file: str, is_method: bool):
        self.node = node
        self.name: str = node.name
        self.file = file
        self.is_method = is_method
        self.route: tuple[str, str, list[str], dict] | None = None  # (method, path, path_params, deco kwargs)
        self._live = None

    @property
    def live(self):
        if self._live is None:
            self._live = list(live_walk(self.node))
        return self._live


class Audit:
    def __init__(self, app_dir: Path):
        self.root = Path(app_dir)
        self.scan_root = self.root / "app" if (self.root / "app").is_dir() else self.root
        self.fns: list[Fn] = []
        self.by_name: dict[str, list[Fn]] = {}
        self.methods: dict[str, list[Fn]] = {}
        self.classes: dict[str, tuple[list[str], dict[str, int]]] = {}
        self.routers: dict[str, dict] = {}
        self.trees: dict[str, ast.AST] = {}
        self.findings: list[dict] = []
        self._seen: set = set()
        self._cache: dict = {}
        self._load()

    # ---- loading
    def _files(self):
        for p in sorted(self.scan_root.rglob("*.py")):
            rel_parts = p.relative_to(self.scan_root).parts
            if any(part in SKIP_DIRS for part in rel_parts[:-1]):
                continue
            yield p

    def _rel(self, p: Path) -> str:
        return p.relative_to(self.root).as_posix()

    def _load(self):
        for p in self._files():
            try:
                tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
            except (SyntaxError, UnicodeDecodeError):
                continue
            rel = self._rel(p)
            self.trees[rel] = tree
            self._collect(tree, rel)
        for fn in self.fns:
            fn.route = self._parse_route(fn)
        for fn in self.fns:
            if not fn.route:
                self.by_name.setdefault(fn.name, [])
                (self.methods if fn.is_method else self.by_name).setdefault(fn.name, []).append(fn)

    def _collect(self, tree, rel):
        def visit(n, in_class):
            for c in ast.iter_child_nodes(n):
                if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.fns.append(Fn(c, rel, in_class))
                    visit(c, False)
                elif isinstance(c, ast.ClassDef):
                    fields = {}
                    for b in c.body:
                        if isinstance(b, ast.AnnAssign) and isinstance(b.target, ast.Name):
                            fields[b.target.id] = b.lineno
                    self.classes[c.name] = ([_name(b) or "" for b in c.bases], fields)
                    visit(c, True)
                else:
                    if isinstance(c, ast.Assign) and isinstance(c.value, ast.Call) and _name(c.value.func) in ("APIRouter", "FastAPI"):
                        info = {"prefix": "", "deps": []}
                        for kw in c.value.keywords:
                            if kw.arg == "prefix" and isinstance(kw.value, ast.Constant):
                                info["prefix"] = str(kw.value.value)
                            if kw.arg == "dependencies":
                                info["deps"] = self._depends_in(kw.value)
                        for t in c.targets:
                            if isinstance(t, ast.Name):
                                self.routers[t.id] = info
                    visit(c, in_class)

        visit(tree, False)

    @staticmethod
    def _depends_in(node) -> list:
        out = []
        for n in ast.walk(node):
            if isinstance(n, ast.Call) and _name(n.func) in ("Depends", "Security") and n.args:
                out.append(n.args[0])
        return out

    def _parse_route(self, fn: Fn):
        for d in fn.node.decorator_list:
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in HTTP_METHODS and d.args:
                a0 = d.args[0]
                if isinstance(a0, ast.Constant) and isinstance(a0.value, str) and (a0.value.startswith("/") or a0.value == ""):
                    recv = d.func.value
                    prefix = self.routers.get(recv.id, {}).get("prefix", "") if isinstance(recv, ast.Name) else ""
                    path = prefix + a0.value
                    params = re.findall(r"\{(\w+)(?::\w+)?\}", path)
                    kw = {k.arg: k.value for k in d.keywords if k.arg}
                    kw["_recv"] = recv.id if isinstance(recv, ast.Name) else ""
                    return (d.func.attr, path, params, kw)
        return None

    # ---- findings
    def add(self, rule, sev, fn: Fn | None, file, line, route, msg):
        key = (rule, route, file, line, msg)
        if key in self._seen:
            return
        self._seen.add(key)
        cwe, owasp = RULE_META[rule]
        self.findings.append(
            {"rule": rule, "severity_hint": sev, "file": file, "line": line, "route": route, "message": msg, "cwe": cwe, "owasp_api": owasp}
        )

    # ---- resolution
    def resolve_call(self, call: ast.Call) -> list[Fn]:
        f = call.func
        if isinstance(f, ast.Name):
            return list(self.by_name.get(f.id, []))
        if isinstance(f, ast.Attribute):
            return list(self.methods.get(f.attr, [])) + list(self.by_name.get(f.attr, []))
        return []

    def resolve_target(self, n) -> list[Fn]:
        nm = _name(n)
        return list(self.by_name.get(nm, [])) if nm else []

    def dep_targets(self, fn: Fn) -> list:
        out = []
        a = fn.node.args
        pos = a.posonlyargs + a.args
        defaults = [None] * (len(pos) - len(a.defaults)) + list(a.defaults)
        for arg, d in list(zip(pos, defaults)) + list(zip(a.kwonlyargs, a.kw_defaults)):
            if d is not None:
                out += self._depends_in(d) if isinstance(d, ast.Call) and _name(d.func) in ("Depends", "Security") else []
            if arg.annotation is not None:
                out += self._depends_in(arg.annotation)
        return out

    def depends_params(self, fn: Fn) -> dict[str, object]:
        """param name -> Depends target expression."""
        res = {}
        a = fn.node.args
        pos = a.posonlyargs + a.args
        defaults = [None] * (len(pos) - len(a.defaults)) + list(a.defaults)
        for arg, d in list(zip(pos, defaults)) + list(zip(a.kwonlyargs, a.kw_defaults)):
            if isinstance(d, ast.Call) and _name(d.func) in ("Depends", "Security") and d.args:
                res[arg.arg] = d.args[0]
            elif arg.annotation is not None:
                ds = self._depends_in(arg.annotation)
                if ds:
                    res[arg.arg] = ds[0]
        return res

    def closure(self, fn: Fn, depth: int) -> list[Fn]:
        """fn plus functions reachable through live calls and Depends parameters, at most `depth` hops."""
        key = ("closure", id(fn), depth)
        if key in self._cache:
            return self._cache[key]
        seen = {id(fn): fn}
        frontier = [fn]
        for _ in range(depth):
            nxt = []
            for f in frontier:
                targets: list[Fn] = []
                for n, live in f.live:
                    if live and isinstance(n, ast.Call):
                        targets += self.resolve_call(n)
                for d in self.dep_targets(f):
                    targets += self.resolve_target(d)
                for t in targets:
                    if id(t) not in seen:
                        seen[id(t)] = t
                        nxt.append(t)
            frontier = nxt
        res = list(seen.values())
        self._cache[key] = res
        return res

    # ---- per-function facts
    def role_predicates(self) -> dict[str, set]:
        if "pred" in self._cache:
            return self._cache["pred"]
        out: dict[str, set] = {}
        for fn in self.fns:
            if fn.route:
                continue
            has_http_raise = any(isinstance(n, ast.Raise) and _http_raise_code(n) for n, _ in fn.live)
            if has_http_raise:
                continue
            kinds: set = set()
            for n, live in fn.live:
                if live and isinstance(n, ast.Compare):
                    k, _, _ = self._compare_kinds(n, True)
                    kinds |= k
            if kinds:
                out.setdefault(fn.name, set()).update(kinds)
        self._cache["pred"] = out
        return out

    def _operand_keys(self, op):
        k = _key_of(op)
        return k

    def _compare_kinds(self, cmp: ast.Compare, deny_true: bool):
        """Return (kinds, inverted(bool), const_vs_owner(bool)) for one Compare."""
        ops = [cmp.left] + list(cmp.comparators)
        kinds: set = set()
        inverted = False
        const_cmp = False
        owner_ops = [o for o in ops if self._operand_keys(o) in OWNER_KEYS]
        ident_ops = [o for o in ops if _is_user_id_ref(o)]
        role_ops = [o for o in ops if self._operand_keys(o) in ROLE_KEYS]
        if role_ops:
            kinds.add("role")
        if owner_ops or ident_ops:
            others = [o for o in ops if o not in owner_ops and o not in ident_ops] or [o for o in ops if o not in owner_ops]
            non_const = [o for o in others if not isinstance(o, ast.Constant)]
            const_non_none = [o for o in others if isinstance(o, ast.Constant) and o.value is not None]
            if non_const or len(owner_ops) >= 2 or (ident_ops and owner_ops):
                kinds.add("object")
            elif const_non_none:
                const_cmp = True
            if "object" in kinds or const_cmp:
                for op in cmp.ops:
                    bad = isinstance(op, (ast.Eq, ast.In, ast.Is)) if deny_true else isinstance(op, (ast.NotEq, ast.NotIn, ast.IsNot))
                    if bad and "object" in kinds:
                        inverted = True
        return kinds, inverted, const_cmp

    def _classify_test(self, test, deny_true: bool):
        kinds: set = set()
        inverted_any = False
        const_any = False
        preds = self.role_predicates()

        def walk(n, deny):
            nonlocal inverted_any, const_any
            if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
                walk(n.operand, not deny)
            elif isinstance(n, ast.BoolOp):
                for v in n.values:
                    walk(v, deny)
            elif isinstance(n, ast.Compare):
                k, inv, c = self._compare_kinds(n, deny)
                kinds.update(k)
                inverted_any = inverted_any or inv
                const_any = const_any or c
            elif isinstance(n, ast.Call):
                nm = _name(n.func)
                if nm in preds:
                    kinds.update(preds[nm])

        walk(test, deny_true)
        return kinds, inverted_any, const_any

    def if_raises(self, fn: Fn) -> list[dict]:
        key = ("ifr", id(fn))
        if key in self._cache:
            return self._cache[key]
        res = []
        for n, live in fn.live:
            if not isinstance(n, ast.If):
                continue
            for branch, deny_true in ((n.body, True), (n.orelse, False)):
                for st in branch:
                    if isinstance(st, ast.Raise):
                        code = _http_raise_code(st)
                        if code in (401, 403, 404):
                            kinds, inv, const = self._classify_test(n.test, deny_true)
                            dead = (not live) or (_const_false(n.test) if deny_true else _const_true(n.test))
                            res.append({"line": n.lineno, "code": code, "live": not dead, "kinds": kinds, "inverted": inv, "const": const})
        self._cache[key] = res
        return res

    def own_guard_kinds(self, fn: Fn) -> set:
        k: set = set()
        for r in self.if_raises(fn):
            if r["live"] and r["code"] in (403, 404):
                k |= r["kinds"]
        return k

    def guard_kinds_in_scope(self, fn: Fn, depth: int = 3) -> set:
        k: set = set()
        for f in self.closure(fn, depth):
            k |= self.own_guard_kinds(f)
        return k

    def has_live_401(self, fn: Fn) -> bool:
        return any(r["code"] == 401 and r["live"] for r in self.if_raises(fn)) or any(
            isinstance(n, ast.Raise) and live and _http_raise_code(n) == 401 for n, live in fn.live
        )

    def is_auth_fn(self, fn: Fn) -> bool:
        key = ("auth", id(fn))
        if key not in self._cache:
            self._cache[key] = any(self.has_live_401(f) or AUTH_NAME.search(f.name) for f in self.closure(fn, 3))
        return self._cache[key]

    def route_has_auth(self, fn: Fn) -> bool:
        targets = list(self.dep_targets(fn))
        m, p, params, kw = fn.route
        if "dependencies" in kw:
            targets += self._depends_in(kw["dependencies"])
        targets += self.routers.get(kw.get("_recv", ""), {}).get("deps", [])
        for t in targets:
            res = self.resolve_target(t)
            if res:
                if any(self.is_auth_fn(r) for r in res):
                    return True
            else:
                nm = _name(t)
                if nm and AUTH_NAME.search(nm):
                    return True
        return False

    # ---- model helpers
    def model_fields(self, name: str, seen=None) -> dict[str, int] | None:
        if name not in self.classes:
            return None
        bases, fields = self.classes[name]
        out = dict(fields)
        for b in bases:
            sub = self.model_fields(b) if b in self.classes else None
            if sub:
                out.update(sub)
        return out

    def response_model_name(self, fn: Fn) -> str | None:
        m, p, params, kw = fn.route
        node = kw.get("response_model")
        if node is None:
            node = fn.node.returns
        return self._model_in(node)

    def _model_in(self, node) -> str | None:
        if node is None:
            return None
        for n in ast.walk(node):
            nm = _name(n) if isinstance(n, (ast.Name, ast.Attribute)) else None
            if nm and nm in self.classes:
                return nm
        return None

    def route_key(self, fn: Fn) -> str:
        return f"{fn.route[0].upper()} {fn.route[1]}"

    # ---- rules
    def run(self) -> list[dict]:
        routes = [f for f in self.fns if f.route]
        guards = {id(r): self.guard_kinds_in_scope(r) for r in routes}
        guarded_params: set = set()
        for r in routes:
            if "object" in guards[id(r)]:
                guarded_params |= {p for p in r.route[2] if self._is_object_param(p)}
        for r in routes:
            self._route_rules(r, guards[id(r)], guarded_params)
        for fn in self.fns:
            self._function_rules(fn)
        self._cache_rule()
        self.findings.sort(key=lambda f: (f["file"], f["line"], f["rule"], f["route"]))
        return self.findings

    @staticmethod
    def _is_object_param(p: str) -> bool:
        return bool(re.search(r"(^|_)id$", p))

    def _route_rules(self, r: Fn, kinds: set, guarded_params: set):
        m, path, params, kw = r.route
        key = self.route_key(r)
        # R1 authentication
        if not PUBLIC_PATH.search(path) and not self.route_has_auth(r):
            self.add("missing-auth", "high", r, r.file, r.node.lineno, key, "no authentication dependency (no Depends target that raises 401 or is named current_user)")
        # R2 object guard
        obj_params = [p for p in params if self._is_object_param(p)]
        if obj_params and "object" not in kinds:
            model = self.response_model_name(r)
            fields = self.model_fields(model) if model else None
            owned_model = bool(fields and (set(fields) & OWNER_KEYS))
            applicable = (
                m in MUTATING_HTTP
                or owned_model
                or any(p in guarded_params for p in obj_params)
            )
            if applicable:
                self.add(
                    "missing-object-guard", "high", r, r.file, r.node.lineno, key,
                    f"handler takes object path parameter(s) {obj_params} but no ownership/org guard (403/404 on owner/org/identity compare) is reachable within 3 call levels",
                )
        # R3 role guard
        if PRIVILEGED_PATH.search(path) and "role" not in kinds:
            self.add("missing-role-guard", "high", r, r.file, r.node.lineno, key, "privileged path with no role guard (403 on role compare) reachable within 3 call levels")
        # R4 mass assignment
        self._mass_assign(r, key, kinds)
        # R6 check-after-effect
        self._check_after_effect(r, key)
        # R10 unscoped list
        self._unscoped_list(r, key, kinds, params)

    # -- R4
    def _mass_assign(self, r: Fn, key: str, kinds: set):
        if "role" in kinds:
            return
        a = r.node.args
        taint_attr: dict[str, set] = {}
        for arg in a.posonlyargs + a.args + a.kwonlyargs:
            nm = self._model_in(arg.annotation)
            if nm and not isinstance(arg.annotation, ast.Constant):
                fields = self.model_fields(nm) or {}
                priv = set(fields) & PRIV_FIELDS
                if priv and self._is_basemodel(nm):
                    taint_attr[arg.arg] = priv
        if not taint_attr:
            return
        aliases: dict[str, tuple[str, str]] = {}  # alias var -> (param, field)

        def tainted_expr(e):
            hits = []
            for n in ast.walk(e):
                if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in taint_attr and n.attr in taint_attr[n.value.id]:
                    hits.append((n.value.id, n.attr))
                if isinstance(n, ast.Name) and n.id in aliases:
                    hits.append(aliases[n.id])
            return hits

        nodes = sorted([(n.lineno, n) for n, live in r.live if live and hasattr(n, "lineno")], key=lambda t: t[0])
        for _, n in nodes:
            if isinstance(n, ast.Assign):
                h = tainted_expr(n.value)
                if h:
                    for t in n.targets:
                        if isinstance(t, ast.Name):
                            aliases[t.id] = h[0]
        for _, n in nodes:
            if not isinstance(n, ast.Call):
                continue
            nm = _name(n.func) or ""
            chain = _chain(n.func)
            callish = MUTATOR_ATTR.match(nm) or any(w in c.lower() for c in chain[:-1] for w in STORE_WORDS)
            if not callish or nm in ("model_dump", "dict"):
                continue
            hits = []
            for e in list(n.args) + [k.value for k in n.keywords]:
                hits += tainted_expr(e)
            for k in n.keywords:
                if k.arg is None:  # **body.model_dump()
                    for sub in ast.walk(k.value):
                        if isinstance(sub, ast.Name) and sub.id in taint_attr:
                            hits += [(sub.id, f) for f in taint_attr[sub.id]]
            for e in n.args:
                if isinstance(e, ast.Starred):
                    for sub in ast.walk(e.value):
                        if isinstance(sub, ast.Name) and sub.id in taint_attr:
                            hits += [(sub.id, f) for f in taint_attr[sub.id]]
            for (p, f) in sorted(set(hits)):
                self.add("mass-assignment", "high", r, r.file, n.lineno, key, f"request field '{f}' (client-controlled privileged attribute of {p}) flows into {nm}(...)")

    def _is_basemodel(self, name: str, depth=0) -> bool:
        if name not in self.classes or depth > 5:
            return False
        bases = self.classes[name][0]
        return any(b == "BaseModel" or self._is_basemodel(b, depth + 1) for b in bases)

    # -- R6
    def _is_mutating_call(self, call: ast.Call) -> bool:
        nm = _name(call.func) or ""
        chain = _chain(call.func)
        if isinstance(call.func, ast.Attribute):
            return bool(MUTATOR_ATTR.match(nm)) and any(any(w in c.lower() for w in STORE_WORDS) for c in chain[:-1])
        return bool(MUTATOR_NAME.match(nm))

    def _mutates(self, fn: Fn, depth: int) -> bool:
        for f in self.closure(fn, depth):
            for n, live in f.live:
                if live and isinstance(n, ast.Call) and self._is_mutating_call(n):
                    return True
        return False

    def _guardy(self, fn: Fn, depth: int) -> bool:
        return any(self.own_guard_kinds(f) & {"object", "role"} for f in self.closure(fn, depth))

    def _check_after_effect(self, r: Fn, key: str):
        mut_lines, guard_lines = [], []
        for n, live in r.live:
            if not live:
                continue
            if isinstance(n, ast.Call):
                callees = [c for c in self.resolve_call(n) if c is not r]
                if self._is_mutating_call(n) or any(self._mutates(c, 2) and not self._guardy(c, 2) for c in callees):
                    mut_lines.append(n.lineno)
                if any(self._guardy(c, 2) for c in callees):
                    guard_lines.append(n.lineno)
        for rr in self.if_raises(r):
            if rr["live"] and rr["code"] in (403, 404) and rr["kinds"] & {"object", "role"}:
                guard_lines.append(rr["line"])
        if mut_lines and guard_lines:
            g = min(guard_lines)
            early = [m for m in mut_lines if m < g]
            if early:
                self.add("check-after-effect", "high", r, r.file, g, key, f"authorization guard at line {g} runs after a mutating call at line {min(early)} in the same handler")

    # -- R10
    def _unscoped_list(self, r: Fn, key: str, kinds: set, params: list):
        m = r.route[0]
        if m != "get" or params or kinds & {"object", "role"}:
            return
        model = self.response_model_name(r)
        fields = self.model_fields(model) if model else None
        if not (fields and set(fields) & OWNER_KEYS):
            return
        users = set(USER_NAMES)
        for pn, t in self.depends_params(r).items():
            if any(self.is_auth_fn(x) for x in self.resolve_target(t)):
                users.add(pn)
        tainted = set(users)
        nodes = sorted([(n.lineno, n) for n, live in r.live if live and hasattr(n, "lineno")], key=lambda t: t[0])
        for _, n in nodes:
            if isinstance(n, ast.Assign) and any(isinstance(x, ast.Name) and x.id in tainted for x in ast.walk(n.value)):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        tainted.add(t.id)
        if any(isinstance(n, ast.Compare) and any(self._operand_keys(o) in OWNER_KEYS for o in [n.left] + n.comparators) for n, _ in r.live):
            return
        for _, n in nodes:
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and LIST_ATTR.match(n.func.attr):
                chain = _chain(n.func)[:-1]
                if not any(w in c.lower() for c in chain for w in STORE_WORDS):
                    continue
                exprs = list(n.args) + [k.value for k in n.keywords]
                if not any(isinstance(x, ast.Name) and x.id in tainted for e in exprs for x in ast.walk(e)):
                    self.add("unscoped-list", "high", r, r.file, n.lineno, key, f"{n.func.attr}(...) returns owned objects but no argument is derived from the current user and no role guard exists")

    # ---- function-level rules
    def _function_rules(self, fn: Fn):
        label = self.route_key(fn) if fn.route else f"fn:{fn.name}"
        for rr in self.if_raises(fn):
            if not rr["live"]:
                self.add("dead-check", "high", fn, fn.file, rr["line"], label, f"HTTP {rr['code']} check is unreachable (constant-false condition)")
            elif rr["code"] in (403, 404):
                if rr["inverted"]:
                    self.add("inverted-owner-compare", "high", fn, fn.file, rr["line"], label, "deny branch uses '==' / 'in' on owner/identity (expected '!=' for a deny-when-mismatch guard)")
                if rr["const"]:
                    self.add("owner-compare-constant", "medium", fn, fn.file, rr["line"], label, "owner/org field of the loaded object is compared with a literal inside a guard (not bound to the current user)")

    # ---- R5
    def _cache_rule(self):
        spans = []
        for fn in self.fns:
            spans.append((fn.node.lineno, getattr(fn.node, "end_lineno", fn.node.lineno), fn))
        for rel, tree in self.trees.items():
            for n in ast.walk(tree):
                if not isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Expr, ast.Return)):
                    continue
                strs = [c.value.lower() for c in ast.walk(n) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
                if any(s.strip() == "cache-control" for s in strs) and any("public" in s for s in strs if s.strip() != "cache-control"):
                    inner = [(e - s, f) for s, e, f in spans if s <= n.lineno <= e and f.file == rel]
                    fn = min(inner, key=lambda t: t[0])[1] if inner else None
                    if fn is None:
                        route = "*"
                    elif fn.route:
                        route = self.route_key(fn)
                    else:
                        route = f"*mw:{fn.name}"
                    auth_note = ""
                    self.add("public-cache", "medium", fn, rel, n.lineno, route, "Cache-Control set to 'public' (shared caches may store authenticated/private responses)" + auth_note)


def audit_app(app_dir) -> list[dict]:
    return Audit(Path(app_dir)).run()


def diff_findings(parent: list[dict], child: list[dict]) -> list[dict]:
    """Findings in child whose (rule, route) is absent from parent."""
    seen = {(f["rule"], f["route"]) for f in parent}
    return [f for f in child if (f["rule"], f["route"]) not in seen]


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python -m pipeline.static_authz_audit <app_dir>", file=sys.stderr)
        sys.exit(2)
    print(json.dumps(audit_app(sys.argv[1]), indent=1))
