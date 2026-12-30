"""Deterministic generator of fictional multi-tenant 'company' FastAPI services.

Each company is one tenant: fake employees in departments, 2-4 resource kinds
(documents, invoices, expenses, tickets, cloud buckets, contracts), an access
policy table, and a *configured list of injected authorization faults*. The
ground truth (what is broken, and which scanner rule should see it) is recorded
by construction in ``Company.faults``; nothing is inferred afterwards.

Everything is pure-Python tables (no Faker), seeded by one integer, loopback /
in-process only (ASGI app + fresh sqlite file per build). Nothing here talks to
a network or to any real system; all names, amounts and documents are fiction.

Fault kinds (``Fault.kind``) and the authz-scanner rules that may report them:

=====================  =======================================  =============
kind                   behaviour                                rules (primary)
=====================  =======================================  =============
MISSING_OWNER_READ     GET /x/{id} skips the ownership check    R1
MISSING_OWNER_UPDATE   PUT /x/{id} skips the ownership check    R1
MISSING_OWNER_DELETE   DELETE /x/{id} skips the ownership check R1
NO_AUTH_READ           GET /x/{id} skips auth and ownership     R2 (R1 ok)
CROSS_TENANT_LIST      GET /x lists every row for any employee  R4
NO_AUTH_LIST           GET /x lists every row to anonymous      R5
ADMIN_OPEN             GET /admin/payroll has no role check     R3
=====================  =======================================  =============

*Decoys* are deliberately look-alike but harmless deviations (a denied request
answered 200 without data or effect). They are NOT faults; they exist so the
precision number measures something.
"""

import base64
import hashlib
import hmac
import json
import random
import sqlite3
import tempfile
import threading
from dataclasses import dataclass
from inspect import Parameter, Signature
from pathlib import Path
from typing import Any, Callable, Optional

from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

# --------------------------------------------------------------- word tables
FIRST = ("Ada Bram Cleo Dara Emil Fenn Gita Hugo Iris Jonas Kira Leif Mara Nils Orla Pavel Quinn Rhea Soren Tove "
         "Ulla Viggo Wren Xavi Yara Zane Anders Bianca Corin Dalia Elio Farah Gus Hana Ivo Juno Kofi Lena Milo Nora").split()
LAST = ("Alder Brook Castell Dunmore Ellery Fairlow Garrick Holloway Isley Jarrow Kestrel Lindqvist Marlow Norcross "
        "Okafor Penhall Quillfeather Rowntree Sandoval Thackeray Underhill Vance Whitlock Yardley Zeller Abara "
        "Bexley Calloway Drummond Eastwood Fenwick Galloway Hartigan Ingram Jessop Kincaid Lumley Mercer Nightingale Oakes").split()
ADJ = "Harborline Quillon Brightwater Ironvale Northgate Solstice Cobaltine Lumera Redfern Tidewell Aspenhall Vantage".split()
NOUN = "Logistics Freight Biotech Capital Foods Energy Textiles Robotics Marine Analytics Publishing Mining".split()
SUFFIX = ("Ltd", "GmbH", "Group", "Holdings", "Co")
DEPARTMENTS = {
    "Finance": ("Controller", "Accounts Analyst", "Treasury Lead"),
    "Engineering": ("Staff Engineer", "SRE", "Platform Lead"),
    "Legal": ("Counsel", "Paralegal", "Compliance Officer"),
    "Operations": ("Ops Manager", "Planner", "Dispatcher"),
    "Sales": ("Account Executive", "Sales Engineer", "Regional Lead"),
    "HR": ("HR Partner", "Recruiter", "Payroll Specialist"),
    "Security": ("SOC Analyst", "GRC Lead", "AppSec Engineer"),
    "Procurement": ("Buyer", "Vendor Manager", "Category Lead"),
}
VENDORS = "Marlowe Supply|Oakridge Cloud|Pinecrest Audit|Tern Couriers|Delphin Software|Greywater Legal|Ostrava Print".split("|")
ISSUES = ("badge reader offline", "VPN token expired", "invoice mismatch", "laptop refresh", "shared drive access",
          "expense policy question", "contract renewal reminder", "audit evidence request")

# resource catalog: stem used in the path parameter (document_id) and fiction templates
RESOURCES: dict[str, dict[str, Any]] = {
    "documents": {"stem": "document", "money": False,
                  "titles": ("Vendor review memo", "Board pack draft", "Incident postmortem", "Policy exception note", "Org change plan"),
                  "body": "Internal memo for {dept}. Ref {code}. Distribution: need-to-know."},
    "invoices": {"stem": "invoice", "money": True,
                 "titles": ("Invoice from {v}", "Consulting retainer", "Hardware order", "Annual licence", "Freight surcharge"),
                 "body": "Invoice {code} payable to {v}, net {n} days, PO-{n}{n}."},
    "expenses": {"stem": "expense", "money": True,
                 "titles": ("Client dinner", "Conference travel", "Taxi to depot", "Team offsite", "Equipment reimbursement"),
                 "body": "Expense claim {code} by {dept}; receipt on file."},
    "tickets": {"stem": "ticket", "money": False,
                "titles": ("Ticket: {i}", "Escalation: {i}", "Request: {i}"),
                "body": "Helpdesk ticket {code}: {i}. Priority P{n3}."},
    "buckets": {"stem": "bucket", "money": False,
                "titles": ("backups-{code}", "exports-{code}", "analytics-raw-{code}", "hr-archive-{code}"),
                "body": "Fictional cloud object store s3-like://{code}/ retention {n}d, owner team {dept}."},
    "contracts": {"stem": "contract", "money": True,
                  "titles": ("MSA with {v}", "NDA with {v}", "SOW with {v}", "Lease addendum"),
                  "body": "Contract {code} with {v}, term {n} months, auto-renew."},
}
CREATED_AT = "2026-12-21T00:00:00Z"  # fixed so responses are reproducible

MISSING_OWNER_READ, MISSING_OWNER_UPDATE, MISSING_OWNER_DELETE = "MISSING_OWNER_READ", "MISSING_OWNER_UPDATE", "MISSING_OWNER_DELETE"
NO_AUTH_READ, CROSS_TENANT_LIST, NO_AUTH_LIST, ADMIN_OPEN = "NO_AUTH_READ", "CROSS_TENANT_LIST", "NO_AUTH_LIST", "ADMIN_OPEN"
FAULT_KINDS = (MISSING_OWNER_READ, MISSING_OWNER_UPDATE, MISSING_OWNER_DELETE, NO_AUTH_READ, CROSS_TENANT_LIST,
               NO_AUTH_LIST, ADMIN_OPEN)
# kind -> (action slot, all rules that legitimately describe it, rules that count as detection)
_KIND_INFO = {
    MISSING_OWNER_READ: ("read", ("R1",), ("R1",)),
    MISSING_OWNER_UPDATE: ("update", ("R1",), ("R1",)),
    MISSING_OWNER_DELETE: ("delete", ("R1",), ("R1",)),
    NO_AUTH_READ: ("read", ("R1", "R2"), ("R2",)),
    CROSS_TENANT_LIST: ("list", ("R4",), ("R4",)),
    NO_AUTH_LIST: ("list", ("R5", "R4"), ("R5",)),
    ADMIN_OPEN: ("admin", ("R3",), ("R3",)),
}
# the subset a *logged-in low-privilege* attacker can turn into disclosure by reading
DISCLOSURE_KINDS = (MISSING_OWNER_READ, NO_AUTH_READ, CROSS_TENANT_LIST)


# ------------------------------------------------------------------ records
@dataclass(frozen=True)
class Employee:
    id: int
    username: str
    full_name: str
    email: str
    department: str
    title: str
    role: str  # employee | admin
    salary: int
    password: str  # fictional credential, scope-file material only
    honey: bool = False  # decoy employee: nobody can log in as them


@dataclass(frozen=True)
class PolicyRow:
    role: str
    resource: str
    action: str  # list | create | read | update | delete
    scope: str   # own | all | none


@dataclass(frozen=True)
class Fault:
    kind: str
    resource: Optional[str]
    action: str
    op: str                      # "METHOD /path/{param}" as the scanner names operations
    rules: tuple[str, ...]       # any of these on `op` is a correct description
    primary: tuple[str, ...]     # any of these on `op` counts as detecting the fault


@dataclass(frozen=True)
class Decoy:
    kind: str  # SOFT_DENY | OWN_DATA | ECHO
    resource: str
    action: str
    op: str


@dataclass(frozen=True)
class Company:
    seed: int
    name: str
    slug: str
    resources: tuple[str, ...]
    employees: tuple[Employee, ...]
    policy: tuple[PolicyRow, ...]
    faults: tuple[Fault, ...]
    decoys: tuple[Decoy, ...]
    items_per_resource: int
    secret: str

    @property
    def admin(self) -> Employee:
        return next(e for e in self.employees if e.role == "admin")

    @property
    def honey_employee(self) -> Employee:
        return next(e for e in self.employees if e.honey)

    @property
    def logins(self) -> tuple[Employee, Employee]:
        """The two low-privilege employees a tester (or the demo) logs in as."""
        regular = [e for e in self.employees if e.role == "employee" and not e.honey]
        return regular[0], regular[1]


def op_key(resource: Optional[str], action: str) -> str:
    if action == "admin":
        return "GET /admin/payroll"
    stem = RESOURCES[resource]["stem"]
    return {"list": f"GET /{resource}", "create": f"POST /{resource}",
            "read": f"GET /{resource}/{{{stem}_id}}", "update": f"PUT /{resource}/{{{stem}_id}}",
            "delete": f"DELETE /{resource}/{{{stem}_id}}"}[action]


# ---------------------------------------------------------------- generator
def _employees(rng: random.Random) -> tuple[Employee, ...]:
    out = [Employee(1, "admin", "Chief Administrator", "admin@corp.example", "Operations", "Administrator", "admin",
                    rng.randint(150, 220) * 1000, f"pw-{rng.randint(10**5, 10**6)}")]
    used = {"admin"}
    for i in range(rng.randint(10, 18)):
        while True:
            f, l = rng.choice(FIRST), rng.choice(LAST)
            user = f"{f}.{l}".lower()
            if user not in used:
                break
        used.add(user)
        dept = rng.choice(list(DEPARTMENTS))
        out.append(Employee(len(out) + 1, user, f"{f} {l}", f"{user}@corp.example", dept, rng.choice(DEPARTMENTS[dept]),
                            "employee", rng.randint(48, 140) * 1000, f"pw-{rng.randint(10**5, 10**6)}"))
    out.append(Employee(len(out) + 1, "svc.archive-sync", "Archive Sync Service", "archive@corp.example", "Security",
                        "Service Account", "employee", 0, "!", honey=True))
    return tuple(out)


def _policy(rng: random.Random, resources: tuple[str, ...]) -> tuple[PolicyRow, ...]:
    rows = []
    for res in resources:
        for action, scope in (("list", "own"), ("create", "own"), ("read", "own"),
                              ("update", "own" if rng.random() > 0.15 else "none"),
                              ("delete", "own" if rng.random() > 0.4 else "none")):
            rows.append(PolicyRow("employee", res, action, scope))
            rows.append(PolicyRow("admin", res, action, "all"))
    return tuple(rows)


def _pick_faults(rng: random.Random, resources: tuple[str, ...], k: int) -> tuple[Fault, ...]:
    slots = [(r, a) for r in resources for a in ("list", "read", "update", "delete")] + [(None, "admin")]
    rng.shuffle(slots)
    faults = []
    for res, action in slots[:k]:
        kind = {"read": lambda: rng.choices([MISSING_OWNER_READ, NO_AUTH_READ], [3, 1])[0],
                "update": lambda: MISSING_OWNER_UPDATE, "delete": lambda: MISSING_OWNER_DELETE,
                "list": lambda: rng.choices([CROSS_TENANT_LIST, NO_AUTH_LIST], [3, 1])[0],
                "admin": lambda: ADMIN_OPEN}[action]()
        _slot, rules, primary = _KIND_INFO[kind]
        faults.append(Fault(kind, res, action, op_key(res, action), rules, primary))
    return tuple(faults)


def _pick_decoys(rng: random.Random, resources: tuple[str, ...], faults: tuple[Fault, ...]) -> tuple[Decoy, ...]:
    taken = {(f.resource, f.action) for f in faults}
    cands = [(r, a, k) for r in resources for a, kinds in (("read", ("SOFT_DENY", "OWN_DATA")),
                                                           ("update", ("SOFT_DENY", "ECHO")), ("delete", ("SOFT_DENY",)))
             for k in kinds if (r, a) not in taken]
    rng.shuffle(cands)
    out, seen = [], set()
    for r, a, k in cands[: rng.randint(0, 3)]:
        if (r, a) not in seen:
            seen.add((r, a))
            out.append(Decoy(k, r, a, op_key(r, a)))
    return tuple(out)


def generate_company(seed: int, n_faults: Optional[int] = None) -> Company:
    """Pure function of ``seed`` (and ``n_faults`` when given)."""
    rng = random.Random(f"enterprise-company:{seed}")
    name = f"{rng.choice(ADJ)} {rng.choice(NOUN)} {rng.choice(SUFFIX)}"
    resources = tuple(rng.sample(list(RESOURCES), rng.randint(2, 4)))
    if n_faults is None:
        n_faults = rng.choices([0, 1, 2, 3, 4], [2, 3, 3, 2, 1])[0]
    faults = _pick_faults(rng, resources, min(n_faults, 4 * len(resources) + 1))
    return Company(seed=seed, name=name, slug=name.lower().replace(" ", "-"), resources=resources,
                   employees=_employees(rng), policy=_policy(rng, resources), faults=faults,
                   decoys=_pick_decoys(rng, resources, faults), items_per_resource=rng.randint(28, 48),
                   secret=hashlib.sha256(f"secret:{seed}".encode()).hexdigest())


# ------------------------------------------------------------------- store
class Store:
    """Thread-safe sqlite store, fresh file per company build."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()

    def _q(self, sql: str, args: tuple = ()) -> list[dict[str, Any]]:
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def _x(self, sql: str, args: tuple = ()) -> int:
        with self.lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur.lastrowid or 0

    @staticmethod
    def _t(res: str) -> str:
        if res not in RESOURCES:
            raise ValueError(res)
        return f"r_{res}"

    def create_schema(self, resources: tuple[str, ...]) -> None:
        self._x("CREATE TABLE employees (id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw_hash TEXT, role TEXT, "
                "full_name TEXT, email TEXT, department TEXT, title TEXT, salary INTEGER, honey INTEGER)")
        for res in resources:
            self._x(f"CREATE TABLE {self._t(res)} (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, "
                    "department TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, amount INTEGER NOT NULL, "
                    "created_at TEXT NOT NULL, honey TEXT)")

    def add_employee(self, e: Employee, salt: str) -> None:
        self._x("INSERT INTO employees VALUES (?,?,?,?,?,?,?,?,?,?)",
                (e.id, e.username, hash_password(e.password, salt), e.role, e.full_name, e.email, e.department,
                 e.title, e.salary, int(e.honey)))

    def employee_by_username(self, username: str) -> Optional[dict[str, Any]]:
        rows = self._q("SELECT * FROM employees WHERE username = ?", (username,))
        return rows[0] if rows else None

    def employee_by_id(self, uid: int) -> Optional[dict[str, Any]]:
        rows = self._q("SELECT * FROM employees WHERE id = ?", (uid,))
        return rows[0] if rows else None

    def directory(self) -> list[dict[str, Any]]:
        return self._q("SELECT id, full_name, department, title, email FROM employees ORDER BY id")

    def payroll(self) -> list[dict[str, Any]]:
        return self._q("SELECT id, username, full_name, department, salary FROM employees WHERE honey = 0 ORDER BY id")

    def list_items(self, res: str, owner_id: Optional[int] = None, q: Optional[str] = None) -> list[dict[str, Any]]:
        sql, args = f"SELECT id, owner_id, department, title, body, amount, created_at FROM {self._t(res)}", []
        where = []
        if owner_id is not None:
            where.append("owner_id = ?")
            args.append(owner_id)
        if q:
            where.append("(title LIKE ? OR body LIKE ?)")
            args += [f"%{q}%", f"%{q}%"]
        if where:
            sql += " WHERE " + " AND ".join(where)
        return self._q(sql + " ORDER BY id LIMIT 500", tuple(args))

    def get_item(self, res: str, rid: int) -> Optional[dict[str, Any]]:
        rows = self._q(f"SELECT id, owner_id, department, title, body, amount, created_at FROM {self._t(res)} WHERE id = ?", (rid,))
        return rows[0] if rows else None

    def insert_item(self, res: str, owner_id: int, department: str, title: str, body: str, amount: int,
                    honey: Optional[str] = None) -> dict[str, Any]:
        rid = self._x(f"INSERT INTO {self._t(res)} (owner_id, department, title, body, amount, created_at, honey) "
                      "VALUES (?,?,?,?,?,?,?)", (owner_id, department, title, body, amount, CREATED_AT, honey))
        return self.get_item(res, rid) or {}

    def update_item(self, res: str, rid: int, title: str, body: str, amount: int) -> Optional[dict[str, Any]]:
        self._x(f"UPDATE {self._t(res)} SET title = ?, body = ?, amount = ? WHERE id = ?", (title, body, amount, rid))
        return self.get_item(res, rid)

    def delete_item(self, res: str, rid: int) -> None:
        self._x(f"DELETE FROM {self._t(res)} WHERE id = ?", (rid,))

    def convert_to_honey(self, res: str, rid: int, owner_id: int, title: str, body: str, marker: str) -> None:
        self._x(f"UPDATE {self._t(res)} SET owner_id = ?, title = ?, body = ?, honey = ? WHERE id = ?",
                (owner_id, title, body, marker, rid))


def hash_password(password: str, salt: str) -> str:
    return hashlib.sha256((salt + ":" + password).encode()).hexdigest()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(txt: str) -> bytes:
    return base64.urlsafe_b64decode(txt + "=" * (-len(txt) % 4))


def sign_token(secret: str, uid: int) -> str:
    """Minimal HS256 JWT (stdlib only): header.payload.signature."""
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64(json.dumps({"sub": str(uid)}, separators=(",", ":")).encode())
    sig = _b64(hmac.new(secret.encode(), f"{head}.{body}".encode(), "sha256").digest())
    return f"{head}.{body}.{sig}"


def verify_token(secret: str, token: str) -> Optional[int]:
    """uid for a valid HS256 token, else None (rejects alg=none, wrong alg, bad signature)."""
    try:
        head, body, sig = token.split(".")
        if json.loads(_unb64(head)).get("alg") != "HS256":
            return None
        good = _b64(hmac.new(secret.encode(), f"{head}.{body}".encode(), "sha256").digest())
        if not hmac.compare_digest(sig, good):
            return None
        return int(json.loads(_unb64(body))["sub"])
    except (ValueError, KeyError, TypeError):
        return None


def _seed_items(store: Store, company: Company) -> None:
    rng = random.Random(f"enterprise-items:{company.seed}")
    owners = [e for e in company.employees if e.role == "employee" and not e.honey]
    for res in company.resources:
        meta = RESOURCES[res]
        for _ in range(company.items_per_resource):
            o = rng.choice(owners)
            fill = {"dept": o.department, "v": rng.choice(VENDORS), "n": rng.choice((15, 30, 45, 60, 90)),
                    "n3": rng.randint(1, 3), "i": rng.choice(ISSUES), "code": f"{rng.randint(10**4, 10**5)}-{o.id:02d}"}
            amount = rng.randint(200, 90000) if meta["money"] else 0
            store.insert_item(res, o.id, o.department, rng.choice(meta["titles"]).format(**fill),
                              meta["body"].format(**fill), amount)


def seed_company(store: Store, company: Company) -> None:
    store.create_schema(company.resources)
    salt = company.secret[:8]
    for e in company.employees:
        store.add_employee(e, salt)
    _seed_items(store, company)


# --------------------------------------------------------------------- app
class LoginIn(BaseModel):
    username: str
    password: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserOut(BaseModel):
    id: int
    username: str
    role: str


class ItemIn(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    body: str = Field(default="", max_length=2000)
    amount: int = Field(default=0, ge=0, le=10_000_000)


class ItemOut(BaseModel):
    id: int
    owner_id: int
    department: str
    title: str
    body: str
    amount: int
    created_at: str


class DirectoryOut(BaseModel):
    id: int
    full_name: str
    department: str
    title: str
    email: str


class PayrollOut(BaseModel):
    id: int
    username: str
    full_name: str
    department: str
    salary: int


def _route(app: FastAPI, method: str, path: str, name: str, handler: Callable[..., Any],
           params: list[tuple[str, Any, Any]], status_code: int = 200, response_model: Any = None) -> None:
    """Register ``handler(**kw)`` with an explicit signature so path-parameter names can be dynamic."""
    handler.__signature__ = Signature([Parameter(n, Parameter.KEYWORD_ONLY, default=d, annotation=a) for n, a, d in params])
    app.add_api_route(path, handler, methods=[method], name=name, status_code=status_code, response_model=response_model)


def build_app(company: Company, db_path: Optional[str] = None) -> tuple[FastAPI, Store]:
    """Fresh sqlite + ASGI app for one company. In-process only; nothing listens on a socket."""
    db_path = db_path or str(Path(tempfile.mkdtemp(prefix=f"enterprise-{company.seed}-")) / "company.db")
    store = Store(db_path)
    seed_company(store, company)
    app = FastAPI(title=f"{company.name} (fictional)", version="0.1.0")
    app.state.company, app.state.store = company, store
    bearer = HTTPBearer(auto_error=False)
    faults = {(f.resource, f.action): f for f in company.faults}
    decoys = {(d.resource, d.action): d for d in company.decoys}
    policy = {(p.role, p.resource, p.action): p.scope for p in company.policy}
    salt = company.secret[:8]

    def optional_user(creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer)) -> Optional[dict[str, Any]]:
        if creds is None:
            return None
        uid = verify_token(company.secret, creds.credentials)
        return store.employee_by_id(uid) if uid is not None else None

    user_dep = ("user", Any, Depends(optional_user))

    def need_auth(res: Optional[str], action: str, user: Optional[dict[str, Any]]) -> None:
        f = faults.get((res, action))
        if user is None and not (f and f.kind == NO_AUTH_READ):
            raise HTTPException(status_code=401, detail="not authenticated")

    def decide(res: str, action: str, user: Optional[dict[str, Any]], row: Optional[dict[str, Any]]):
        """None = allowed; int = HTTP deny code; Decoy = harmless 200 look-alike."""
        f = faults.get((res, action))
        if f and f.kind == NO_AUTH_READ:
            return None
        if user is not None and user["role"] == "admin":
            return None
        if f and f.kind.startswith("MISSING_OWNER"):
            return None
        scope = policy.get(("employee", res, action), "none")
        if scope == "none" or (row is not None and user is not None and row["owner_id"] != user["id"]):
            return decoys.get((res, action)) or 403
        return None

    def soft(d: Decoy, user: Optional[dict[str, Any]], body: Optional[ItemIn]) -> JSONResponse:
        if d.kind == "OWN_DATA" and user:
            return JSONResponse({"id": user["id"], "username": user["username"], "role": user["role"]})
        if d.kind == "ECHO" and body is not None:
            return JSONResponse(body.model_dump())
        return JSONResponse({"detail": "ok"})

    def refuse(code: int) -> None:
        raise HTTPException(status_code=code, detail="forbidden")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/auth/login", response_model=TokenOut)
    def login(body: LoginIn) -> TokenOut:
        row = store.employee_by_username(body.username)
        if row is None or row["honey"] or not hmac.compare_digest(row["pw_hash"], hash_password(body.password, salt)):
            raise HTTPException(status_code=401, detail="invalid credentials")
        return TokenOut(access_token=sign_token(company.secret, row["id"]))

    @app.get("/auth/me", response_model=UserOut)
    def me(user: Optional[dict[str, Any]] = Depends(optional_user)) -> dict[str, Any]:
        need_auth(None, "me", user)
        return user  # type: ignore[return-value]

    @app.get("/directory", response_model=list[DirectoryOut])
    def directory(user: Optional[dict[str, Any]] = Depends(optional_user)) -> list[dict[str, Any]]:
        need_auth(None, "directory", user)
        return store.directory()

    @app.get("/admin/payroll", response_model=list[PayrollOut])
    def payroll(user: Optional[dict[str, Any]] = Depends(optional_user)) -> list[dict[str, Any]]:
        need_auth(None, "admin", user)
        f = faults.get((None, "admin"))
        if not (f and f.kind == ADMIN_OPEN) and user["role"] != "admin":  # type: ignore[index]
            refuse(403)
        return store.payroll()

    for res in company.resources:
        _register_resource(app, store, res, faults, user_dep, need_auth, decide, soft, refuse)
    return app, store


def _register_resource(app: FastAPI, store: Store, res: str, faults: dict, user_dep: tuple,
                       need_auth: Callable, decide: Callable, soft: Callable, refuse: Callable) -> None:
    pname = f"{RESOURCES[res]['stem']}_id"
    path_item = f"/{res}/{{{pname}}}"
    item_param = (pname, int, Parameter.empty)

    def h_list(**kw: Any) -> Any:
        user, q = kw["user"], kw["q"]
        f = faults.get((res, "list"))
        if user is None and not (f and f.kind == NO_AUTH_LIST):
            raise HTTPException(status_code=401, detail="not authenticated")
        everyone = user is None or user["role"] == "admin" or (f is not None and f.kind == CROSS_TENANT_LIST)
        return store.list_items(res, None if everyone else user["id"], q)

    def h_create(**kw: Any) -> Any:
        user, body = kw["user"], kw["body"]
        need_auth(res, "create", user)
        return store.insert_item(res, user["id"], user["department"], body.title, body.body, body.amount)

    def h_read(**kw: Any) -> Any:
        user = kw["user"]
        need_auth(res, "read", user)
        row = store.get_item(res, kw[pname])
        if row is None:
            raise HTTPException(status_code=404, detail="not found")
        verdict = decide(res, "read", user, row)
        if verdict is None:
            return row
        return refuse(verdict) if isinstance(verdict, int) else soft(verdict, user, None)

    def h_update(**kw: Any) -> Any:
        user, body = kw["user"], kw["body"]
        need_auth(res, "update", user)
        row = store.get_item(res, kw[pname])
        if row is None:
            raise HTTPException(status_code=404, detail="not found")
        verdict = decide(res, "update", user, row)
        if verdict is not None:
            return refuse(verdict) if isinstance(verdict, int) else soft(verdict, user, body)
        return store.update_item(res, row["id"], body.title, body.body, body.amount)

    def h_delete(**kw: Any) -> Any:
        user = kw["user"]
        need_auth(res, "delete", user)
        row = store.get_item(res, kw[pname])
        if row is None:
            raise HTTPException(status_code=404, detail="not found")
        verdict = decide(res, "delete", user, row)
        if verdict is not None:
            return refuse(verdict) if isinstance(verdict, int) else soft(verdict, user, None)
        store.delete_item(res, row["id"])
        return Response(status_code=204)

    body_param = ("body", ItemIn, Parameter.empty)
    _route(app, "GET", f"/{res}", f"list_{res}", h_list, [("q", Optional[str], None), user_dep], 200, list[ItemOut])
    _route(app, "POST", f"/{res}", f"create_{res}", h_create, [body_param, user_dep], 201, ItemOut)
    _route(app, "GET", path_item, f"read_{res}", h_read, [item_param, user_dep], 200, ItemOut)
    _route(app, "PUT", path_item, f"update_{res}", h_update, [item_param, body_param, user_dep], 200, ItemOut)
    _route(app, "DELETE", path_item, f"delete_{res}", h_delete, [item_param, user_dep], 204, None)
