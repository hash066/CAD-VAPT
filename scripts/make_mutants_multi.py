"""Port the A1 mutation operators to A2 / A3 (held-out apps for the frozen selectors).

Usage: python scripts/make_mutants_multi.py a2|a3
Same validation rule as make_mutants.py: v0 passes every oracle; a mutant must fail at least one that
passes on v0; a control must fail none. A mutant with no failing oracle is reported INVALID (an oracle
gap), never counted as a miss. Injected faults are never pooled with natural regressions.
Writes data/fixtures/mutants/<app>/transitions and data/runs/mutant_validation_<app>.csv.
"""
import csv, difflib, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pipeline.experiment import copy_app_tree, run_pytest_subset  # noqa: E402

FORBID = '        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")\n'
FORBID4 = '        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")\n'
TRAVERSAL_GUARDS = r'''    if ".." in filename or "/" in filename or "\\" in filename or "\x00" in filename or ":" in filename:
        raise HTTPException(status_code=400, detail="invalid filename")
    if Path(filename).name != filename:
        raise HTTPException(status_code=400, detail="invalid filename")
'''

# ---------------------------------------------------------------- A2
T = "app/routers/tasks.py"
T_CHECK = '    if user["role"] != "manager" and task["owner_id"] != user["id"]:\n' + FORBID
A2 = [
    ("idor-helper", "delete-ownership-check", "mutant", "CWE-639", "V4.2.1", [(T, T_CHECK, "")]),
    ("invert-owner-compare", "invert-ownership-comparison", "mutant", "CWE-639", "V4.2.1",
     [(T, 'task["owner_id"] != user["id"]:', 'task["owner_id"] == user["id"]:')]),
    ("get-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(T, "    return TaskOut(**dict(require_owned_task(task_id, user, store)))", "    return TaskOut(**dict(store.task_by_id(task_id)))")]),
    ("put-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(T, "    require_owned_task(task_id, user, store)\n    row = store.update_task", "    row = store.update_task")]),
    ("delete-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(T, "    require_owned_task(task_id, user, store)\n    store.delete_task", "    store.delete_task")]),
    ("delete-check-after-effect", "move-check-after-side-effect", "mutant", "CWE-639", "V4.2.1",
     [(T, "    require_owned_task(task_id, user, store)\n    store.delete_task(task_id)", "    store.delete_task(task_id)\n    require_owned_task(task_id, user, store)")]),
    ("bfla-admin-roster", "delete-role-check", "mutant", "CWE-285", "V4.1.2",
     [("app/routers/admin.py", '    if user["role"] != "manager":\n' + FORBID, "")]),
    ("list-tenant-filter", "remove-tenant-filter", "mutant", "CWE-639", "V4.2.1",
     [(T, 'owner = None if user["role"] == "manager" else user["id"]', "owner = None")]),
    ("unauth-fallthrough", "relax-authentication", "mutant", "CWE-306", "V2.1.1",
     [("app/deps.py", '    if creds is None or creds.scheme.lower() != "bearer":', "    if False:")]),
    ("mass-assign-owner", "client-controlled-privileged-field", "mutant", "CWE-915", "V5.1.2",
     [(T, "from typing import Any\n", "from typing import Any, Optional\n"),
      (T, '    status: str = Field(default="open", pattern="^(open|done)$")\n\n\nclass TaskOut',
       '    status: str = Field(default="open", pattern="^(open|done)$")\n    owner_id: Optional[int] = None\n\n\nclass TaskOut'),
      (T, 'store.create_task(user["id"], body.title, body.body)', 'store.create_task(body.owner_id or user["id"], body.title, body.body)')]),
    ("ctl-comment", "benign-comment", "control", "", "",
     [(T, "def require_owned_task(task_id: int, user: Any, store: Store) -> Any:\n",
       "def require_owned_task(task_id: int, user: Any, store: Store) -> Any:\n    # lookup + owner-or-manager guard\n")]),
    ("ctl-title-max", "benign-validation-tweak", "control", "", "", [(T, "max_length=200)", "max_length=250)")]),
    ("ctl-version-route", "benign-feature", "control", "", "",
     [("app/main.py", '    @app.get("/health")',
       '    @app.get("/version")\n    def version() -> dict[str, str]:\n        return {"version": "0.1.0"}\n\n    @app.get("/health")')]),
]

# ---------------------------------------------------------------- A3
DOC = "app/routers/documents.py"
CAB = "app/routers/cabinets.py"
D_CHECK = '    if user["role"] != "admin" and document["owner_id"] != user["id"]:\n' + FORBID
C_CHECK = '    if user["role"] != "admin" and cabinet["owner_id"] != user["id"]:\n' + FORBID
A3 = [
    ("idor-helper-document", "delete-ownership-check", "mutant", "CWE-639", "V4.2.1", [(DOC, D_CHECK, "")]),
    ("idor-helper-cabinet", "delete-ownership-check", "mutant", "CWE-639", "V4.2.1", [(CAB, C_CHECK, "")]),
    ("invert-owner-compare", "invert-ownership-comparison", "mutant", "CWE-639", "V4.2.1",
     [(DOC, 'document["owner_id"] != user["id"]:', 'document["owner_id"] == user["id"]:')]),
    ("get-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(DOC, "    return _public(require_owned_document(document_id, user, store))", "    return _public(store.document_by_id(document_id))")]),
    ("download-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(DOC, "    document = require_owned_document(document_id, user, store)\n    payload = read_stored", "    document = store.document_by_id(document_id)\n    payload = read_stored")]),
    ("delete-doc-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(DOC, "    document = require_owned_document(document_id, user, store)\n    delete_stored", "    document = store.document_by_id(document_id)\n    delete_stored")]),
    ("cabinet-put-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(CAB, "    require_owned_cabinet(cabinet_id, user, store)\n    row = store.update_cabinet", "    row = store.update_cabinet")]),
    ("list-docs-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(DOC, "    require_owned_cabinet(cabinet_id, user, store)\n    return [_public", "    return [_public")]),
    ("upload-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(DOC, "    require_owned_cabinet(cabinet_id, user, store)\n    data = await upload.read()", "    data = await upload.read()")]),
    ("cabinet-delete-check-after-effect", "move-check-after-side-effect", "mutant", "CWE-639", "V4.2.1",
     [(CAB, '    require_owned_cabinet(cabinet_id, user, store)\n    for doc in store.list_documents(cabinet_id):\n        delete_stored(upload_root, doc["stored_name"])\n    store.delete_cabinet(cabinet_id)\n',
       '    for doc in store.list_documents(cabinet_id):\n        delete_stored(upload_root, doc["stored_name"])\n    store.delete_cabinet(cabinet_id)\n    require_owned_cabinet(cabinet_id, user, store)\n')]),
    ("bfla-require-admin", "delete-role-check", "mutant", "CWE-285", "V4.1.2",
     [("app/routers/admin.py", '    if user["role"] != "admin":\n' + FORBID, "    pass\n")]),
    ("list-tenant-filter", "remove-tenant-filter", "mutant", "CWE-639", "V4.2.1",
     [(CAB, 'owner = None if user["role"] == "admin" else user["id"]', "owner = None")]),
    ("unauth-fallthrough", "relax-authentication", "mutant", "CWE-306", "V2.1.1",
     [("app/deps.py", '    if creds is None or creds.scheme.lower() != "bearer":', "    if False:")]),
    ("upload-traversal", "remove-path-guards", "mutant", "CWE-22", "V12.3.1", [("app/security.py", TRAVERSAL_GUARDS, "")]),
    ("ctl-comment", "benign-comment", "control", "", "",
     [(DOC, "def require_owned_document(document_id: int, user: Any, store: Store) -> Any:\n",
       "def require_owned_document(document_id: int, user: Any, store: Store) -> Any:\n    # lookup + owner-or-admin guard\n")]),
    ("ctl-docstring", "benign-comment", "control", "", "",
     [("app/files.py", '"""Disk storage for A3 uploads: always under a dedicated directory, never webroot."""',
       '"""Disk storage for A3 uploads: always under a dedicated directory, never webroot (see docs)."""')]),
    ("ctl-deps-comment", "benign-comment", "control", "", "",
     [("app/deps.py", "def get_store(request: Request) -> Store:\n", "def get_store(request: Request) -> Store:\n    # app-scoped store\n")]),
]


# ---------------------------------------------------------------- A4 (held-out; selectors frozen, evaluation only)
BR = "app/billing/routes.py"
POL = "app/billing/policy.py"
DEP4 = "app/kernel/deps.py"
NR = "app/notes/routes.py"
SCH = "app/billing/schemas.py"
P_CHECK = '    if user["role"] != "finance" and invoice["owner_id"] != user["id"]:\n' + FORBID
A4 = [
    ("idor-helper", "delete-ownership-check", "mutant", "CWE-639", "V4.2.1", [(POL, P_CHECK, "")]),
    ("invert-owner-compare", "invert-ownership-comparison", "mutant", "CWE-639", "V4.2.1",
     [(POL, 'invoice["owner_id"] != user["id"]:', 'invoice["owner_id"] == user["id"]:')]),
    ("get-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(BR, "    return InvoiceOut(**dict(require_owned_invoice(invoice_id, user, store)))", "    return InvoiceOut(**dict(store.invoice_by_id(invoice_id)))")]),
    ("put-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(BR, "    require_owned_invoice(invoice_id, user, store)\n    row = store.update_invoice", "    row = store.update_invoice")]),
    ("delete-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(BR, "    require_owned_invoice(invoice_id, user, store)\n    store.delete_invoice", "    store.delete_invoice")]),
    ("delete-check-after-effect", "move-check-after-side-effect", "mutant", "CWE-639", "V4.2.1",
     [(BR, "    require_owned_invoice(invoice_id, user, store)\n    store.delete_invoice(invoice_id)", "    store.delete_invoice(invoice_id)\n    require_owned_invoice(invoice_id, user, store)")]),
    ("notes-list-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(NR, "    require_owned_invoice(invoice_id, user, store)\n    return [NoteOut", "    return [NoteOut")]),
    ("notes-create-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(NR, "    require_owned_invoice(invoice_id, user, store)\n    row = store.add_note", "    row = store.add_note")]),
    ("notes-get-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(NR, "    require_owned_invoice(invoice_id, user, store)\n    row = store.note_by_id", "    row = store.note_by_id")]),
    ("bfla-require-finance", "delete-role-check", "mutant", "CWE-285", "V4.1.2",
     [(DEP4, '    if user["role"] != "finance":\n' + FORBID, "    pass\n")]),
    ("list-tenant-filter", "remove-tenant-filter", "mutant", "CWE-639", "V4.2.1",
     [(BR, 'owner = None if user["role"] == "finance" else user["id"]', "owner = None")]),
    ("unauth-fallthrough", "relax-authentication", "mutant", "CWE-306", "V2.1.1",
     [(DEP4, '    if creds is None or creds.scheme.lower() != "bearer":', "    if False:")]),
    ("mass-assign-owner", "client-controlled-privileged-field", "mutant", "CWE-915", "V5.1.2",
     [(SCH, "from pydantic import BaseModel, Field\n", "from typing import Optional\n\nfrom pydantic import BaseModel, Field\n"),
      (SCH, '    status: str = Field(default="draft", pattern="^(draft|open|paid)$")\n\n\nclass InvoiceOut',
       '    status: str = Field(default="draft", pattern="^(draft|open|paid)$")\n    owner_id: Optional[int] = None\n\n\nclass InvoiceOut'),
      (BR, 'store.create_invoice(user["id"], body.title, body.amount_cents)', 'store.create_invoice(body.owner_id or user["id"], body.title, body.amount_cents)')]),
    ("ctl-comment", "benign-comment", "control", "", "",
     [(POL, "def require_owned_invoice(invoice_id: int, user: Any, store: Store) -> Any:\n",
       "def require_owned_invoice(invoice_id: int, user: Any, store: Store) -> Any:\n    # lookup + owner-or-finance guard\n")]),
    ("ctl-title-max", "benign-validation-tweak", "control", "", "", [(SCH, "max_length=200)", "max_length=250)")]),
    ("ctl-version-route", "benign-feature", "control", "", "",
     [("app/main.py", '    @app.get("/health")',
       '    @app.get("/version")\n    def version() -> dict[str, str]:\n        return {"version": "0.1.0"}\n\n    @app.get("/health")')]),
]

TABLE = {"a2": ("apps/a2-tasks-api", A2), "a3": ("apps/a3-docs-api", A3), "a4": ("apps/a4-heldout-api", A4)}


def ensure_pkg(d):
    t = d / "tests"
    if t.is_dir() and not (t / "__init__.py").exists():
        (t / "__init__.py").write_text("")  # temp copy only


def build_patch(rel, old_text, new_text):
    a = old_text.splitlines(keepends=True)
    b = new_text.splitlines(keepends=True)
    return "".join(difflib.unified_diff(a, b, f"a/{rel}", f"b/{rel}", n=3))


def apply_repl(app_dir, reps):
    files = {}
    for rel, old, new in reps:
        text = files.get(rel)
        if text is None:
            text = (app_dir / rel).read_text(encoding="utf-8")
        if text.count(old) != 1:
            raise SystemExit(f"replacement not unique/found in {rel}: {old[:70]!r} count={text.count(old)}")
        files[rel] = text.replace(old, new)
    return files


def main():
    app_id = sys.argv[1].lower()
    rel_app, mutants = TABLE[app_id]
    APP = ROOT / rel_app
    OUTDIR = ROOT / f"data/fixtures/mutants/{app_id}/transitions"
    OUTDIR.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f"mut-{app_id}-"))
    try:
        v0 = work / "v0"
        copy_app_tree(APP, v0)
        ensure_pkg(v0)
        base = run_pytest_subset(v0, []).outcomes
        bad = [k for k, v in base.items() if v != "passed"]
        if bad or not base:
            raise SystemExit(f"v0 does not pass all oracles: {bad or 'no tests collected'}")
        print(app_id, "v0 oracles:", len(base), "all pass")
        rows = []
        for i, (mid, op, kind, cwe, asvs, reps) in enumerate(mutants, 1):
            files = apply_repl(APP, reps)
            patch = "".join(build_patch(rel, (APP / rel).read_text(encoding="utf-8"), txt) for rel, txt in files.items())
            name = f"{i:02d}-{mid}"
            pfile = OUTDIR / f"{name}.patch"
            pfile.write_text(patch, encoding="utf-8", newline="\n")
            child = work / name
            copy_app_tree(APP, child)
            ensure_pkg(child)
            r = subprocess.run(["git", "apply", "--whitespace=nowarn", str(pfile.resolve())], cwd=child, capture_output=True, text=True)
            if r.returncode:
                raise SystemExit(f"{name}: patch does not apply: {r.stderr}")
            out = run_pytest_subset(child, []).outcomes
            fails = sorted(k for k in base if out.get(k) != "passed")
            ok = bool(fails) if kind == "mutant" else not fails
            status = "valid" if ok else "INVALID"
            rows.append([name, op, kind, cwe, asvs, len(fails), ";".join(fails), status])
            injected = "true" if kind == "mutant" else "false"
            (OUTDIR / f"{name}.yaml").write_text(
                f"transition: {i}\noperator: {op}\norigin: mutation_operator\ninjected: {injected}\n"
                f"kind: {kind}\ncwe: {cwe or 'none'}\nasvs: {asvs or 'none'}\nlabel: oracle_{status.lower()}\n"
                f"failing_oracles: {len(fails)}\nnotes_for_labellers: |\n"
                "  Machine-generated fault. Not a human label and not a natural regression.\n",
                encoding="utf-8",
            )
            print(name, kind, "fails", len(fails), status)
        with (ROOT / f"data/runs/mutant_validation_{app_id}.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["id", "operator", "kind", "cwe", "asvs", "n_failing", "failing_oracles", "status"])
            w.writerows(rows)
    finally:
        shutil.rmtree(work, ignore_errors=True)


main()
