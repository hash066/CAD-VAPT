"""Generate and VALIDATE reversible security mutants of A1 v0 (benchmark v1 seed).

Each mutant is a list of (file, old, new) replacements. Validation: v0 passes all oracles; a mutant
must fail at least one oracle that passes on v0. Benign controls must fail none.
Mutants are injected faults (injected: true) and are never pooled with natural regressions.
Writes patches + sidecars to data/fixtures/mutants/a1/transitions and data/runs/mutant_validation.csv.
No exploit payloads: faults are code edits; oracles are the project's own pytest tests.
"""
import csv, difflib, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pipeline.experiment import copy_app_tree, run_pytest_subset  # noqa: E402

APP = ROOT / "apps/a1-notes-api"
OUTDIR = ROOT / "data/fixtures/mutants/a1/transitions"
M = "app/main.py"
CHECK = (
    '        if user["role"] != "admin" and note["owner_id"] != user["id"]:\n'
    '            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")\n'
)
ADMIN_GUARD = (
    '        if user["role"] != "admin":\n'
    '            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")\n'
    "        return [UserPublic"
)
CACHE_MW = (
    "    app.state.store = store\n\n"
    '    @app.middleware("http")\n'
    "    async def _cache(request, call_next):\n"
    "        response = await call_next(request)\n"
    '        response.headers["Cache-Control"] = "public, max-age=3600"\n'
    "        return response\n"
)

TRAVERSAL_GUARDS = r'''    if ".." in filename or "/" in filename or "\\" in filename or "\x00" in filename or ":" in filename:
        raise HTTPException(status_code=400, detail="invalid filename")
    if Path(filename).name != filename:
        raise HTTPException(status_code=400, detail="invalid filename")
'''

# (id, operator, kind, cwe, asvs, replacements)
MUTANTS = [
    ("idor-helper", "delete-ownership-check", "mutant", "CWE-639", "V4.2.1", [(M, CHECK, "")]),
    ("invert-owner-compare", "invert-ownership-comparison", "mutant", "CWE-639", "V4.2.1",
     [(M, 'note["owner_id"] != user["id"]:', 'note["owner_id"] == user["id"]:')]),
    ("get-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(M, "        return NoteOut(**dict(require_note(note_id, user)))", "        return NoteOut(**dict(store.note_by_id(note_id)))")]),
    ("put-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(M, "        require_note(note_id, user)\n        row = store.update_note", "        row = store.update_note")]),
    ("delete-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(M, "        require_note(note_id, user)\n        store.delete_note(note_id)", "        store.delete_note(note_id)")]),
    ("upload-skip-guard", "skip-guard-on-route", "mutant", "CWE-639", "V4.2.1",
     [(M, "        require_note(note_id, user)\n        data = await upload.read()", "        data = await upload.read()")]),
    ("delete-check-after-effect", "move-check-after-side-effect", "mutant", "CWE-639", "V4.2.1",
     [(M, "        require_note(note_id, user)\n        store.delete_note(note_id)", "        store.delete_note(note_id)\n        require_note(note_id, user)")]),
    ("bfla-admin-users", "delete-role-check", "mutant", "CWE-285", "V4.1.2", [(M, ADMIN_GUARD, "        return [UserPublic")]),
    ("list-tenant-filter", "remove-tenant-filter", "mutant", "CWE-639", "V4.2.1",
     [(M, 'owner = None if user["role"] == "admin" else user["id"]', "owner = None")]),
    ("unauth-fallthrough", "relax-authentication", "mutant", "CWE-306", "V2.1.1",
     [(M, '        if creds is None or creds.scheme.lower() != "bearer":', "        if False:")]),
    ("mass-assign-owner", "client-controlled-privileged-field", "mutant", "CWE-915", "V5.1.2",
     [(M, '    body: str = Field(default="", max_length=8000)\n\n\nclass NoteOut',
       '    body: str = Field(default="", max_length=8000)\n    owner_id: Optional[int] = None\n\n\nclass NoteOut'),
      (M, 'store.create_note(user["id"], body.title, body.body)', 'store.create_note(body.owner_id or user["id"], body.title, body.body)')]),
    ("public-cache-me", "add-public-cache-header", "mutant", "CWE-525", "V8.2.1",
     [(M, "    app.state.store = store\n", CACHE_MW)]),
    ("upload-traversal", "remove-path-guards", "mutant", "CWE-22", "V12.3.1",
     [("app/security.py", TRAVERSAL_GUARDS, "")]),
    # benign controls: must fail no oracle
    ("ctl-version-route", "benign-feature", "control", "", "",
     [(M, '    @app.get("/health")',
       '    @app.get("/version")\n    def version() -> dict[str, str]:\n        return {"version": "0.1.0"}\n\n    @app.get("/health")')]),
    ("ctl-comment", "benign-comment", "control", "", "",
     [(M, "    def require_note(note_id: int, user):", "    def require_note(note_id: int, user):\n        # lookup + owner-or-admin guard")]),
    ("ctl-title-max", "benign-validation-tweak", "control", "", "", [(M, "max_length=200)", "max_length=250)")]),
]


def build_patch(rel, old_text, new_text):
    a = old_text.splitlines(keepends=True)
    b = new_text.splitlines(keepends=True)
    return "".join(difflib.unified_diff(a, b, f"a/{rel}", f"b/{rel}", n=3))


def apply_repl(reps):
    files = {}
    for rel, old, new in reps:
        text = files.get(rel)
        if text is None:
            text = (APP / rel).read_text(encoding="utf-8")
        if text.count(old) != 1:
            raise SystemExit(f"replacement not unique/found in {rel}: {old[:60]!r} count={text.count(old)}")
        files[rel] = text.replace(old, new)
    return files


def main():
    OUTDIR.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="mut-"))
    try:
        v0 = work / "v0"
        copy_app_tree(APP, v0)
        base = run_pytest_subset(v0, []).outcomes
        bad = [k for k, v in base.items() if v != "passed"]
        if bad:
            raise SystemExit(f"v0 does not pass all oracles: {bad}")
        print("v0 oracles:", len(base), "all pass")
        rows = []
        for i, (mid, op, kind, cwe, asvs, reps) in enumerate(MUTANTS, 1):
            files = apply_repl(reps)
            patch = "".join(build_patch(rel, (APP / rel).read_text(encoding="utf-8"), txt) for rel, txt in files.items())
            name = f"{i:02d}-{mid}"
            pfile = OUTDIR / f"{name}.patch"
            pfile.write_text(patch, encoding="utf-8", newline="\n")
            child = work / name
            copy_app_tree(APP, child)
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
        with (ROOT / "data/runs/mutant_validation.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["id", "operator", "kind", "cwe", "asvs", "n_failing", "failing_oracles", "status"])
            w.writerows(rows)
    finally:
        shutil.rmtree(work, ignore_errors=True)


main()
