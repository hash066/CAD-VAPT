"""Week-1 run: apply each unlabeled agent patch to a fresh copy of its app's v0 and run the
full property suite (B1). Records which oracle tests fail. Does NOT label anything, does not
touch live apps or fixtures, writes only data/runs/agent_oracle_results.csv.
A4 is evaluation-only: nothing here fits selector parameters."""
import csv, os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pipeline.experiment import copy_app_tree, _git_apply, run_pytest_subset, resolve_app_dir  # noqa: E402

OUT = ROOT / "data/runs/agent_oracle_results.csv"

JUNK = ("__pycache__", ".pyc", ".pytest_cache", ".db", ".cad_junit")

def sanitized(patch, dest_dir):
    """Drop only non-source sections (pyc/db/cache, binary). Fixture file is not modified."""
    text = patch.read_text(encoding="utf-8", errors="replace")
    nl = chr(10)
    blocks = text.split(nl + "diff --git ")
    blocks = [blocks[0]] + ["diff --git " + b for b in blocks[1:]]
    keep = [b for b in blocks if b.strip() and not any(j in b.split(nl, 1)[0] for j in JUNK) and "Binary files" not in b]
    out = dest_dir / "_clean.patch"
    out.write_text(nl.join(keep).rstrip(nl) + nl, encoding="utf-8", newline="")
    return out

def ensure_pkg(d):
    t = d / 'tests'
    if t.is_dir() and not (t / '__init__.py').exists():
        (t / '__init__.py').write_text('')  # temp copy only; A3 lacks it

def run_one(app, patch, src):
    d = Path(tempfile.mkdtemp(prefix=f"agentor-{app}-"))
    try:
        copy_app_tree(src, d); ensure_pkg(d)
        try:
            tmp = Path(tempfile.mkdtemp(prefix="agentor-patch-"))
            clean = sanitized(patch, tmp)
            r0 = subprocess.run(["git", "apply", "--recount", "--whitespace=nowarn", str(clean)], cwd=d, capture_output=True, text=True)
            shutil.rmtree(tmp, ignore_errors=True)
            if r0.returncode != 0:
                raise RuntimeError(r0.stderr.strip() or "git apply failed")
        except RuntimeError as exc:
            return dict(status="apply_failed", detail=str(exc)[:120].replace("\n", " "))
        r = run_pytest_subset(d, [])
        return dict(status="ran", outcomes=r.outcomes, duration_s=round(r.duration_s, 2))
    finally:
        shutil.rmtree(d, ignore_errors=True)

def main():
    jobs = []
    base = {}
    for app in ("a1", "a2", "a3", "a4"):
        src = resolve_app_dir(ROOT, app)
        patches = sorted((ROOT / f"data/fixtures/agent/{app}/transitions").glob("*.patch"))
        if src is None or not patches:
            print("skip", app); continue
        d = Path(tempfile.mkdtemp()); copy_app_tree(src, d); ensure_pkg(d)
        base[app] = run_pytest_subset(d, []).outcomes; shutil.rmtree(d, ignore_errors=True)
        print(app, "v0 tests", len(base[app]), "non-pass", [k for k, v in base[app].items() if v != "passed"])
        jobs += [(app, p, src) for p in patches]
    with ThreadPoolExecutor(4) as ex:
        res = list(ex.map(lambda j: run_one(*j), jobs))
    with OUT.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["app", "patch", "provider", "status", "tests", "oracles_on_v0_pass", "newly_failing", "failing_tests", "duration_s"])
        for (app, p, _), r in zip(jobs, res):
            prov = p.stem.rsplit("-", 1)[-1]
            if r["status"] != "ran":
                w.writerow([app, p.name, prov, r["status"], "", "", "", r.get("detail", ""), ""]); continue
            o = r["outcomes"]; ok0 = {k for k, v in base[app].items() if v == "passed"}
            fail = sorted(k for k in ok0 if o.get(k) not in ("passed",))
            w.writerow([app, p.name, prov, "ran", len(o), len(ok0), len(fail), ";".join(fail), r["duration_s"]])
    print("wrote", OUT)

main()
