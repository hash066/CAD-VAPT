"""Run the differential access-control matrix probe on BLIND-authored faults (independent of the probe's design).

Usage: python scripts/eval_authz_blind.py a1 a2 a3 a4
For every fault/control in data/fixtures/blind/blind_faults*.json: apply the exact edits to a temp copy, probe parent and child
in-process (pipeline.authz_matrix), report whether the probe finds a regression, and cross-tabulate with whether the app's own
property tests detect the fault (data/runs/blind_<app>.csv holds the valid faults; the rest are test gaps).
Writes data/runs/authz_blind.csv and data/runs/authz_blind.md
"""
import csv, json, shutil, subprocess, sys, tempfile, os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def _blind_files():
    """BLIND_FILES=name1.json,name2.json selects fault files; default is every blind_faults*.json."""
    import os
    names = os.environ.get("BLIND_FILES")
    base = ROOT / "data/fixtures/blind"
    if names:
        return [base / n.strip() for n in names.split(",") if n.strip()]
    return sorted(base.glob("blind_faults*.json"))


sys.path.insert(0, str(ROOT))
from pipeline.authz_matrix import diff  # noqa: E402
from pipeline.experiment import copy_app_tree  # noqa: E402

APPS = {"a1": "apps/a1-notes-api", "a2": "apps/a2-tasks-api", "a3": "apps/a3-docs-api", "a4": "apps/a4-heldout-api",
        "a5": "apps/a5-library-api", "a6": "apps/a6-helpdesk-api"}


def apply_edits(tree: Path, edits):
    for e in edits:
        p = tree / e["file"]
        text = p.read_text(encoding="utf-8")
        if text.count(e["old"]) != 1:
            return False
        p.write_text(text.replace(e["old"], e["new"]), encoding="utf-8", newline="")
    return True


def run_probe(app_id, tree: Path, out: Path):
    env = {**os.environ, "PYTHONPATH": str(ROOT), "CAD_VAPT_NO_WINDOWS": "1"}
    for k in ("A1_BASE_URL", "A2_BASE_URL", "A3_BASE_URL", "A4_BASE_URL", "DATABASE_PATH"):
        env.pop(k, None)
    r = subprocess.run([sys.executable, "-W", "ignore", "-m", "pipeline.authz_matrix", "probe", str(tree), app_id, str(out)],
                       env=env, capture_output=True, text=True, cwd=str(ROOT))
    if r.returncode != 0:
        return None
    return json.loads(out.read_text(encoding="utf-8"))


def main():
    spec = {}
    for fp in _blind_files():
        for k, v in json.loads(fp.read_text(encoding="utf-8")).get("apps", {}).items():
            spec.setdefault(k, []).extend(v)
    rows = []
    work = Path(tempfile.mkdtemp(prefix="authzblind-"))
    outdir = ROOT / "data/runs/authz_blind"
    outdir.mkdir(parents=True, exist_ok=True)
    try:
        for app_id in sys.argv[1:]:
            faults = spec.get(app_id, [])
            valid_ids = set()
            vf = ROOT / f"data/runs/blind_{app_id}.csv"
            if vf.exists():
                valid_ids = {r["id"] for r in csv.DictReader(open(vf, encoding="utf-8")) if r["kind"] == "fault"}
            trees = {"v0": work / f"{app_id}-v0"}
            copy_app_tree(ROOT / APPS[app_id], trees["v0"])
            bad_edit = set()
            for f in faults:
                t = work / f"{app_id}-{f['id']}"
                copy_app_tree(ROOT / APPS[app_id], t)
                if apply_edits(t, f["edits"]):
                    trees[f["id"]] = t
                else:
                    bad_edit.add(f["id"])

            def go(item):
                name, tree = item
                return name, run_probe(app_id, tree, outdir / f"{app_id}_{name}.json")

            with ThreadPoolExecutor(3) as ex:
                res = dict(ex.map(go, trees.items()))
            base = res["v0"]
            if base is None:
                raise SystemExit(f"{app_id}: probe failed on v0")
            print(app_id, "v0 static violations:", [k for k, b in base["static"].items() if b])
            for f in faults:
                if f["id"] in bad_edit or res.get(f["id"]) is None:
                    rows.append([app_id, f["id"], f.get("class", ""), "control" if f.get("class") == "benign" else "fault", "n/a", "n/a", 0, "probe/edit failed"])
                    continue
                regs = diff(base, res[f["id"]])
                kind = "control" if f.get("class") == "benign" else "fault"
                tests = "caught" if f["id"] in valid_ids else ("gap" if kind == "fault" else "n/a")
                rows.append([app_id, f["id"], f.get("class", ""), kind, tests, int(bool(regs)), len(regs),
                             ";".join(sorted({r["kind"] for r in regs}))])
                print(app_id, f["id"], kind, "tests:", tests, "probe regressions:", len(regs))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    with (ROOT / "data/runs/authz_blind.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["app", "id", "class", "kind", "app_tests", "probe_detects", "n_regressions", "kinds"])
        w.writerows(rows)
    lines = ["# Access-control probe on blind-authored faults", "",
             "| app | faults | caught by app tests | probe detects (all faults) | probe detects among test-gap faults | probe detects among test-caught faults | controls flagged |",
             "|---|---|---|---|---|---|---|"]
    for app_id in sys.argv[1:]:
        f = [r for r in rows if r[0] == app_id and r[3] == "fault"]
        c = [r for r in rows if r[0] == app_id and r[3] == "control"]
        gap = [r for r in f if r[4] == "gap"]
        caught = [r for r in f if r[4] == "caught"]
        lines.append(f"| {app_id} | {len(f)} | {len(caught)} | {sum(r[5] == 1 for r in f)}/{len(f)} | {sum(r[5] == 1 for r in gap)}/{len(gap)} | {sum(r[5] == 1 for r in caught)}/{len(caught)} | {sum(r[5] == 1 for r in c)} of {len(c)} |")
    lines += ["", "Faults the probe does NOT detect:", ""]
    for r in rows:
        if r[3] == "fault" and r[5] != 1:
            lines.append(f"- {r[0]} {r[1]} ({r[2]}), app tests: {r[4]}")
    lines += ["", "Faults written blind by a separate agent (same model family, disclosed). The probe was not changed after seeing these results."]
    (ROOT / "data/runs/authz_blind.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


main()
