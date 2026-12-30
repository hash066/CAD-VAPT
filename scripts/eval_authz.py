"""Run the differential access-control matrix probe on parent vs every mutant/control, all apps.

Usage: python scripts/eval_authz.py a1 a2 a3 a4
Compares matrix detection with the pytest-oracle validation (data/runs/mutant_validation*.csv):
  agree-detect / matrix-only (fills an oracle gap) / pytest-only (matrix blind) / controls flagged (false positives).
Everything is in-process on isolated temp copies of the repo's own apps. Writes data/runs/authz_eval.csv / .md
"""
import csv, json, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pipeline.authz_matrix import diff  # noqa: E402
from pipeline.experiment import copy_app_tree  # noqa: E402

APPS = {"a1": "apps/a1-notes-api", "a2": "apps/a2-tasks-api", "a3": "apps/a3-docs-api", "a4": "apps/a4-heldout-api"}


def run_probe(app_id, tree: Path, out: Path):
    env = {"PYTHONPATH": str(ROOT), "CAD_VAPT_NO_WINDOWS": "1"}
    import os

    full = {**os.environ, **env}
    for k in ("A1_BASE_URL", "A2_BASE_URL", "A3_BASE_URL", "A4_BASE_URL", "DATABASE_PATH"):
        full.pop(k, None)
    r = subprocess.run([sys.executable, "-W", "ignore", "-m", "pipeline.authz_matrix", "probe", str(tree), app_id, str(out)],
                       env=full, capture_output=True, text=True, cwd=str(ROOT))
    if r.returncode != 0:
        raise SystemExit(f"probe failed for {tree.name}: {r.stderr[-400:]}")
    return json.loads(out.read_text(encoding="utf-8"))


def main():
    rows = []
    work = Path(tempfile.mkdtemp(prefix="authz-"))
    try:
        for app_id in sys.argv[1:]:
            APP = ROOT / APPS[app_id]
            val_csv = ROOT / ("data/runs/mutant_validation.csv" if app_id == "a1" else f"data/runs/mutant_validation_{app_id}.csv")
            val = list(csv.DictReader(open(val_csv, encoding="utf-8")))
            patches = ROOT / f"data/fixtures/mutants/{app_id}/transitions"
            trees = {}
            parent = work / f"{app_id}-v0"
            copy_app_tree(APP, parent)
            trees["v0"] = parent
            for v in val:
                t = work / f"{app_id}-{v['id']}"
                copy_app_tree(APP, t)
                subprocess.run(["git", "apply", "--whitespace=nowarn", str((patches / f"{v['id']}.patch").resolve())], cwd=t, check=True)
                trees[v["id"]] = t
            outdir = ROOT / "data/runs/authz"
            outdir.mkdir(parents=True, exist_ok=True)

            def go(item):
                name, tree = item
                return name, run_probe(app_id, tree, outdir / f"{app_id}_{name}.json")

            with ThreadPoolExecutor(3) as ex:
                results = dict(ex.map(go, trees.items()))
            base = results["v0"]
            print(app_id, "v0 cells", len(base["cells"]), "static violations on v0:", [k for k, b in base["static"].items() if b])
            for v in val:
                regs = diff(base, results[v["id"]])
                rows.append([app_id, v["id"], v["kind"], v["operator"], v["status"], int(bool(regs)), len(regs),
                             ";".join(sorted({r["kind"] + ":" + r["cell"].split("|")[0] for r in regs}))[:200]])
                print(app_id, v["id"], v["kind"], "pytest:", v["status"], "matrix regressions:", len(regs))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    with (ROOT / "data/runs/authz_eval.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["app", "id", "kind", "operator", "pytest_status", "matrix_detected", "n_regressions", "regression_kinds"])
        w.writerows(rows)
    lines = ["# Differential access-control matrix probe vs pytest oracles (in-process, repo apps only)", "",
             "| app | faults | pytest-valid | matrix detects | both | matrix only (oracle gap filled) | pytest only (matrix blind) | controls flagged |",
             "|---|---|---|---|---|---|---|---|"]
    for app_id in sys.argv[1:]:
        m = [r for r in rows if r[0] == app_id and r[2] == "mutant"]
        c = [r for r in rows if r[0] == app_id and r[2] == "control"]
        pv = [r for r in m if r[4] == "valid"]
        md = [r for r in m if r[5]]
        both = [r for r in pv if r[5]]
        lines.append(f"| {app_id} | {len(m)} | {len(pv)} | {len(md)} | {len(both)} | {len([r for r in m if r[4] != 'valid' and r[5]])} | {len([r for r in pv if not r[5]])} | {sum(r[5] for r in c)} of {len(c)} |")
    lines += ["", "Matrix-blind faults (pytest detects, probe does not):", ""]
    for r in rows:
        if r[2] == "mutant" and r[4] == "valid" and not r[5]:
            lines.append(f"- {r[0]} {r[1]} ({r[3]})")
    lines += ["", "Oracle gaps filled (pytest has no failing oracle, probe detects):", ""]
    for r in rows:
        if r[2] == "mutant" and r[4] != "valid" and r[5]:
            lines.append(f"- {r[0]} {r[1]} ({r[3]}): {r[7]}")
    lines += ["", "Authored faults, four seeded apps, small n. Detection = at least one regression versus the parent version."]
    (ROOT / "data/runs/authz_eval.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


main()
