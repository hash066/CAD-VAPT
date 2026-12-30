"""Evaluate change-aware access-control probing against the full matrix on all mutants/controls.

Usage: python scripts/eval_authz_change_aware.py a1 a2 a3 a4
Per app: build the per-operation trace on v0 once; per fault/control: select operations from the diff,
run the FULL probe (pipeline.authz_matrix) and the CHANGE-AWARE probe (pipeline.authz_change_aware) on the
child in separate subprocesses (wall time measured per subprocess), compare each against the full v0 result.
Writes data/runs/authz_change_aware.csv / .md. In-process, repo apps only.
"""
import csv, json, os, shutil, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pipeline.authz_change_aware import select_ops  # noqa: E402
from pipeline.authz_matrix import diff  # noqa: E402
from pipeline.experiment import copy_app_tree  # noqa: E402

APPS = {"a1": "apps/a1-notes-api", "a2": "apps/a2-tasks-api", "a3": "apps/a3-docs-api", "a4": "apps/a4-heldout-api"}


def run(module_args, out: Path):
    env = {**os.environ, "PYTHONPATH": str(ROOT), "CAD_VAPT_NO_WINDOWS": "1"}
    for k in ("A1_BASE_URL", "A2_BASE_URL", "A3_BASE_URL", "A4_BASE_URL", "DATABASE_PATH"):
        env.pop(k, None)
    t0 = time.perf_counter()
    r = subprocess.run([sys.executable, "-W", "ignore", "-m", *module_args], env=env, capture_output=True, text=True, cwd=str(ROOT))
    dt = time.perf_counter() - t0
    if r.returncode != 0:
        raise SystemExit(f"failed {module_args}: {r.stderr[-500:]}")
    return json.loads(out.read_text(encoding="utf-8")), dt


def main():
    rows = []
    notes = []
    work = Path(tempfile.mkdtemp(prefix="authzca-"))
    outdir = ROOT / "data/runs/authz"
    outdir.mkdir(parents=True, exist_ok=True)
    try:
        for app_id in sys.argv[1:]:
            APP = ROOT / APPS[app_id]
            val_csv = ROOT / ("data/runs/mutant_validation.csv" if app_id == "a1" else f"data/runs/mutant_validation_{app_id}.csv")
            val = list(csv.DictReader(open(val_csv, encoding="utf-8")))
            patches = ROOT / f"data/fixtures/mutants/{app_id}/transitions"
            parent = work / f"{app_id}-v0"
            copy_app_tree(APP, parent)
            trees = {}
            for v in val:
                t = work / f"{app_id}-{v['id']}"
                copy_app_tree(APP, t)
                subprocess.run(["git", "apply", "--whitespace=nowarn", str((patches / f"{v['id']}.patch").resolve())], cwd=t, check=True)
                trees[v["id"]] = t
            trace_path = outdir / f"{app_id}_op_trace.json"
            trace, trace_s = run(["pipeline.authz_change_aware", "trace", str(parent), app_id, str(trace_path)], trace_path)
            base, _ = run(["pipeline.authz_matrix", "probe", str(parent), app_id, str(outdir / f"{app_id}_v0.json")], outdir / f"{app_id}_v0.json")
            n_ops = len(trace["ops"])
            notes.append(f"{app_id}: trace build {trace_s:.1f}s for {n_ops} operations (one-off, amortised); v0 full: {len(base['cells'])} cells, {len(base['static'])} static probes")
            print(notes[-1], flush=True)

            def go(v):
                name, tree = v["id"], trees[v["id"]]
                sel, reasons = select_ops(trace, parent, tree)
                ops_file = work / f"{app_id}-{name}-ops.json"
                ops_file.write_text(json.dumps(sel), encoding="utf-8")
                full, t_full = run(["pipeline.authz_matrix", "probe", str(tree), app_id, str(work / f"{app_id}-{name}-full.json")], work / f"{app_id}-{name}-full.json")
                ca, t_ca = run(["pipeline.authz_change_aware", "probe", str(tree), app_id, str(work / f"{app_id}-{name}-ca.json"), str(ops_file)], work / f"{app_id}-{name}-ca.json")
                r_full, r_ca = diff(base, full), diff(base, ca)
                return [app_id, name, v["kind"], v["operator"], int(bool(r_full)), int(bool(r_ca)), len(r_full), len(r_ca),
                        len(sel), n_ops, len(full["cells"]), len(ca["cells"]), len(full["static"]), len(ca["static"]),
                        round(t_full, 2), round(t_ca, 2), ";".join(sel)]

            with ThreadPoolExecutor(3) as ex:
                for row in ex.map(go, val):
                    rows.append(row)
                    print(*row[:16], flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    hdr = ["app", "id", "kind", "operator", "full_detected", "ca_detected", "full_regs", "ca_regs", "ops_selected", "ops_total",
           "full_cells", "ca_cells", "full_static", "ca_static", "full_s", "ca_s", "selected_ops"]
    with (ROOT / "data/runs/authz_change_aware.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(hdr)
        w.writerows(rows)
    L = ["# Change-aware access-control probing vs the full matrix (in-process, repo apps only)", "",
         "Operations are selected from a per-operation line trace on v0 and the function-level diff (pipeline.trace_rts.changed_regions); "
         "only those operations' matrix cells and static probes are run on the child. Both results are compared against the full v0 probe.", "",
         "## Summary (faults = mutants; cost = cells run + static probes run; time = probe subprocess wall seconds, includes interpreter/app start)", "",
         "| app | faults | full detects | change-aware detects | detection lost | cells full | cells CA | cell saving | probes (cells+static) full | CA | wall s full | wall s CA | controls: cells CA / full | controls flagged full / CA |",
         "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for app_id in sys.argv[1:]:
        m = [r for r in rows if r[0] == app_id and r[2] == "mutant"]
        c = [r for r in rows if r[0] == app_id and r[2] == "control"]
        fd, cd = sum(r[4] for r in m), sum(r[5] for r in m)
        lost = sum(1 for r in m if r[4] and not r[5])
        cf, cc = sum(r[10] for r in m), sum(r[11] for r in m)
        pf, pc = cf + sum(r[12] for r in m), cc + sum(r[13] for r in m)
        sf, sc = sum(r[14] for r in m), sum(r[15] for r in m)
        L.append(f"| {app_id} | {len(m)} | {fd} | {cd} | {lost} | {cf} | {cc} | {100 * (1 - cc / cf):.1f}% | {pf} | {pc} | {sf:.1f} | {sc:.1f} | "
                 f"{sum(r[11] for r in c)} / {sum(r[10] for r in c)} | {sum(r[4] for r in c)} / {sum(r[5] for r in c)} |")
    L += ["", "## Per fault", "", "| app | id | operator | full | CA | ops sel/total | cells full | cells CA | static full | static CA | s full | s CA |", "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| {r[0]} | {r[1]} | {r[3]} | {'Y' if r[4] else 'n'} | {'Y' if r[5] else 'n'} | {r[8]}/{r[9]} | {r[10]} | {r[11]} | {r[12]} | {r[13]} | {r[14]} | {r[15]} |")
    L += ["", "Detection lost (full detects, change-aware does not):", ""]
    lostrows = [r for r in rows if r[2] == "mutant" and r[4] and not r[5]]
    L += [f"- {r[0]} {r[1]} ({r[3]}): selected {r[8]}/{r[9]} ops" for r in lostrows] or ["- none"]
    L += ["", "False positives on benign controls:", ""]
    fps = [r for r in rows if r[2] == "control" and (r[4] or r[5])]
    L += [f"- {r[0]} {r[1]}: full={r[4]} CA={r[5]}" for r in fps] or ["- none (full or change-aware)"]
    L += ["", "Notes:", ""] + [f"- {n}" for n in notes]
    L += ["- Static probes are kept exactly when their operation is selected (mass-assign/leak/cache/upload-name by the operation they request; effect by the operation in the cell key).",
          "- Module-level changes and added/removed files select all operations (conservative), so those faults get no saving.",
          "- Wall time is measured per subprocess with 3 workers in parallel; absolute seconds are noisy, the full/CA ratio within one fault is the comparable quantity.",
          "- Authored faults, four seeded apps, small n; the probe classes share a taxonomy with the mutants (see Q2_PIVOT_PLAN 11e)."]
    (ROOT / "data/runs/authz_change_aware.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


main()
