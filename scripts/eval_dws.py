"""Evaluate DWS vs B1 vs TRACE-L-fn at test-FUNCTION granularity on validated mutants.

Usage: python scripts/eval_dws.py a1|a2|a3|a4      (one app)
       python scripts/eval_dws.py summary           (aggregate existing per-app CSVs)
Hit = selected node ids intersect the failing oracle node ids of the mutant (selection-level).
Invalid mutants (no failing oracle) are excluded. Writes data/runs/dws_<app>.csv|md|json
"""
import csv, json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pipeline.dws_rts import build_dws_map, select_b1, select_dws, select_trace_l_fn  # noqa: E402
from pipeline.experiment import copy_app_tree  # noqa: E402

APPS = {"a1": "apps/a1-notes-api", "a2": "apps/a2-tasks-api", "a3": "apps/a3-docs-api", "a4": "apps/a4-heldout-api"}
STRATS = ["b1", "trace_l_fn", "dws"]


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5)
    return ((c - h) / d, (c + h) / d)


def ensure_pkg(d):
    t = d / "tests"
    if t.is_dir() and not (t / "__init__.py").exists():
        (t / "__init__.py").write_text("")


def val_csv(app_id):
    return ROOT / ("data/runs/mutant_validation.csv" if app_id == "a1" else f"data/runs/mutant_validation_{app_id}.csv")


def run_app(app_id):
    APP = ROOT / APPS[app_id]
    val = {r["id"]: r for r in csv.DictReader(open(val_csv(app_id), encoding="utf-8"))}
    patches = ROOT / f"data/fixtures/mutants/{app_id}/transitions"
    work = Path(tempfile.mkdtemp(prefix=f"dws-{app_id}-"))
    rows, invalid, detail = [], [], {}
    try:
        parent = work / "parent"
        copy_app_tree(APP, parent)
        ensure_pkg(parent)
        dmap = build_dws_map(parent)
        n_total = len(dmap)
        n_events = sum(len(v["denials"]) for v in dmap.values())
        n_den_tests = sum(1 for v in dmap.values() if v["denials"])
        print(app_id, "test functions recorded:", n_total, "tests with denial witnesses:", n_den_tests, "events:", n_events)
        unknown = []
        for mid, v in val.items():
            if v["status"] != "valid":
                invalid.append(f"{mid} ({v['operator']})")
                continue
            child = work / mid
            copy_app_tree(APP, child)
            ensure_pkg(child)
            subprocess.run(["git", "apply", "--whitespace=nowarn", str((patches / f"{mid}.patch").resolve())], cwd=child, check=True)
            truth = {t for t in v["failing_oracles"].split(";") if t}
            unknown += [t for t in truth if t not in dmap]
            sels, info = {}, None
            sels["b1"] = select_b1(dmap)
            sels["trace_l_fn"] = select_trace_l_fn(dmap, parent, child)
            sels["dws"], info = select_dws(dmap, parent, child)
            detail[mid] = {"operator": v["operator"], "kind": v["kind"], "truth": sorted(truth), "dws_info": info,
                           "selected": {s: sels[s] for s in STRATS}}
            for s in STRATS:
                hit = int(bool(set(sels[s]) & truth)) if v["kind"] == "mutant" else ""
                rows.append([mid, v["kind"], v["operator"], s, len(sels[s]), hit, len(truth)])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    (ROOT / f"data/runs/dws_{app_id}_map.json").write_text(json.dumps(dmap), encoding="utf-8")
    (ROOT / f"data/runs/dws_{app_id}.json").write_text(json.dumps({"app": app_id, "n_total": n_total, "n_denial_witness_tests": n_den_tests,
                                                                   "n_events": n_events, "oracle_ids_not_in_map": sorted(set(unknown)), "mutants": detail}, indent=1), encoding="utf-8")
    with (ROOT / f"data/runs/dws_{app_id}.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "kind", "operator", "strategy", "tests_selected", "hit", "n_failing_oracles"])
        w.writerows(rows)
    write_md(app_id, rows, invalid, n_total, n_den_tests, n_events, sorted(set(unknown)))


def write_md(app_id, rows, invalid, n_total, n_den_tests, n_events, unknown):
    lines = [f"# DWS on {app_id.upper()} (test-function granularity)", "",
             f"Test functions: {n_total}; with denial witnesses: {n_den_tests}; distinct denial events: {n_events}. "
             f"Invalid mutants excluded: {', '.join(invalid) or 'none'}. Oracle ids absent from baseline map: {', '.join(unknown) or 'none'}.", "",
             "| strategy | mutants | hits | recall | Wilson 95% | mean functions (mutants) | mean functions (controls) |", "|---|---|---|---|---|---|---|"]
    for s in STRATS:
        m = [r for r in rows if r[3] == s and r[1] == "mutant"]
        c = [r for r in rows if r[3] == s and r[1] == "control"]
        k = sum(r[5] for r in m)
        lo, hi = wilson(k, len(m))
        lines.append(f"| {s} | {len(m)} | {k} | {k/len(m):.3f} | [{lo:.3f}, {hi:.3f}] | {sum(r[4] for r in m)/len(m):.2f} | {sum(r[4] for r in c)/max(len(c),1):.2f} |")
    lines += ["", "Per operator (hits/n, mean functions selected):", "", "| operator | n | b1 | trace_l_fn | dws |", "|---|---|---|---|---|"]
    ops = sorted({r[2] for r in rows if r[1] == "mutant"})
    for op in ops:
        cells = []
        for s in STRATS:
            m = [r for r in rows if r[3] == s and r[2] == op and r[1] == "mutant"]
            cells.append(f"{sum(r[5] for r in m)}/{len(m)}, {sum(r[4] for r in m)/len(m):.1f}")
        n = len([r for r in rows if r[3] == "b1" and r[2] == op and r[1] == "mutant"])
        lines.append(f"| {op} | {n} | " + " | ".join(cells) + " |")
    lines += ["", "Misses (mutant id, operator):", ""]
    for s in STRATS:
        miss = [f"{r[0]} ({r[2]})" for r in rows if r[3] == s and r[1] == "mutant" and r[5] == 0]
        lines.append(f"- **{s}**: {len(miss)}" + (": " + "; ".join(miss) if miss else ""))
    lines += ["", "Injected faults authored by us; selection-level hit; small n; not a confirmatory result."]
    (ROOT / f"data/runs/dws_{app_id}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


def summary():
    out = ["# DWS summary (all apps)", "", "| app | mutants | strategy | hits | Wilson 95% | mean fn (mutants) | mean fn (controls) |", "|---|---|---|---|---|---|---|"]
    tot = {s: [0, 0] for s in STRATS}
    for a in APPS:
        p = ROOT / f"data/runs/dws_{a}.csv"
        if not p.exists():
            continue
        rows = list(csv.DictReader(open(p, encoding="utf-8")))
        for s in STRATS:
            m = [r for r in rows if r["strategy"] == s and r["kind"] == "mutant"]
            c = [r for r in rows if r["strategy"] == s and r["kind"] == "control"]
            k = sum(int(r["hit"]) for r in m)
            lo, hi = wilson(k, len(m))
            tot[s][0] += k
            tot[s][1] += len(m)
            out.append(f"| {a} | {len(m)} | {s} | {k} | [{lo:.3f}, {hi:.3f}] | {sum(int(r['tests_selected']) for r in m)/len(m):.2f} | {sum(int(r['tests_selected']) for r in c)/max(len(c),1):.2f} |")
    out += ["", "Pooled hits: " + "; ".join(f"{s} {k}/{n}" for s, (k, n) in tot.items())]
    (ROOT / "data/runs/dws_summary.md").write_text("\n".join(out) + "\n", encoding="utf-8")
    print("\n".join(out))


if __name__ == "__main__":
    if sys.argv[1] == "summary":
        summary()
    else:
        run_app(sys.argv[1].lower())
