"""Evaluate TRACE-F / TRACE-L and a matched-cost random baseline on validated A1 mutants.

Reads data/runs/mutant_validation.csv and data/runs/a1_trace_map.json (built on v0).
Random baseline = exact expected hit probability of picking k of N test files uniformly at random,
with k equal to the strategy's own selected-file count on that mutant (hypergeometric, no sampling).
A1 is a development app. Output: data/runs/mutant_selection_trace.csv / .md
"""
import csv, json, shutil, subprocess, sys, tempfile
from math import comb
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pipeline.experiment import copy_app_tree  # noqa: E402
from pipeline.trace_rts import select_trace  # noqa: E402

APP = ROOT / "apps/a1-notes-api"
PATCHES = ROOT / "data/fixtures/mutants/a1/transitions"


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5)
    return ((c - h) / d, (c + h) / d)


def p_random(n_total, k, f):
    if f <= 0:
        return 0.0
    if k >= n_total:
        return 1.0
    return 1 - comb(n_total - f, k) / comb(n_total, k)


def main():
    val = {r["id"]: r for r in csv.DictReader(open(ROOT / "data/runs/mutant_validation.csv", encoding="utf-8"))}
    tmap = json.load(open(ROOT / "data/runs/a1_trace_map.json", encoding="utf-8"))
    n_total = len(tmap)
    work = Path(tempfile.mkdtemp(prefix="evaltrace-"))
    rows = []
    try:
        parent = work / "parent"
        copy_app_tree(APP, parent)
        for mid, v in val.items():
            if v["status"] != "valid":
                continue
            child = work / mid
            copy_app_tree(APP, child)
            subprocess.run(["git", "apply", "--whitespace=nowarn", str((PATCHES / f"{mid}.patch").resolve())], cwd=child, check=True)
            truth = {t.split("::")[0] for t in v["failing_oracles"].split(";") if t}
            for mode, name in (("function", "trace_f"), ("line", "trace_l")):
                sel, _ = select_trace(tmap, parent, child, mode)
                hit = int(bool(set(sel) & truth)) if v["kind"] == "mutant" else ""
                pr = p_random(n_total, len(sel), len(truth)) if v["kind"] == "mutant" else ""
                rows.append([mid, v["kind"], v["operator"], name, len(sel), hit, pr, len(truth)])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    with (ROOT / "data/runs/mutant_selection_trace.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "kind", "operator", "strategy", "files_selected", "hit", "random_matched_p_hit", "n_oracle_files_failing"])
        w.writerows(rows)
    lines = ["# A1 mutants: trace-based selectors (development app; selection-level hit)", "",
             "| strategy | mutants | hits | recall | Wilson 95% | mean files selected (mutants) | mean files (controls) | random at same k: expected recall |",
             "|---|---|---|---|---|---|---|---|"]
    for s in ("trace_f", "trace_l"):
        m = [r for r in rows if r[3] == s and r[1] == "mutant"]
        c = [r for r in rows if r[3] == s and r[1] == "control"]
        k = sum(r[5] for r in m)
        lo, hi = wilson(k, len(m))
        pr = sum(r[6] for r in m) / len(m)
        lines.append(f"| {s} | {len(m)} | {k} | {k/len(m):.3f} | [{lo:.3f}, {hi:.3f}] | {sum(r[4] for r in m)/len(m):.2f} | {sum(r[4] for r in c)/max(len(c),1):.2f} | {pr:.3f} |")
    lines += ["", "Misses (mutant id, operator):", ""]
    for s in ("trace_f", "trace_l"):
        miss = [f"{r[0]} ({r[2]})" for r in rows if r[3] == s and r[1] == "mutant" and r[5] == 0]
        lines.append(f"- **{s}**: " + ("; ".join(miss) if miss else "none"))
    lines += ["", "Per-mutant files selected:", "", "| mutant | trace_f | trace_l |", "|---|---|---|"]
    for mid in val:
        a = [r for r in rows if r[0] == mid and r[3] == "trace_f"]
        b = [r for r in rows if r[0] == mid and r[3] == "trace_l"]
        if a:
            lines.append(f"| {mid} | {a[0][4]} | {b[0][4]} |")
    lines += ["", "Injected faults only; one dev app; n=13; selectors not tuned on this set. Not a confirmatory result."]
    (ROOT / "data/runs/mutant_selection_trace.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


main()
