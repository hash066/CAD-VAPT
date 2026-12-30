"""Evaluate selection strategies on validated A1 mutants (selection-level hit, no re-running tests).

Hit = the plan selects at least one test FILE containing an oracle that fails on the mutant
(ground truth from data/runs/mutant_validation.csv, produced by scripts/make_mutants.py).
Controls report tests selected only. A1 is a development app: do not tune selectors on this output.
Writes data/runs/mutant_selection.csv and data/runs/mutant_selection.md.
"""
import csv, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cad_vapt.api import select_from_dirs  # noqa: E402
from pipeline.experiment import copy_app_tree  # noqa: E402

APP = ROOT / "apps/a1-notes-api"
PATCHES = ROOT / "data/fixtures/mutants/a1/transitions"
STRATS = ["b1", "b2", "b3", "cad_a", "cad_b", "cad_c", "cad_d"]


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5)
    return ((c - h) / d, (c + h) / d)


def main():
    val = {r["id"]: r for r in csv.DictReader(open(ROOT / "data/runs/mutant_validation.csv", encoding="utf-8"))}
    work = Path(tempfile.mkdtemp(prefix="evalmut-"))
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
            for s in STRATS:
                plan = select_from_dirs(parent, child, strategy=s, app_id="a1")
                sel = set(plan.property_tests)
                hit = bool(sel & truth) if v["kind"] == "mutant" else ""
                rows.append([mid, v["kind"], v["operator"], s, len(sel), int(hit) if hit != "" else "", len(truth)])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    out = ROOT / "data/runs/mutant_selection.csv"
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "kind", "operator", "strategy", "files_selected", "hit", "n_oracle_files_failing"])
        w.writerows(rows)
    lines = ["# A1 mutant selection (development app; selection-level hit)", "",
             "| strategy | mutants | hits | recall | Wilson 95% | mean files selected (mutants) | mean files selected (controls) |", "|---|---|---|---|---|---|---|"]
    for s in STRATS:
        m = [r for r in rows if r[3] == s and r[1] == "mutant"]
        c = [r for r in rows if r[3] == s and r[1] == "control"]
        k = sum(r[5] for r in m)
        lo, hi = wilson(k, len(m))
        lines.append(f"| {s} | {len(m)} | {k} | {k/len(m):.3f} | [{lo:.3f}, {hi:.3f}] | {sum(r[4] for r in m)/len(m):.2f} | {sum(r[4] for r in c)/max(len(c),1):.2f} |")
    lines += ["", "Misses by strategy (mutant id, operator):", ""]
    for s in STRATS:
        miss = [f"{r[0]} ({r[2]})" for r in rows if r[3] == s and r[1] == "mutant" and r[5] == 0]
        lines.append(f"- **{s}**: " + ("; ".join(miss) if miss else "none"))
    lines += ["", "Injected faults only; n is small; one app; selectors were not tuned on this set. Not a confirmatory result."]
    (ROOT / "data/runs/mutant_selection.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


main()
