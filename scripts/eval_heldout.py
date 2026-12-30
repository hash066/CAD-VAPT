"""Frozen-selector evaluation on validated mutants of a held-out app (a2 / a3).

Usage: python scripts/eval_heldout.py a2|a3
Selectors are NOT modified or tuned here (hashes in data/runs/selector_freeze_a2a3.sha256).
Hit = plan selects at least one test FILE that holds an oracle failing on the mutant. Mutants marked
INVALID (no failing oracle = oracle gap) are excluded from recall and listed. Random baseline = exact
hypergeometric expectation at each strategy's own selected-file count.
Writes data/runs/heldout_<app>.csv / .md
"""
import ast, csv, json, shutil, subprocess, sys, tempfile
from math import comb
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cad_vapt.api import select_from_dirs  # noqa: E402
from pipeline.experiment import copy_app_tree  # noqa: E402
from pipeline.trace_rts import build_trace_map, select_trace  # noqa: E402
from pipeline.app_model import parse_tree  # noqa: E402
from pipeline.change_extractor import extract_from_directories, snapshot_dir  # noqa: E402
from pipeline.selector import select_b5  # noqa: E402
from pipeline.test_discovery import discover_property_tests  # noqa: E402


def b5_files(parent, child, app_id, cov_json):
    """Real B5 (coverage.py contexts per test file); empty list + skip note if no coverage data."""
    plan = select_b5(
        changeset=extract_from_directories(parent, child),
        child_model=parse_tree(snapshot_dir(child), app_id=app_id),
        property_tests=discover_property_tests(child),
        coverage_json=cov_json,
    )
    if any("b5_skipped" in r for r in plan.reasons):
        raise SystemExit("B5 skipped: no per-test coverage data; refusing to record a fake MISS")
    return list(plan.property_tests)

APPS = {"a1": "apps/a1-notes-api", "a2": "apps/a2-tasks-api", "a3": "apps/a3-docs-api", "a4": "apps/a4-heldout-api"}
STRATS = ["b1", "b2", "b3", "b5", "cad_a", "cad_b", "cad_c", "cad_d", "trace_f", "trace_l"]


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


def ensure_pkg(d):
    t = d / "tests"
    if t.is_dir() and not (t / "__init__.py").exists():
        (t / "__init__.py").write_text("")


def main():
    app_id = sys.argv[1].lower()
    APP = ROOT / APPS[app_id]
    val_csv = ROOT / ("data/runs/mutant_validation.csv" if app_id == "a1" else f"data/runs/mutant_validation_{app_id}.csv")
    val = {r["id"]: r for r in csv.DictReader(open(val_csv, encoding="utf-8"))}
    patches = ROOT / f"data/fixtures/mutants/{app_id}/transitions"
    work = Path(tempfile.mkdtemp(prefix=f"heldout-{app_id}-"))
    rows, invalid = [], []
    try:
        parent = work / "parent"
        copy_app_tree(APP, parent)
        ensure_pkg(parent)
        files = sorted(p.relative_to(parent).as_posix() for p in (parent / "tests" / "property").glob("test_*.py"))
        tmap = build_trace_map(parent, files)
        (ROOT / f"data/runs/{app_id}_trace_map.json").write_text(json.dumps(tmap), encoding="utf-8")
        n_total = len(files)
        fcount = {f: sum(1 for n in ast.walk(ast.parse((parent / f).read_text(encoding="utf-8"))) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")) for f in files}
        total_funcs = sum(fcount.values())
        print(app_id, "test files:", n_total, "trace entries:", {t: len(v) for t, v in tmap.items()})
        for mid, v in val.items():
            if v["status"] != "valid":
                invalid.append(f"{mid} ({v['operator']})")
                continue
            child = work / mid
            copy_app_tree(APP, child)
            ensure_pkg(child)
            subprocess.run(["git", "apply", "--whitespace=nowarn", str((patches / f"{mid}.patch").resolve())], cwd=child, check=True)
            truth = {t.split("::")[0] for t in v["failing_oracles"].split(";") if t}
            for s in STRATS:
                if s.startswith("trace_"):
                    sel, _ = select_trace(tmap, parent, child, "function" if s == "trace_f" else "line")
                elif s == "b5":
                    sel = b5_files(parent, child, app_id, ROOT / "data" / "coverage_maps" / f"{app_id}.json")
                else:
                    sel = list(select_from_dirs(parent, child, strategy=s, app_id=app_id).property_tests)
                hit = int(bool(set(sel) & truth)) if v["kind"] == "mutant" else ""
                pr = p_random(n_total, len(sel), len(truth)) if v["kind"] == "mutant" else ""
                rows.append([mid, v["kind"], v["operator"], s, len(sel), hit, pr, len(truth), sum(fcount.get(x, 0) for x in sel)])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    with (ROOT / f"data/runs/heldout_{app_id}.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "kind", "operator", "strategy", "files_selected", "hit", "random_matched_p_hit", "n_oracle_files_failing", "test_functions_selected"])
        w.writerows(rows)
    lines = [f"# {app_id.upper()} held-out mutants, selectors frozen (selection-level hit)", "",
             f"Test files in suite: {n_total}. Invalid mutants (oracle gap, excluded): {', '.join(invalid) or 'none'}.", "",
             "| strategy | mutants | hits | recall | Wilson 95% | mean files (mutants) | mean files (controls) | random at same k | mean test functions run (mutants) |",
             "|---|---|---|---|---|---|---|---|---|"]
    for s in STRATS:
        m = [r for r in rows if r[3] == s and r[1] == "mutant"]
        c = [r for r in rows if r[3] == s and r[1] == "control"]
        k = sum(r[5] for r in m)
        lo, hi = wilson(k, len(m))
        pr = sum(r[6] for r in m) / len(m)
        lines.append(f"| {s} | {len(m)} | {k} | {k/len(m):.3f} | [{lo:.3f}, {hi:.3f}] | {sum(r[4] for r in m)/len(m):.2f} | {sum(r[4] for r in c)/max(len(c),1):.2f} | {pr:.3f} | {sum(r[8] for r in m)/len(m):.1f} of {total_funcs} |")
    lines += ["", "Misses (mutant id, operator):", ""]
    for s in STRATS:
        miss = [f"{r[0]} ({r[2]})" for r in rows if r[3] == s and r[1] == "mutant" and r[5] == 0]
        lines.append(f"- **{s}**: {len(miss)}" + (": " + "; ".join(miss) if miss and len(miss) <= 6 else ""))
    lines += ["", "One held-out app; injected faults authored by us; small n; not a confirmatory result."]
    (ROOT / f"data/runs/heldout_{app_id}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


main()
