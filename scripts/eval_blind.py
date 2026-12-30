"""Evaluate FROZEN selectors on faults written blind by an independent author.

Usage: python scripts/eval_blind.py a1 a2 a3 a4 [a5 a6]
Input: data/fixtures/blind/blind_faults.json (written by an agent that never saw the selectors or probes).
For each fault: apply the exact text edits to a temp copy of the app, run the app's property tests, and
call the fault VALID if at least one test that passes on v0 now fails. A fault no test detects is reported as
an oracle gap (not a miss). A control that fails any test is reported as BROKE_BEHAVIOUR.
Selectors (frozen, imported unchanged): B1, TRACE-L-fn, DWS at test-function level. Hit = selected set
intersects the failing test ids. No selector is edited or tuned here.
Writes data/runs/blind_<app>.csv and data/runs/blind_summary.md
"""
import csv, json, shutil, sys, tempfile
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
from pipeline.dws_rts import build_dws_map, select_b1, select_dws, select_trace_l_fn  # noqa: E402
from pipeline.experiment import copy_app_tree, run_pytest_subset  # noqa: E402

APPS = {
    "a1": "apps/a1-notes-api", "a2": "apps/a2-tasks-api", "a3": "apps/a3-docs-api", "a4": "apps/a4-heldout-api",
    "a5": "apps/a5-library-api", "a6": "apps/a6-helpdesk-api",
}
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


def apply_edits(tree: Path, edits):
    for e in edits:
        p = tree / e["file"]
        text = p.read_text(encoding="utf-8")
        if text.count(e["old"]) != 1:
            return f"edit does not match exactly once in {e['file']} (count={text.count(e['old'])})"
        p.write_text(text.replace(e["old"], e["new"]), encoding="utf-8", newline="")
    return None


def main():
    spec = {"apps": {}}
    for fp in _blind_files():
        for k, v in json.loads(fp.read_text(encoding="utf-8")).get("apps", {}).items():
            spec["apps"].setdefault(k, []).extend(v)
    summary = ["# Frozen selectors on blind-authored faults", "",
               "Faults were written by an agent that did not see the selectors, probes or earlier results. Hit = selected test functions intersect the failing ones. Per app, not pooled.", "",
               "| app | faults written | valid (>=1 test fails) | oracle gaps | broken/unusable | b1 hits | trace_l_fn hits | dws hits | mean fn: b1 / trace_l_fn / dws (valid) | controls: fn b1 / trace_l_fn / dws |",
               "|---|---|---|---|---|---|---|---|---|---|"]
    for app_id in sys.argv[1:]:
        faults = spec["apps"].get(app_id, [])
        if not faults:
            print(app_id, "no blind faults")
            continue
        src = ROOT / APPS[app_id]
        work = Path(tempfile.mkdtemp(prefix=f"blind-{app_id}-"))
        rows, gaps, broken = [], [], []
        try:
            parent = work / "parent"
            copy_app_tree(src, parent)
            ensure_pkg(parent)
            base = run_pytest_subset(parent, []).outcomes
            bad = [k for k, v in base.items() if v != "passed"]
            if bad or not base:
                raise SystemExit(f"{app_id}: v0 does not pass all tests: {bad or 'none collected'}")
            dmap = build_dws_map(parent)
            print(app_id, "v0 tests:", len(base), "recorded:", len(dmap))
            for f in faults:
                child = work / f["id"]
                copy_app_tree(src, child)
                ensure_pkg(child)
                err = apply_edits(child, f["edits"])
                if err:
                    broken.append(f"{f['id']}: {err}")
                    continue
                out = run_pytest_subset(child, []).outcomes
                fails = sorted(k for k in base if out.get(k) != "passed")
                collected = len(out) >= len(base) // 2
                is_control = f.get("class") == "benign"
                if not collected:
                    broken.append(f"{f['id']}: app no longer runs (collected {len(out)} of {len(base)})")
                    continue
                if is_control and fails:
                    broken.append(f"{f['id']}: control changed behaviour ({len(fails)} tests fail)")
                    continue
                if not is_control and not fails:
                    gaps.append(f"{f['id']} ({f.get('class')})")
                    continue
                sels = {"b1": select_b1(dmap), "trace_l_fn": select_trace_l_fn(dmap, parent, child)}
                sels["dws"], _ = select_dws(dmap, parent, child)
                truth = set(fails)
                for s in STRATS:
                    hit = int(bool(set(sels[s]) & truth)) if not is_control else ""
                    rows.append([f["id"], "control" if is_control else "fault", f.get("class", ""), f.get("owasp", ""), s, len(sels[s]), hit, len(truth)])
        finally:
            shutil.rmtree(work, ignore_errors=True)
        with (ROOT / f"data/runs/blind_{app_id}.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["id", "kind", "class", "owasp", "strategy", "functions_selected", "hit", "n_failing_tests"])
            w.writerows(rows)
        m = {s: [r for r in rows if r[4] == s and r[1] == "fault"] for s in STRATS}
        c = {s: [r for r in rows if r[4] == s and r[1] == "control"] for s in STRATS}
        nf = len(m["b1"])
        hits = {s: sum(r[6] for r in m[s]) for s in STRATS}
        mean = {s: (sum(r[5] for r in m[s]) / nf if nf else 0) for s in STRATS}
        cm = {s: (sum(r[5] for r in c[s]) / len(c[s]) if c[s] else 0) for s in STRATS}
        written = len([f for f in faults if f.get("class") != "benign"])
        summary.append(f"| {app_id} | {written} | {nf} | {len(gaps)} | {len(broken)} | {hits['b1']}/{nf} | {hits['trace_l_fn']}/{nf} | {hits['dws']}/{nf} | "
                       f"{mean['b1']:.2f} / {mean['trace_l_fn']:.2f} / {mean['dws']:.2f} | {cm['b1']:.1f} / {cm['trace_l_fn']:.1f} / {cm['dws']:.1f} |")
        for s in STRATS:
            lo, hi = wilson(hits[s], nf)
            summary.append(f"<!-- {app_id} {s} wilson [{lo:.3f}, {hi:.3f}] -->")
        summary.append(f"<!-- {app_id} oracle gaps: {'; '.join(gaps) or 'none'} | broken: {'; '.join(broken) or 'none'} -->")
        print(app_id, "valid", nf, "gaps", len(gaps), "broken", len(broken), "hits", hits)
    summary += ["", "Oracle gaps and broken items per app are in the HTML comments above and in the per-app CSVs. One author, small n, wide intervals; not a confirmatory result."]
    (ROOT / "data/runs/blind_summary.md").write_text("\n".join(summary) + "\n", encoding="utf-8")
    print("\n".join(l for l in summary if not l.startswith("<!--")))


main()
