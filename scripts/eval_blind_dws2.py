"""Evaluate FROZEN DWS, TRACE-L-fn, B1 and DWS-2 on the same blind-authored faults (copy of eval_blind.py logic).

Usage: python scripts/eval_blind_dws2.py <out.md> a1 a2 ...
Fault files: a1..a4 from data/fixtures/blind/blind_faults.json, a5/a6 from blind_faults_a5a6.json
(only the files needed for the requested apps are opened). Per-app CSV: data/runs/blind_dws2_<app>.csv.
Does not touch data/runs/blind_a*.csv or blind_summary.md. Same validity rule as eval_blind.py.
"""
import csv, json, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pipeline.dws_rts import build_dws_map, select_b1, select_dws, select_trace_l_fn  # noqa: E402
from pipeline.dws2_rts import select_dws2  # noqa: E402
from pipeline.experiment import copy_app_tree, run_pytest_subset  # noqa: E402

APPS = {
    "a1": "apps/a1-notes-api", "a2": "apps/a2-tasks-api", "a3": "apps/a3-docs-api", "a4": "apps/a4-heldout-api",
    "a5": "apps/a5-library-api", "a6": "apps/a6-helpdesk-api",
}
STRATS = ["b1", "trace_l_fn", "dws", "dws2"]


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


def load_faults(app_id):
    import os
    if os.environ.get("BLIND_FILES"):
        out = []
        for n in os.environ["BLIND_FILES"].split(","):
            out += json.loads((ROOT / "data/fixtures/blind" / n.strip()).read_text(encoding="utf-8")).get("apps", {}).get(app_id, [])
        return out
    name = "blind_faults_a5a6.json" if app_id in ("a5", "a6") else "blind_faults.json"
    return json.loads((ROOT / "data/fixtures/blind" / name).read_text(encoding="utf-8")).get("apps", {}).get(app_id, [])


def main():
    out_md = Path(sys.argv[1])
    summary = ["| app | valid faults | oracle gaps | broken | b1 hits / mean fn | trace_l_fn hits / mean fn | dws hits / mean fn | dws2 hits / mean fn | controls mean fn (b1 / trace_l_fn / dws / dws2) |",
               "|---|---|---|---|---|---|---|---|---|"]
    notes = []
    for app_id in sys.argv[2:]:
        faults = load_faults(app_id)
        if not faults:
            print(app_id, "no blind faults")
            continue
        src = ROOT / APPS[app_id]
        work = Path(tempfile.mkdtemp(prefix=f"blind2-{app_id}-"))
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
                if len(out) < len(base) // 2:
                    broken.append(f"{f['id']}: app no longer runs (collected {len(out)} of {len(base)})")
                    continue
                is_control = f.get("class") == "benign"
                if is_control and fails:
                    broken.append(f"{f['id']}: control changed behaviour ({len(fails)} tests fail)")
                    continue
                if not is_control and not fails:
                    gaps.append(f"{f['id']} ({f.get('class')})")
                    continue
                sels = {"b1": select_b1(dmap), "trace_l_fn": select_trace_l_fn(dmap, parent, child)}
                sels["dws"], _ = select_dws(dmap, parent, child)
                sels["dws2"], _ = select_dws2(dmap, parent, child)
                truth = set(fails)
                for s in STRATS:
                    hit = int(bool(set(sels[s]) & truth)) if not is_control else ""
                    rows.append([f["id"], "control" if is_control else "fault", f.get("class", ""), s, len(sels[s]), hit, len(truth)])
        finally:
            shutil.rmtree(work, ignore_errors=True)
        with (ROOT / f"data/runs/blind_dws2_{app_id}.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["id", "kind", "class", "strategy", "functions_selected", "hit", "n_failing_tests"])
            w.writerows(rows)
        m = {s: [r for r in rows if r[3] == s and r[1] == "fault"] for s in STRATS}
        c = {s: [r for r in rows if r[3] == s and r[1] == "control"] for s in STRATS}
        nf = len(m["b1"])
        cells = []
        for s in STRATS:
            cells.append(f"{sum(r[5] for r in m[s])}/{nf} / {(sum(r[4] for r in m[s]) / nf if nf else 0):.2f}")
        cm = " / ".join(f"{(sum(r[4] for r in c[s]) / len(c[s]) if c[s] else 0):.1f}" for s in STRATS)
        summary.append(f"| {app_id} | {nf} | {len(gaps)} | {len(broken)} | " + " | ".join(cells) + f" | {cm} |")
        # per-fault lines where dws and dws2 differ in hit or size
        for fid in sorted({r[0] for r in rows if r[1] == "fault"}):
            d = {r[3]: r for r in rows if r[0] == fid}
            if d["dws"][5] != d["dws2"][5] or d["dws"][4] != d["dws2"][4]:
                notes.append(f"- {app_id} {fid} ({d['dws'][2]}): dws hit={d['dws'][5]} fn={d['dws'][4]}; dws2 hit={d['dws2'][5]} fn={d['dws2'][4]}; trace_l_fn hit={d['trace_l_fn'][5]} fn={d['trace_l_fn'][4]}")
        notes.append(f"- {app_id} oracle gaps: {'; '.join(gaps) or 'none'} | broken: {'; '.join(broken) or 'none'}")
        print(app_id, "valid", nf, "gaps", len(gaps), "broken", len(broken))
    text = "\n".join(summary) + "\n\nFaults where DWS and DWS-2 differ, and gaps:\n\n" + "\n".join(notes) + "\n"
    out_md.write_text(text, encoding="utf-8")
    print(text)


main()
