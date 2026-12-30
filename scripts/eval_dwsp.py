"""Evaluate DWS-P ordering on the blind-authored faults (same fault files and validity rule as eval_blind_dws2.py).

Usage: python scripts/eval_dwsp.py <out.md> a1 a2 ...
Metric (declared in docs/DWSP_PREREG.md before running): rank of the first failing test in each run order.
Orders compared on the same fault: dwsp (witness-first over the DWS-2 set), dws2_sorted (DWS-2 set in sorted node-id order),
trace_sorted (TRACE-L-fn set, sorted), b1_sorted (full suite, sorted), dws2_random (expected rank under a uniformly random
order of the DWS-2 set = (n+1)/(k+1), k = failing tests in the set). Per-app CSV: data/runs/dwsp_<app>.csv.
"""
import csv
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pipeline.dws_p import order_dwsp  # noqa: E402
from pipeline.dws_rts import build_dws_map, select_b1, select_trace_l_fn  # noqa: E402
from pipeline.experiment import copy_app_tree, run_pytest_subset  # noqa: E402

# reuse the helpers of eval_blind_dws2.py without running its main()
_src = (ROOT / "scripts" / "eval_blind_dws2.py").read_text(encoding="utf-8").replace("\nmain()\n", "\n")
_ns: dict = {"__file__": str(ROOT / "scripts" / "eval_blind_dws2.py"), "__name__": "ebd2"}
exec(compile(_src, "eval_blind_dws2.py", "exec"), _ns)
APPS, ensure_pkg, apply_edits, load_faults = _ns["APPS"], _ns["ensure_pkg"], _ns["apply_edits"], _ns["load_faults"]

ORDERS = ["dwsp", "dws2_sorted", "trace_sorted", "b1_sorted", "dws2_random"]


def first_rank(order, truth):
    for i, t in enumerate(order, 1):
        if t in truth:
            return i
    return None


def main():
    out_md = Path(sys.argv[1])
    allrows = []
    for app_id in sys.argv[2:]:
        faults = load_faults(app_id)
        src_dir = ROOT / APPS[app_id]
        work = Path(tempfile.mkdtemp(prefix=f"dwsp-{app_id}-"))
        rows = []
        try:
            parent = work / "parent"
            copy_app_tree(src_dir, parent)
            ensure_pkg(parent)
            base = run_pytest_subset(parent, []).outcomes
            dmap = build_dws_map(parent)
            for f in faults:
                if f.get("class") == "benign":
                    continue
                child = work / f["id"]
                copy_app_tree(src_dir, child)
                ensure_pkg(child)
                if apply_edits(child, f["edits"]):
                    continue
                out = run_pytest_subset(child, []).outcomes
                truth = {k for k in base if out.get(k) != "passed"}
                if not truth or len(out) < len(base) // 2:
                    continue
                order, info = order_dwsp(dmap, parent, child)
                k = len(truth & set(order))
                vals = {
                    "dwsp": first_rank(order, truth),
                    "dws2_sorted": first_rank(sorted(order), truth),
                    "trace_sorted": first_rank(sorted(select_trace_l_fn(dmap, parent, child)), truth),
                    "b1_sorted": first_rank(sorted(select_b1(dmap)), truth),
                    "dws2_random": (len(order) + 1) / (k + 1) if k else None,
                }
                rows.append([app_id, f["id"], f.get("class", ""), len(order), info["first_group"], len(truth)] + [vals[o] for o in ORDERS])
                print(app_id, f["id"], vals, flush=True)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        with (ROOT / f"data/runs/dwsp_{app_id}.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["app", "id", "class", "n_selected", "first_group", "n_failing"] + ORDERS)
            w.writerows(rows)
        allrows += rows
    ok = [r for r in allrows if r[6] is not None]
    lines = [
        "| app | valid faults | mean first-failure rank: dwsp | dws2 sorted | trace sorted | b1 sorted | dws2 random (expected) | dwsp earlier / tie / later than dws2 sorted |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for app in sorted({r[0] for r in ok}) + ["ALL"]:
        rs = [r for r in ok if app in ("ALL", r[0])]

        def m(i):
            vals = [r[i] for r in rs if r[i] is not None]
            return sum(vals) / len(vals)

        e = sum(1 for r in rs if r[6] < r[7])
        t = sum(1 for r in rs if r[6] == r[7])
        l = sum(1 for r in rs if r[6] > r[7])
        lines.append(f"| {app} | {len(rs)} | {m(6):.2f} | {m(7):.2f} | {m(8):.2f} | {m(9):.2f} | {m(10):.2f} | {e} / {t} / {l} |")
    worse = [f"{r[0]} {r[1]} ({r[2]}): dwsp {r[6]} vs dws2 sorted {r[7]}" for r in ok if r[6] > r[7]]
    text = "\n".join(lines) + "\n\nFaults where DWS-P ranks the first failure LATER than the sorted DWS-2 order:\n" + ("\n".join("- " + w for w in worse) or "- none") + "\n"
    out_md.write_text(text, encoding="utf-8")
    print(text)


main()
