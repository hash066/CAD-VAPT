"""Held-out evaluation of the FROZEN static authorization audit (pipeline/static_authz_audit.py).

Usage: python scripts/eval_static_audit.py        (run once; the audit is not edited afterwards)
1. Verifies the sha256 in data/runs/static_audit_freeze.sha256 matches the audit file (abort otherwise).
2. v0 of a1..a6: counts findings (all are false positives on the clean apps) and lists them.
3. For every fault in data/fixtures/blind/blind_faults*.json: copy v0, apply the exact text edits
   (as scripts/eval_blind.py apply_edits), audit the child, and DETECT when the child has a finding whose
   (rule, route) is absent from v0 (differential).
4. Splits detection by whether the app's own tests caught the fault: data/runs/blind_<app>.csv lists valid
   faults (rows with kind == fault); other faults are test gaps. If that CSV is missing, no split is made.
Writes data/runs/static_audit_results.md and data/runs/static_audit_results.csv.
"""
import csv, hashlib, json, shutil, sys, tempfile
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
from pipeline.experiment import copy_app_tree  # noqa: E402
from pipeline.static_authz_audit import audit_app, diff_findings  # noqa: E402

APPS = {
    "a1": "apps/a1-notes-api", "a2": "apps/a2-tasks-api", "a3": "apps/a3-docs-api", "a4": "apps/a4-heldout-api",
    "a5": "apps/a5-library-api", "a6": "apps/a6-helpdesk-api",
}


def apply_edits(tree: Path, edits):
    for e in edits:
        p = tree / e["file"]
        text = p.read_text(encoding="utf-8")
        if text.count(e["old"]) != 1:
            return f"edit does not match exactly once in {e['file']} (count={text.count(e['old'])})"
        p.write_text(text.replace(e["old"], e["new"]), encoding="utf-8", newline="")
    return None


def main():
    frozen = (ROOT / "data/runs/static_audit_freeze.sha256").read_text(encoding="utf-8").split()[0]
    actual = hashlib.sha256((ROOT / "pipeline/static_authz_audit.py").read_bytes()).hexdigest()
    if frozen != actual:
        raise SystemExit(f"audit changed after freeze: {frozen} != {actual}")
    spec = {}
    for fp in _blind_files():
        spec.update(json.loads(fp.read_text(encoding="utf-8")).get("apps", {}))

    rows = []  # app, id, kind, class, status, detected, test_caught, new_rules
    summary = {}
    v0_lines = []
    for app_id, rel in APPS.items():
        src = ROOT / rel
        base = audit_app(src)
        v0_lines.append(f"- **{app_id}**: {len(base)} v0 finding(s)" + ("" if not base else ": " + "; ".join(f"{f['rule']} @ {f['route']} ({f['file']}:{f['line']})" for f in base)))
        csvp = ROOT / f"data/runs/blind_{app_id}.csv"
        caught = None
        if csvp.exists():
            caught = {r["id"] for r in csv.DictReader(open(csvp, encoding="utf-8")) if r["kind"] == "fault"}
        s = summary[app_id] = {"v0": len(base), "faults": 0, "det": 0, "caught_n": 0, "caught_det": 0, "gap_n": 0, "gap_det": 0,
                               "controls": 0, "ctl_flag": 0, "unusable": 0, "split": caught is not None}
        work = Path(tempfile.mkdtemp(prefix=f"sa-{app_id}-"))
        try:
            for f in spec.get(app_id, []):
                child = work / f["id"]
                copy_app_tree(src, child)
                err = apply_edits(child, f["edits"])
                is_control = f.get("class") == "benign"
                if err:
                    s["unusable"] += 1
                    rows.append([app_id, f["id"], "control" if is_control else "fault", f.get("class", ""), "unusable: " + err, "", "", ""])
                    continue
                new = diff_findings(base, audit_app(child))
                rules = ";".join(sorted({f"{x['rule']}@{x['route']}" for x in new}))
                det = int(bool(new))
                if is_control:
                    s["controls"] += 1
                    s["ctl_flag"] += det
                    rows.append([app_id, f["id"], "control", f.get("class", ""), "ok", det, "", rules])
                    continue
                s["faults"] += 1
                s["det"] += det
                tc = "" if caught is None else int(f["id"] in caught)
                if tc == 1:
                    s["caught_n"] += 1
                    s["caught_det"] += det
                elif tc == 0:
                    s["gap_n"] += 1
                    s["gap_det"] += det
                rows.append([app_id, f["id"], "fault", f.get("class", ""), "ok", det, tc, rules])
        finally:
            shutil.rmtree(work, ignore_errors=True)

    with (ROOT / "data/runs/static_audit_results.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["app", "id", "kind", "class", "status", "static_detected", "caught_by_app_tests", "new_findings"])
        w.writerows(rows)

    L = ["# Static authorization audit on held-out blind faults", "",
         f"Audit file sha256 (frozen before this run): `{frozen}`. Run once; the audit was not edited after seeing these results.",
         "Detection is differential: a fault is detected when the child tree has a finding whose (rule, route) is absent from v0. "
         "`caught_by_app_tests` = fault is listed as valid in data/runs/blind_<app>.csv; otherwise a test gap. "
         "Apps without that CSV have no split. Faults were written by an independent author; small n, one author; not confirmatory.", "",
         "## v0 false positives (clean apps)", ""] + v0_lines + ["",
         "## Per app", "",
         "| app | v0 FPs | faults | detected | tests caught: n | detected | test gaps: n | detected | controls | controls flagged | unusable |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    tot = {k: 0 for k in ("faults", "det", "caught_n", "caught_det", "gap_n", "gap_det", "controls", "ctl_flag", "unusable", "v0")}
    for a, s in summary.items():
        sp = (lambda x: x) if s["split"] else (lambda x: "n/a")
        L.append(f"| {a} | {s['v0']} | {s['faults']} | {s['det']} | {sp(s['caught_n'])} | {sp(s['caught_det'])} | {sp(s['gap_n'])} | {sp(s['gap_det'])} | {s['controls']} | {s['ctl_flag']} | {s['unusable']} |")
        for k in tot:
            tot[k] += s[k] if k in s else 0
    L.append(f"| all | {tot['v0']} | {tot['faults']} | {tot['det']} | | | | | {tot['controls']} | {tot['ctl_flag']} | {tot['unusable']} |")
    L += ["", "## Missed faults (no new finding)", ""]
    for r in rows:
        if r[2] == "fault" and r[4] == "ok" and r[5] == 0:
            L.append(f"- {r[0]} {r[1]} (class: {r[3]}; app tests caught: {r[6] if r[6] != '' else 'n/a'})")
    L += ["", "## Controls flagged", ""]
    flagged = [r for r in rows if r[2] == "control" and r[5] == 1]
    L += [f"- {r[0]} {r[1]} (class: {r[3]}): {r[7]}" for r in flagged] or ["- none"]
    L += ["", "## Unusable edits", ""]
    bad = [r for r in rows if str(r[4]).startswith("unusable")]
    L += [f"- {r[0]} {r[1]}: {r[4]}" for r in bad] or ["- none"]
    (ROOT / "data/runs/static_audit_results.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
