"""RQ2 re-run / H2: does effect confirmation matter on benign 2xx controls?

For every control version from ``authz.ext.controls`` (2xx without access) on
apps a1-a4 this runs the matrix scanner once and derives three verdicts from the
same scan:

* confirmed        core rules R1-R5 on confirmed cells (the real engine verdict)
* no-confirmation  the same rules with every unconfirmed 2xx (``ALLOW?``) counted
                   as access (``authz.baselines.noconf_rules``; the engine has no
                   toggle, so the ablation relabels cells after the scan)
* token swap       same-status replay baseline (``authz.baselines.SwapScanner``,
                   ``swap_status``; ``swap_body`` is reported too)

In-process on isolated temp copies of the repo's own apps (no network beyond the
in-memory test client). Usage:  python scripts/eval_confirmation.py [--workers 4]
Writes data/authz/confirmation/results.json and results.md.
"""
from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from authz.baselines import CORE_RULES, noconf_rules  # noqa: E402
from authz.ext import controls  # noqa: E402

APPS = {"a1": "a1-notes-api", "a2": "a2-tasks-api", "a3": "a3-docs-api", "a4": "a4-heldout-api"}
OUT = ROOT / "data" / "authz" / "confirmation"
KEYS = ("confirmed", "no_confirmation", "swap_status")


def wilson(k: int, n: int, z: float = 1.96) -> list:
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def evaluate(job: dict) -> dict:
    tmp = Path(tempfile.mkdtemp(prefix="cadvapt-confirm-")) / "row.json"
    cmd = [sys.executable, "-m", "authz.evaluate", "--target", f"configs/targets/{job['app']}.yaml",
           "--out", str(tmp), "--skip-props"]
    if job.get("mutant"):
        cmd += ["--mutant", job["mutant"]]
    row = None
    for _attempt in range(2):  # one retry for a crashed worker
        tmp.unlink(missing_ok=True)
        try:
            proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            continue
        try:
            row = json.loads(tmp.read_text(encoding="utf-8"))
            break
        except (OSError, ValueError):
            row = None
    if row is None:
        return {**job, "status": "worker_failed"}
    out = {**job, "status": row.get("status"), "error": row.get("error")}
    if row.get("status") != "ok":
        return out
    scan = json.loads(Path(row["scan_path"]).read_text(encoding="utf-8"))
    out["confirmed"] = sorted(f"{f['rule']}|{f['op']}|{f['actor']}" for f in scan["findings"] if f["rule"] in CORE_RULES)
    out["confirmed_all_rules"] = sorted(f"{f['rule']}|{f['op']}|{f['actor']}" for f in scan["findings"])
    out["no_confirmation"] = noconf_rules(scan)
    out["swap_status"] = row.get("swap_status")
    out["swap_body"] = row.get("swap_body")
    out["swap_error"] = row.get("swap_error")
    out["cells"] = scan["stats"]["cells"]
    out["truth"] = row.get("truth")
    return out


def summarise(rows: list, key: str) -> dict:
    ok = [r for r in rows if r.get("status") == "ok" and r.get(key) is not None]
    k = sum(1 for r in ok if r[key])
    return {"n": len(ok), "flagged": k, "wilson95": wilson(k, len(ok))}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args(argv)
    jobs = []
    for app, d in APPS.items():
        jobs.append({"app": app, "kind": "v0", "mutant": None, "operator": None})
        for m in controls.mutants(ROOT / "apps" / d):
            jobs.append({"app": app, "kind": "control", "mutant": m.id, "operator": m.operator})
    with ThreadPoolExecutor(a.workers) as pool:
        rows = list(pool.map(evaluate, jobs))
    ctl = [r for r in rows if r["kind"] == "control"]
    v0 = [r for r in rows if r["kind"] == "v0"]
    # Delta view: flags that are not already raised on the unmutated v0 of the
    # same app (the token-swap baseline flags ordinary own-data operations on v0).
    base = {r["app"]: r for r in v0 if r.get("status") == "ok"}
    for r in ctl:
        if r.get("status") == "ok" and r["app"] in base:
            b = base[r["app"]]
            for k in KEYS:
                r[k + "_new"] = sorted(set(r.get(k) or []) - set(b.get(k) or []))
    summary = {
        "controls_total": len(ctl),
        "controls_scanned_ok": sum(r.get("status") == "ok" for r in ctl),
        "controls_failed": sum(r.get("status") != "ok" for r in ctl),
        "confirmed": summarise(ctl, "confirmed"),
        "no_confirmation": summarise(ctl, "no_confirmation"),
        "swap_status": summarise(ctl, "swap_status"),
        "swap_body": summarise(ctl, "swap_body"),
        "swap_status_new_vs_v0": summarise(ctl, "swap_status_new"),
        "no_confirmation_new_vs_v0": summarise(ctl, "no_confirmation_new"),
        "v0_sanity": {k: summarise(v0, k) for k in KEYS},
        "by_operator": {},
        "by_app": {},
    }
    for grp, name in (("operator", "by_operator"), ("app", "by_app")):
        for v in sorted({r[grp] for r in ctl}):
            sub = [r for r in ctl if r[grp] == v]
            summary[name][v] = {k: summarise(sub, k) for k in KEYS}
    h2 = (summary["confirmed"]["flagged"] == 0 and summary["no_confirmation"]["flagged"] > 0
          and summary["swap_status"]["flagged"] > 0)
    summary["H2_holds"] = h2
    OUT.mkdir(parents=True, exist_ok=True)
    result = {"generated": datetime.now(timezone.utc).isoformat(timespec="seconds"), "hypothesis": "H2",
              "summary": summary, "rows": rows}
    (OUT / "results.json").write_text(json.dumps(result, indent=1), encoding="utf-8")

    def line(label, s):
        lo, hi = s["wilson95"]
        rate = f"{s['flagged'] / s['n']:.3f}" if s["n"] else "n/a"
        return f"| {label} | {s['flagged']} / {s['n']} | {rate} | [{lo}, {hi}] |"

    md = ["# Effect confirmation on benign 2xx controls (RQ2 re-run, H2)", "",
          f"Controls: {summary['controls_total']} versions "
          f"({summary['controls_scanned_ok']} scanned ok, {summary['controls_failed']} failed to scan), apps a1-a4, "
          f"operators {', '.join(sorted(controls.BENIGN))}. All answer 2xx without granting access.", "",
          "| Oracle | Versions flagged | Rate | Wilson 95% |", "|---|---|---|---|",
          line("Confirmed matrix (core R1-R5)", summary["confirmed"]),
          line("No confirmation (ALLOW? counted)", summary["no_confirmation"]),
          line("Token swap, same status", summary["swap_status"]),
          line("Token swap, same body", summary["swap_body"]),
          line("No confirmation, flags new vs v0", summary["no_confirmation_new_vs_v0"]),
          line("Token swap (status), flags new vs v0", summary["swap_status_new_vs_v0"]), "",
          f"H2 (confirmed flags 0; no-confirmation and token swap flag > 0): **{'HELD' if h2 else 'DID NOT HOLD'}**.", "",
          "## By operator (flagged / n)", "", "| Operator | Confirmed | No confirmation | Token swap (status) |",
          "|---|---|---|---|"]
    for op, d in summary["by_operator"].items():
        md.append(f"| {op} | " + " | ".join(f"{d[k]['flagged']}/{d[k]['n']}" for k in KEYS) + " |")
    md += ["", "## By app (flagged / n)", "", "| App | Confirmed | No confirmation | Token swap (status) |",
           "|---|---|---|---|"]
    for name, d in summary["by_app"].items():
        md.append(f"| {name} | " + " | ".join(f"{d[k]['flagged']}/{d[k]['n']}" for k in KEYS) + " |")
    v = summary["v0_sanity"]
    md += ["", f"Sanity, unmutated v0 of a1-a4 (n=4): confirmed {v['confirmed']['flagged']}, "
           f"no-confirmation {v['no_confirmation']['flagged']}, token swap {v['swap_status']['flagged']}.", "",
           "Method: one scan per version; the no-confirmation variant relabels every unconfirmed 2xx cell as access "
           "(`authz.baselines.noconf_rules`), since the engine has no switch. Token swap is "
           "`authz.baselines.SwapScanner`. Intervals are Wilson 95%. Versions that failed to scan are excluded from n."]
    (OUT / "results.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("controls_total", "controls_scanned_ok", "confirmed", "no_confirmation",
                                              "swap_status", "swap_body", "swap_status_new_vs_v0", "no_confirmation_new_vs_v0", "v0_sanity", "H2_holds")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
