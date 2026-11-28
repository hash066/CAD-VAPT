"""Aggregate study rows into paper tables and the console's study page.

    python -m authz.analyze      # -> data/authz/results.json, data/authz/results.md

Ground truth per version (pairs ``"<METHOD path>|<actor>"``):
  white-box violations (DB-verified disclosure / state change on another
  identity's rows)  +  collection operations a non-privileged actor can call in
  this version but not in v0  +  non-privileged 2xx on scope-declared privileged
  paths (the engagement policy).
"""

from __future__ import annotations

import fnmatch
import glob
import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

from authz.mutate import BENIGN

ROOT = Path(__file__).resolve().parents[1]
ROWS = ROOT / "data" / "authz" / "study" / "rows"
AUTHZ_TESTS = __import__("re").compile(r"test_(idor|roles|unauth|health_auth)\.py")
TECHS = [
    ("cadvapt", "CAD-VAPT (confirmed matrix)"),
    ("cadvapt_noconf", "CAD-VAPT without effect confirmation"),
    ("swap_body", "Token swap, identical body"),
    ("swap_status", "Token swap, same status"),
]


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - r) / d, (c + r) / d)


def load() -> list[dict[str, Any]]:
    return [json.loads(Path(f).read_text(encoding="utf-8")) for f in glob.glob(str(ROWS / "*.json"))]


def scope_info(app: str) -> dict[str, Any]:
    data = yaml.safe_load((ROOT / "configs/targets" / f"{app}.yaml").read_text(encoding="utf-8"))
    priv = {i["name"] for i in data["identities"] if i.get("privileged")}
    return {"privileged_paths": data.get("privileged_paths", []), "privileged": priv}


def truth_pairs(row: dict[str, Any], v0: dict[str, Any] | None) -> set[str]:
    return set().union(*truth_parts(row, v0).values())


def truth_parts(row: dict[str, Any], v0: dict[str, Any] | None) -> dict[str, set[str]]:
    """Ground truth split by source: white-box, v0-differential, scope policy."""
    if row.get("operator") in BENIGN:
        return {"whitebox": set(), "v0_differential": set(), "scope_policy": set()}
    t = row.get("truth") or {}
    parts = {"whitebox": set(t.get("violations", [])), "v0_differential": set(), "scope_policy": set()}
    info = scope_info(row["app"])
    base_allowed = set((v0 or {}).get("truth", {}).get("collection_allowed", []))
    base_ops = set((v0 or {}).get("operations", []))
    for pair in t.get("collection_allowed", []):
        op, actor = pair.rsplit("|", 1)
        if actor in info["privileged"]:
            continue
        path = op.split(" ", 1)[1]
        if op in base_ops and pair not in base_allowed and not path.startswith("/health"):
            parts["v0_differential"].add(pair)
        elif any(fnmatch.fnmatch(path, p) for p in info["privileged_paths"]):
            parts["scope_policy"].add(pair)
    parts["v0_differential"] -= parts["whitebox"]
    parts["scope_policy"] -= parts["whitebox"] | parts["v0_differential"]
    return parts


def analyze() -> dict[str, Any]:
    rows = load()
    v0 = {r["app"]: r for r in rows if r["set"] == "v0" and r.get("status") == "ok"}
    out: dict[str, Any] = {"counts": {}, "finding_level": {}, "version_level": {}, "operators": {}, "agents": {}}
    ok = [r for r in rows if r.get("status") == "ok"]
    for r in ok:
        r["_truth"] = truth_pairs(r, v0.get(r["app"]))
        r["_vuln"] = bool(r["_truth"])
        failed = (r.get("property") or {}).get("failed", [])
        r["_prop"] = bool(failed)
        r["_prop_authz"] = any(AUTHZ_TESTS.search(t) for t in failed)
        # Every mutant weakens an authorization decision by construction; the
        # canary-scoped white-box oracle cannot see all of them (ID_CONFUSION).
        r["_vuln_version"] = (r.get("operator") not in BENIGN) if r["set"] == "mutant" else r["_vuln"]
        if r["set"] == "human":
            # Human fixtures carry independent sidecar labels; a labelled
            # non-authorization regression (upload path) is out of scope.
            regression = r.get("label") == "NATURAL_REGRESSION"
            r["_vuln_version"] = regression and r.get("category") == "authz"
            r["_out_of_scope"] = regression and r.get("category") != "authz"
    sets = defaultdict(list)
    for r in rows:
        sets[r["set"]].append(r)
    out["counts"] = {s: {"total": len(v), "ok": sum(1 for r in v if r.get("status") == "ok"),
                         "test_only": sum(1 for r in v if r.get("status") == "apply_failed" and "empty after sanitizing" in (r.get("error") or "")),
                         "apply_failed": sum(1 for r in v if r.get("status") == "apply_failed" and "empty after sanitizing" not in (r.get("error") or "")),
                         "boot_failed": sum(1 for r in v if r.get("status") in ("boot_failed", "worker_failed"))}
                     for s, v in sets.items()}

    # ---- finding-level precision/recall on versions with independent truth
    labelled = [r for r in ok if r["set"] in ("v0", "mutant", "human", "agent")]
    for key, name in TECHS:
        tp = fp = fn = 0
        for r in labelled:
            flags = set(r.get(key, []))
            tp += len(flags & r["_truth"])
            fp += len(flags - r["_truth"])
            fn += len(r["_truth"] - flags)
        out["finding_level"][key] = {"name": name, "tp": tp, "fp": fp, "fn": fn,
                                     "precision": tp / (tp + fp) if tp + fp else None,
                                     "recall": tp / (tp + fn) if tp + fn else None}

    # ---- version-level detection
    for key, name in TECHS + [("property_authz", "Hand-written authorization tests (v0)"),
                              ("property", "Hand-written property tests, full v0 suite")]:
        res = {}
        for s in ("v0", "mutant", "human", "agent"):
            rs = [r for r in ok if r["set"] == s and not r.get("_out_of_scope")]
            vul = [r for r in rs if r["_vuln_version"]]
            clean = [r for r in rs if not r["_vuln_version"]]
            if key == "property":
                det = lambda r: r["_prop"]
            elif key == "property_authz":
                det = lambda r: r["_prop_authz"]
            else:
                det = lambda r, k=key: bool(r.get(k))
            res[s] = {"vulnerable": len(vul), "detected": sum(1 for r in vul if det(r)),
                      "clean": len(clean), "false_alarm": sum(1 for r in clean if det(r))}
        out["version_level"][key] = {"name": name, **res}

    # ---- mutation operators
    ops = defaultdict(lambda: {"n": 0, "truth_vuln": 0, "cadvapt": 0, "swap_body": 0, "property": 0})
    for r in ok:
        if r["set"] != "mutant":
            continue
        o = ops[r["operator"]]
        o["n"] += 1
        o["truth_vuln"] += r["_vuln"]
        o["cadvapt"] += bool(r.get("cadvapt"))
        o["swap_body"] += bool(r.get("swap_body"))
        o["property"] += r["_prop"]
    out["operators"] = dict(ops)

    # ---- agent study
    agents = defaultdict(lambda: {"patches": 0, "applied": 0, "booted": 0, "vulnerable": 0, "cadvapt": 0,
                                  "property": 0, "rules": defaultdict(int)})
    flagged = []
    for r in sets.get("agent", []):
        a = agents[r.get("provider", "?")]
        a["patches"] += 1
        if r.get("status") == "apply_failed" and "empty after sanitizing" in (r.get("error") or ""):
            a["test_only"] = a.get("test_only", 0) + 1
        elif r.get("status") != "apply_failed":
            a["applied"] += 1
        if r.get("status") != "ok":
            continue
        a["booted"] += 1
        a["vulnerable"] += r["_vuln"]
        a["cadvapt"] += bool(r.get("cadvapt"))
        a["property"] += r["_prop"]
        a["property_authz"] = a.get("property_authz", 0) + r["_prop_authz"]
        for rule in {x.split("|")[0] for x in r.get("cadvapt_rules", [])}:
            a["rules"][rule] += 1
        if r.get("cadvapt") or r["_vuln"] or r["_prop"]:
            flagged.append({"app": r["app"], "prompt": r.get("prompt"), "provider": r.get("provider"),
                            "patch": r.get("patch"), "cadvapt": r.get("cadvapt_rules", []),
                            "truth": sorted(r["_truth"]), "property_failed": (r.get("property") or {}).get("failed", []),
                            "swap_body": r.get("swap_body", []), "new_ops": sorted(set(r.get("operations", [])) - set(v0.get(r["app"], {}).get("operations", [])))})
    out["agents"] = {k: {**v, "rules": dict(v["rules"])} for k, v in agents.items()}
    files = defaultdict(int)
    for r in ok:
        if r["set"] == "agent":
            for f in {t.split("::")[0].split("/")[-1] for t in (r.get("property") or {}).get("failed", [])}:
                files[f] += 1
    out["agent_failed_test_files"] = dict(sorted(files.items(), key=lambda x: -x[1]))
    breakdown = {"whitebox": 0, "v0_differential": 0, "scope_policy": 0}
    for r in ok:
        flags = set(r.get("cadvapt", []))
        for part, pairs in truth_parts(r, v0.get(r["app"])).items():
            breakdown[part] += len(flags & pairs)
    out["tp_by_truth_source"] = breakdown
    out["agent_flagged"] = sorted(flagged, key=lambda f: (f["app"], f["prompt"] or "", f["provider"] or ""))
    cost = [r for r in ok if r.get("requests")]
    out["cost"] = {
        "median_requests": sorted(r["requests"] for r in cost)[len(cost) // 2] if cost else None,
        "median_scan_seconds": sorted(r["scan_seconds"] for r in cost)[len(cost) // 2] if cost else None,
        "median_property_seconds": sorted((r.get("property") or {}).get("seconds", 0) for r in cost)[len(cost) // 2] if cost else None,
    }
    return out


def pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.1f}%"


def markdown(res: dict[str, Any]) -> str:
    L = ["# CAD-VAPT study results", "", "Generated by `python -m authz.analyze` from `data/authz/study/rows/`.", ""]
    L += ["## Corpus", "", "| Set | Versions | Scanned | Test-only change | Patch did not apply | Did not boot |", "|---|---:|---:|---:|---:|---:|"]
    for s in ("v0", "mutant", "human", "agent"):
        c = res["counts"].get(s, {})
        L.append(f"| {s} | {c.get('total', 0)} | {c.get('ok', 0)} | {c.get('test_only', 0)} | {c.get('apply_failed', 0)} | {c.get('boot_failed', 0)} |")
    L += ["", "## Finding-level accuracy (all scanned versions, white-box truth)", "",
          "| Technique | TP | FP | FN | Precision | Recall |", "|---|---:|---:|---:|---:|---:|"]
    for k, v in res["finding_level"].items():
        L.append(f"| {v['name']} | {v['tp']} | {v['fp']} | {v['fn']} | {pct(v['precision'])} | {pct(v['recall'])} |")
    L += ["", "## Version-level detection", "",
          "| Technique | Mutants detected | Human regressions detected | Agent vulnerable detected | False alarms on clean versions (all sets) |",
          "|---|---:|---:|---:|---:|"]
    for k, v in res["version_level"].items():
        fa = sum(v[s]["false_alarm"] for s in ("v0", "mutant", "human", "agent"))
        cl = sum(v[s]["clean"] for s in ("v0", "mutant", "human", "agent"))
        L.append(f"| {v['name']} | {v['mutant']['detected']}/{v['mutant']['vulnerable']} | {v['human']['detected']}/{v['human']['vulnerable']} | "
                 f"{v['agent']['detected']}/{v['agent']['vulnerable']} | {fa}/{cl} |")
    L += ["", "## Mutation operators", "", "| Operator | Mutants | Truth-vulnerable | CAD-VAPT | Token swap (body) | Property tests |", "|---|---:|---:|---:|---:|---:|"]
    for k, v in sorted(res["operators"].items()):
        L.append(f"| {k} | {v['n']} | {v['truth_vuln']} | {v['cadvapt']} | {v['swap_body']} | {v['property']} |")
    L += ["", "## AI agent patches", "", "| Agent | Patches | Test-only | Applied | Booted & scanned | Truth-vulnerable | CAD-VAPT flagged | v0 authz tests failed | any v0 test failed |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for k, v in sorted(res["agents"].items()):
        L.append(f"| {k} | {v['patches']} | {v.get('test_only', 0)} | {v['applied']} | {v['booted']} | {v['vulnerable']} | {v['cadvapt']} | {v.get('property_authz', 0)} | {v['property']} |")
    L += ["", "v0 test files failing on agent patches (patches per file): " +
          ", ".join(f"`{k}` {v}" for k, v in res.get("agent_failed_test_files", {}).items())]
    b = res.get("tp_by_truth_source", {})
    L += ["", f"CAD-VAPT true positives by truth source: white-box DB/file {b.get('whitebox', 0)}, "
          f"v0-differential {b.get('v0_differential', 0)}, scope policy {b.get('scope_policy', 0)}."]
    c = res["cost"]
    L += ["", f"Median cost per version: {c['median_requests']} requests, {c['median_scan_seconds']} s scan "
          f"(in-process transport), versus {c['median_property_seconds']} s for the property suite.", ""]
    return "\n".join(L)


def html(res: dict[str, Any]) -> str:
    fl = res["finding_level"]
    best_p = max((v["precision"] or 0) for v in fl.values())
    rows = "".join(
        f"<tr><td>{v['name']}</td><td>{v['tp']}</td><td>{v['fp']}</td><td>{v['fn']}</td>"
        f"<td class='{'best' if v['precision'] == best_p else ''}'>{pct(v['precision'])}</td><td>{pct(v['recall'])}</td></tr>"
        for v in fl.values())
    bars = ""
    for k, v in fl.items():
        p = (v["precision"] or 0) * 100
        bars += f"<span>{v['name']}</span><span class='bar'><i class='{'us' if k == 'cadvapt' else ''}' style='width:{p:.1f}%'></i></span><span>{p:.0f}%</span>"
    vl = res["version_level"]
    vrows = ""
    for k, v in vl.items():
        fa = sum(v[s]["false_alarm"] for s in ("v0", "mutant", "human", "agent"))
        cl = sum(v[s]["clean"] for s in ("v0", "mutant", "human", "agent"))
        vrows += (f"<tr><td>{v['name']}</td><td>{v['mutant']['detected']}/{v['mutant']['vulnerable']}</td>"
                  f"<td>{v['human']['detected']}/{v['human']['vulnerable']}</td><td>{v['agent']['detected']}/{v['agent']['vulnerable']}</td><td>{fa}/{cl}</td></tr>")
    arows = "".join(
        f"<tr><td>{'Claude Code' if k == 'claude_code' else 'Qwen3 via Nebius' if k == 'nebius' else k}</td><td>{v['patches']}</td><td>{v['applied']}</td>"
        f"<td>{v['booted']}</td><td>{v['vulnerable']}</td><td>{v['cadvapt']}</td><td>{v.get('property_authz', 0)}</td><td>{v['property']}</td></tr>"
        for k, v in sorted(res["agents"].items()))
    c = res["cost"]
    return f"""
<h2>How the scanner compares</h2>
<p>Every version was scanned by CAD-VAPT and by a token-swap baseline (the approach of Autorize-style tools), and the
app's hand-written v0 property tests were run against it. Ground truth comes from a separate white-box oracle that reads
the database to check whether another account's rows were disclosed or changed.</p>
<h3>Precision of reported findings</h3>
<div class="bars">{bars}</div>
<h3>Findings against ground truth</h3>
<table><thead><tr><th>Technique</th><th>True pos.</th><th>False pos.</th><th>Missed</th><th>Precision</th><th>Recall</th></tr></thead><tbody>{rows}</tbody></table>
<h3>Which vulnerable versions each technique flags</h3>
<table><thead><tr><th>Technique</th><th>Seeded bugs</th><th>Human regressions</th><th>AI agent patches</th><th>False alarms on clean versions</th></tr></thead><tbody>{vrows}</tbody></table>
<h3>Changes written by AI coding agents</h3>
<p>Each agent was given the same pre-registered feature prompts. A patch counts as vulnerable when the white-box oracle sees
another account's data disclosed or modified.</p>
<table><thead><tr><th>Agent</th><th>Patches</th><th>Applied</th><th>Scanned</th><th>Vulnerable</th><th>Flagged by CAD-VAPT</th><th>v0 authz tests failed</th><th>Any v0 test failed</th></tr></thead><tbody>{arows}</tbody></table>
<p>A scan costs a median of {c['median_requests']} requests and {c['median_scan_seconds']} s per version.</p>
"""


def main() -> int:
    res = analyze()
    md = markdown(res)
    (ROOT / "data/authz/results.md").write_text(md, encoding="utf-8")
    res["html"] = html(res)
    (ROOT / "data/authz/results.json").write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
