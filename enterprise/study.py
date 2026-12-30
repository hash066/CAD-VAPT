"""Scale stress test: run the authz scanner on N generated companies and score it against injected faults.

    python -m enterprise.study --n 30 --out data/enterprise

Label: scale stress test on synthetic subjects, same author, NOT independent evidence.
"""

import argparse
import hashlib
import json
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from enterprise.gen import Company, build_app, generate_company

ROOT = Path(__file__).resolve().parents[1]
BASE_SEED = 7001
LABEL = ("Scale stress test on synthetic subjects, same author as the scanner and the generator. "
         "NOT independent evidence; the numbers do not support a claim about real-world applications.")
CORE_RULES = ("R1", "R2", "R3", "R4", "R5")


def scope_for(company: Company):
    from authz.target import Identity, Scope

    login = {"method": "POST", "path": "/auth/login", "json": {"username": "{username}", "password": "{password}"},
             "token_path": "access_token", "header": "Authorization: Bearer {token}"}
    a, b = company.logins
    adm = company.admin
    idents = [Identity(name=e.username, username=e.username, password=e.password, role=e.role, privileged=(e is adm))
              for e in (a, b, adm)] + [Identity(name="anonymous")]
    raw = {"privileged_paths": ["/admin/*", "/admin"], "public_paths": ["/health"]}
    return Scope(name=f"ent-{company.seed}", title=company.name, app_dir=None, factory=None, factory_kwargs={},
                 login=login, whoami="/auth/me", identities=idents, privileged_paths=raw["privileged_paths"],
                 public_paths=raw["public_paths"], exclude=set(), provision=None, raw=raw)


def scan_company(company: Company) -> dict[str, Any]:
    from fastapi.testclient import TestClient

    from authz.engine import Scanner
    from authz.oracles import findings

    app, _store = build_app(company)
    scope = scope_for(company)
    with TestClient(app, base_url="http://target.local", raise_server_exceptions=False) as client:
        result = Scanner(scope, client, doc=app.openapi()).run()
    result["scope"] = {k: scope.raw.get(k) for k in ("privileged_paths", "public_paths")}
    result["findings"] = findings(result)
    return result


def score(company: Company, result: dict[str, Any]) -> dict[str, Any]:
    fnds = result["findings"]
    pairs = sorted({(f["rule"], f["op"]) for f in fnds})
    fault_ops = {f.op: f for f in company.faults}
    detected, missed = [], []
    for fault in company.faults:
        hit = any(r in fault.primary and o == fault.op for r, o in pairs)
        (detected if hit else missed).append(fault.kind + " " + fault.op)
    tp, fp = [], []
    for rule, op in pairs:
        f = fault_ops.get(op)
        (tp if f and rule in f.rules else fp).append(f"{rule} {op}")
    decoy_ops = {d.op for d in company.decoys}
    decoy_flagged = [f"{r} {o}" for r, o in pairs if o in decoy_ops and o not in fault_ops and r in CORE_RULES]
    return {
        "seed": company.seed, "company": company.name, "resources": list(company.resources),
        "faults": [{"kind": f.kind, "op": f.op} for f in company.faults],
        "decoys": [{"kind": d.kind, "op": d.op} for d in company.decoys],
        "detected": detected, "missed": missed, "finding_pairs_tp": tp, "finding_pairs_fp": fp,
        "decoys_flagged": decoy_flagged,
        "findings": [{"rule": f["rule"], "op": f["op"], "actor": f["actor"], "severity": f["severity"],
                      "source": f.get("source", "core")} for f in fnds],
        "requests": result["stats"]["requests"], "seconds": result["stats"]["seconds"],
        "seed_failures": result["seed_failures"],
        "ext_errors": {k: v["error"][:200] for k, v in (result.get("extensions") or {}).items() if v.get("error")},
    }


def _rate(n: int, d: int) -> float | None:
    return round(n / d, 4) if d else None


def aggregate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    nf = sum(len(r["faults"]) for r in rows)
    det = sum(len(r["detected"]) for r in rows)
    tp = sum(len(r["finding_pairs_tp"]) for r in rows)
    fp_rows = [x for r in rows for x in r["finding_pairs_fp"]]
    fp_core = [x for x in fp_rows if x.split()[0] in CORE_RULES]
    per_kind: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in rows:
        for f in r["faults"]:
            per_kind[f["kind"]][1] += 1
        for d in r["detected"]:
            per_kind[d.split()[0]][0] += 1
    clean = [r for r in rows if not r["faults"]]
    return {
        "companies": len(rows), "faults_injected": nf, "faults_detected": det,
        "recall": _rate(det, nf),
        "distinct_rule_op_findings": tp + len(fp_rows), "true_positive_pairs": tp, "false_positive_pairs": len(fp_rows),
        "precision_all_rules": _rate(tp, tp + len(fp_rows)),
        "false_positive_pairs_core_R1_R5": len(fp_core), "precision_core_R1_R5": _rate(tp, tp + len(fp_core)),
        "false_positive_detail": Counter(fp_rows).most_common(),
        "recall_by_kind": {k: {"detected": v[0], "injected": v[1], "recall": _rate(v[0], v[1])} for k, v in sorted(per_kind.items())},
        "decoy_ops_total": sum(len(r["decoys"]) for r in rows),
        "decoy_ops_flagged": sum(len(r["decoys_flagged"]) for r in rows),
        "clean_companies": len(clean), "clean_companies_with_any_finding": sum(1 for r in clean if r["findings"]),
        "companies_with_seed_failures": sum(1 for r in rows if r["seed_failures"]),
        "companies_with_probe_errors": sum(1 for r in rows if r["ext_errors"]),
        "total_requests": sum(r["requests"] for r in rows), "total_scan_seconds": round(sum(r["seconds"] for r in rows), 1),
    }


def markdown(agg: dict[str, Any], rows: list[dict[str, Any]], meta: dict[str, Any]) -> str:
    L = [f"# Enterprise scale stress test (authz scanner on generated companies)", "", f"> **{LABEL}**", "",
         f"- seeds {meta['seeds'][0]}..{meta['seeds'][-1]} ({agg['companies']} companies), generator is deterministic",
         f"- scanner: `authz` as found on disk at run time; `authz/engine.py` sha256 `{meta['engine_sha256'][:16]}` "
         "(other agents were editing it concurrently, so this pins what was actually measured)",
         f"- run: {meta['generated_by']}", "",
         "## Headline", "",
         "| measure | value |", "|---|---|",
         f"| faults injected (ground truth by construction) | {agg['faults_injected']} |",
         f"| faults detected | {agg['faults_detected']} |",
         f"| **recall** | {agg['recall']} |",
         f"| distinct (rule, operation) findings | {agg['distinct_rule_op_findings']} |",
         f"| true-positive (rule, op) pairs | {agg['true_positive_pairs']} |",
         f"| false-positive (rule, op) pairs, all rules | {agg['false_positive_pairs']} |",
         f"| **precision**, all rules incl. extension probes R6+ | {agg['precision_all_rules']} |",
         f"| false-positive pairs among core rules R1-R5 | {agg['false_positive_pairs_core_R1_R5']} |",
         f"| precision, core rules R1-R5 only | {agg['precision_core_R1_R5']} |",
         f"| decoy (harmless look-alike) ops / flagged by R1-R5 | {agg['decoy_ops_total']} / {agg['decoy_ops_flagged']} |",
         f"| clean companies / with any finding | {agg['clean_companies']} / {agg['clean_companies_with_any_finding']} |",
         f"| companies with seed failures / probe errors | {agg['companies_with_seed_failures']} / {agg['companies_with_probe_errors']} |",
         f"| total requests / scan seconds | {agg['total_requests']} / {agg['total_scan_seconds']} |", "",
         "## Recall by injected fault kind", "", "| kind | detected | injected | recall |", "|---|---|---|---|"]
    for k, v in agg["recall_by_kind"].items():
        L.append(f"| {k} | {v['detected']} | {v['injected']} | {v['recall']} |")
    L += ["", "## False-positive (rule, op) pairs", ""]
    L += [f"- `{x}` x{n}" for x, n in agg["false_positive_detail"]] or ["- none"]
    L += ["", "## Per company", "", "| seed | company | faults | detected | missed | FP pairs | decoys flagged |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| {r['seed']} | {r['company']} | {len(r['faults'])} | {len(r['detected'])} | "
                 f"{'; '.join(r['missed']) or '-'} | {'; '.join(r['finding_pairs_fp']) or '-'} | {len(r['decoys_flagged'])} |")
    L += ["", "## Limits", "",
          "- Faults are drawn from seven kinds that the scanner's own rule set was designed around; recall measures agreement "
          "with those kinds, not coverage of real vulnerability classes.",
          "- The generator and scanner share an author and a mental model (canary-marker matrix); both could share blind spots.",
          "- Scope files give the scanner login credentials and privileged paths, as in an engagement; it never reads generator code.",
          "- Policy has only `own`/`none` scopes for employees, so a by-design cross-user share is never present.",
          "- One scan per company; the scanner itself is randomized only through marker hex, so run-to-run variance was not measured.", ""]
    return "\n".join(L)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--base-seed", type=int, default=BASE_SEED)
    ap.add_argument("--out", default=str(ROOT / "data" / "enterprise"))
    a = ap.parse_args(argv)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    seeds = list(range(a.base_seed, a.base_seed + a.n))
    rows = []
    for s in seeds:
        t0 = time.perf_counter()
        row = score(generate_company(s), scan_company(generate_company(s)))
        rows.append(row)
        print(f"seed {s} {row['company']}: faults={len(row['faults'])} detected={len(row['detected'])} "
              f"fp={len(row['finding_pairs_fp'])} {time.perf_counter() - t0:.1f}s", flush=True)
    agg = aggregate(rows)
    meta = {"seeds": seeds, "label": LABEL, "generated_by": f"python -m enterprise.study --n {a.n} --base-seed {a.base_seed}",
            "engine_sha256": hashlib.sha256((ROOT / "authz" / "engine.py").read_bytes()).hexdigest()}
    (out / "results.json").write_text(json.dumps({"label": LABEL, "meta": meta, "aggregate": agg, "companies": rows}, indent=1),
                                      encoding="utf-8")
    (out / "results.md").write_text(markdown(agg, rows, meta), encoding="utf-8")
    print(json.dumps({k: v for k, v in agg.items() if k != "false_positive_detail"}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
