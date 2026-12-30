"""EvoMaster black-box baseline for the access-control study (RQ7 / H7).

    .venv/Scripts/python.exe scripts/evomaster_baseline.py --budget 60            # all versions
    .venv/Scripts/python.exe scripts/evomaster_baseline.py --apps a1 --limit 3    # smoke run
    .venv/Scripts/python.exe scripts/evomaster_baseline.py --report-only          # re-score cached runs

Protocol (frozen before the run, see docs/PREREG_EXTENSIONS.md RQ7):

* Versions: v0 of a1..a4 plus every ``mutant`` row of the existing study
  (``data/authz/study/rows``): the same injected-fault versions CAD-VAPT was
  scored on, with the same ground truth (``authz.analyze``).
* Each version is served on 127.0.0.1 (``scripts/evomaster_serve.py``, fresh DB,
  the scanner's accounts). Tokens for every non-anonymous identity of the scope
  file are obtained with the scanner's own login and handed to EvoMaster as
  fixed-header auth configurations, so EvoMaster has the same identities.
* EvoMaster 6.2.0, black-box REST, ``--maxTime <budget>s`` of search for every
  version, fixed seed, security phase on (its access-control oracles), SSRF /
  SQLi / XSS probes off (not access control; SSRF probes would need the network).
* A fault counts as an *access-control* fault when its category code is one of
  304-308 (see ACCESS_CODES). Anything else (HTTP/schema oracles, 500s) is kept in
  the raw record but never counted as a detection.
* Only ``report.json`` of each run is kept (generated test files are deleted).

Nothing leaves the machine: the target, the tokens and EvoMaster all use
127.0.0.1 and the search never reads a remote schema.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

JAR = ROOT / "third_party" / "evomaster" / "evomaster.jar"
OUT = ROOT / "data" / "evomaster"
RUNS = OUT / "runs"
PORT = 8701  # inside the 8701-8704 range evomaster_serve.py allows
SEED = 20260101

# EvoMaster 6.2.0 fault codes (com.webfuzzing.commons.faults.DefinedFaultCategory).
FAULT_NAMES = {
    100: "HTTP_STATUS_500", 109: "no-401-if-no-www-authenticate", 200: "SCHEMA_INVALID_RESPONSE",
    203: "no-403-if-no-401", 206: "SCHEMA_VALIDATION_BYPASS", 300: "SQLI", 301: "XSS", 302: "SSRF",
    303: "MASS_ASSIGNMENT", 304: "EXISTENCE_LEAKAGE", 305: "NOT_RECOGNIZED_AUTHENTICATED",
    306: "WRONG_AUTHORIZATION", 307: "IGNORE_ANONYMOUS", 308: "ANONYMOUS_MODIFICATIONS",
    309: "LEAKED_STACK_TRACE", 310: "HIDDEN_ACCESSIBLE_ENDPOINT",
}
# Access-control oracles. STRICT: the API let someone do what it should not (BOLA/BFLA
# heuristic, anonymous access that authenticated users are denied, anonymous writes).
# BROAD adds the two information-leak oracles (existence leakage, 401-for-valid-user).
STRICT_CODES = frozenset({306, 307, 308})
ACCESS_CODES = frozenset({304, 305, 306, 307, 308})


# --------------------------------------------------------------------------- parsing / mapping
def parse_report(report: dict[str, Any]) -> dict[str, Any]:
    """EvoMaster report.json -> compact record: faults per operation and request count."""
    faults: dict[str, set[int]] = {}
    for f in (report.get("faults") or {}).get("foundFaults", []):
        op = normalize_op(f.get("operationId", ""))
        for cat in f.get("faultCategories", []):
            faults.setdefault(op, set()).add(int(cat["code"]))
    rest = (report.get("problemDetails") or {}).get("rest") or {}
    return {
        "faults": {op: sorted(codes) for op, codes in sorted(faults.items())},
        "requests": rest.get("evaluatedHttpCalls"),
        "em_seconds": report.get("executionTimeInSeconds"),
        "tests": report.get("totalTests"),
    }


def normalize_op(operation_id: str) -> str:
    """'GET:/notes/{note_id}' -> 'GET /notes/{note_id}' (the scanner's operation key)."""
    method, _, path = operation_id.partition(":")
    return f"{method.upper()} {path}" if path else operation_id


def flagged(faults: dict[str, list[int]], codes: frozenset[int] | set[int]) -> dict[str, list[int]]:
    out = {op: sorted(set(c) & set(codes)) for op, c in faults.items()}
    return {op: c for op, c in out.items() if c}


def score_version(faults: dict[str, list[int]], truth_ops: set[str], v0_faults: dict[str, list[int]] | None) -> dict[str, Any]:
    """Detection views for one version (see module docstring)."""
    strict = flagged(faults, STRICT_CODES)
    broad = flagged(faults, ACCESS_CODES)
    base = {(op, c) for op, cs in flagged(v0_faults or {}, STRICT_CODES).items() for c in cs}
    diff = {op: [c for c in cs if (op, c) not in base] for op, cs in strict.items()}
    diff = {op: cs for op, cs in diff.items() if cs}
    return {
        "strict": bool(strict), "broad": bool(broad), "diff_strict": bool(diff),
        "strict_on_truth_op": bool(set(strict) & truth_ops), "diff_on_truth_op": bool(set(diff) & truth_ops),
        "strict_ops": sorted(strict), "diff_ops": sorted(diff),
    }


# --------------------------------------------------------------------------- corpus (ground truth)
def build_corpus(apps: list[str] | None = None) -> list[dict[str, Any]]:
    """v0 per app + every ok mutant row of the study, with ground truth and CAD-VAPT's result."""
    from authz import analyze

    rows = [r for r in analyze.load() if r.get("status") == "ok"]
    benign = analyze._benign_ops()
    v0 = {r["app"]: r for r in rows if r["set"] == "v0"}
    corpus: list[dict[str, Any]] = []
    for r in rows:
        if r["set"] not in ("v0", "mutant") or (apps and r["app"] not in apps):
            continue
        subset = analyze._subset(r, benign)
        truth = analyze.truth_pairs(r, v0.get(r["app"]), benign)
        vulnerable = (r.get("operator") not in benign) if r["set"] == "mutant" else False
        version = "v0" if r["set"] == "v0" else r["mutant"]
        corpus.append({
            "id": f"{r['app']}-{'v0' if r['set'] == 'v0' else re.sub(r'[^A-Za-z0-9]+', '_', version)}",
            "app": r["app"], "version": version, "subset": subset, "operator": r.get("operator"),
            "vulnerable": vulnerable, "truth_ops": sorted({p.rsplit("|", 1)[0] for p in truth}),
            "cadvapt_detected": bool(r.get("cadvapt")), "cadvapt_seconds": r.get("scan_seconds"),
            "cadvapt_requests": r.get("requests"),
        })
    order = {"v0": 0}
    corpus.sort(key=lambda c: (c["app"], order.get(c["subset"], 1), c["id"]))
    return corpus


# --------------------------------------------------------------------------- running EvoMaster
def _yaml_auth(tokens: dict[str, tuple[str, str]]) -> str:
    out = ["auth:"]
    for name, (header, value) in tokens.items():
        out += [f"  - name: {name}", "    fixedHeaders:", f"      - name: {header}", f"        value: \"{value}\""]
    return "\n".join(out) + "\n"


def _tokens(app: str, port: int) -> dict[str, tuple[str, str]]:
    from authz.target import Scope, auth_headers, live_client, login

    scope = Scope.load(ROOT / "configs" / "targets" / f"{app}.yaml")
    client = live_client(f"http://127.0.0.1:{port}")
    toks: dict[str, tuple[str, str]] = {}
    try:
        for ident in scope.identities:
            if ident.anonymous:
                continue
            login(client, scope, ident)
            (name, value), = auth_headers(scope, ident).items()
            toks[ident.name] = (name, value)
    finally:
        client.close()
    return toks


def _wait_up(port: int, proc: subprocess.Popen, timeout: float = 60.0) -> None:
    import httpx

    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early (code {proc.returncode})")
        try:
            if httpx.get(f"http://127.0.0.1:{port}/openapi.json", timeout=2).status_code == 200:
                return
        except httpx.HTTPError:
            time.sleep(0.4)
    raise RuntimeError("server did not come up")


def run_version(entry: dict[str, Any], budget: int, force: bool = False) -> dict[str, Any]:
    run_dir = RUNS / entry["id"]
    summary_path = run_dir / "summary.json"
    if summary_path.exists() and not force:
        cached = json.loads(summary_path.read_text(encoding="utf-8"))
        if cached.get("budget_seconds") == budget and not cached.get("error"):
            return cached
    shutil.rmtree(run_dir, ignore_errors=True)
    run_dir.mkdir(parents=True)
    log = (run_dir / "serve.log").open("w")
    tmp = OUT / "tmp"  # keep scratch DBs/copies off the system drive
    tmp.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "TEMP": str(tmp), "TMP": str(tmp), "TMPDIR": str(tmp)}
    server = subprocess.Popen(
        [sys.executable, str(ROOT / "scripts" / "evomaster_serve.py"), "--app", entry["app"],
         "--version", entry["version"], "--port", str(PORT)], stdout=log, stderr=subprocess.STDOUT, cwd=ROOT, env=env)
    rec: dict[str, Any] = {"id": entry["id"], "budget_seconds": budget, "seed": SEED}
    try:
        _wait_up(PORT, server)
        (run_dir / "em.yaml").write_text(_yaml_auth(_tokens(entry["app"], PORT)), encoding="utf-8")
        cmd = ["java", "-jar", str(JAR), "--blackBox", "true", "--problemType", "REST",
               "--base", f"http://127.0.0.1:{PORT}", "--bbSwaggerUrl", f"http://127.0.0.1:{PORT}/openapi.json",
               "--maxTime", f"{budget}s", "--seed", str(SEED), "--outputFolder", str(run_dir / "out"),
               "--outputFormat", "PYTHON_UNITTEST", "--configPath", str(run_dir / "em.yaml"),
               "--security", "true", "--ssrf", "false", "--sqli", "false", "--xss", "false",
               "--showProgress", "false", "--writeStatistics", "false", "--enableBasicAssertions", "false"]
        t0 = time.time()
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=budget * 3 + 120, cwd=run_dir, env=env)
        rec["em_wall_seconds"] = round(time.time() - t0, 1)
        (run_dir / "em.log").write_text((proc.stdout + proc.stderr)[-6000:], encoding="utf-8")
        report_file = run_dir / "out" / "report.json"
        if proc.returncode != 0 or not report_file.exists():
            raise RuntimeError(f"EvoMaster failed (code {proc.returncode}): {(proc.stdout + proc.stderr)[-600:]}")
        report = json.loads(report_file.read_text(encoding="utf-8"))
        rec.update(parse_report(report))
        shutil.copy(report_file, run_dir / "report.json")
    except Exception as exc:  # noqa: BLE001 - recorded, never invented
        rec["error"] = f"{type(exc).__name__}: {exc}"[:800]
    finally:
        server.terminate()
        try:
            server.wait(10)
        except subprocess.TimeoutExpired:
            server.kill()
        log.close()
        shutil.rmtree(run_dir / "out", ignore_errors=True)
        shutil.rmtree(tmp, ignore_errors=True)
    summary_path.write_text(json.dumps(rec, indent=1), encoding="utf-8")
    return rec


# --------------------------------------------------------------------------- aggregation
SUBSET_LABEL = {"v0": "v0 (clean)", "mutant_vulnerable": "Authorization mutants (vulnerable)",
                "mutant_benign": "Benign controls (clean)", "mutant_ext": "Extension-probe mutants (vulnerable)",
                "mutant_ext_benign": "Extension benign controls (clean)"}


def assemble(corpus: list[dict[str, Any]], runs: dict[str, dict[str, Any]], budget: int) -> dict[str, Any]:
    v0_faults = {c["app"]: runs[c["id"]].get("faults", {}) for c in corpus if c["subset"] == "v0" and c["id"] in runs}
    versions, groups = [], {}
    for c in corpus:
        r = runs.get(c["id"])
        if r is None:
            continue
        row = {**c, "em_error": r.get("error"), "em_requests": r.get("requests"), "em_wall_seconds": r.get("em_wall_seconds"),
               "em_faults": r.get("faults", {})}
        if not r.get("error"):
            row["em"] = score_version(r.get("faults", {}), set(c["truth_ops"]), v0_faults.get(c["app"]))
        versions.append(row)
    for row in versions:
        if row["em_error"]:
            continue
        g = groups.setdefault(row["subset"], {"n": 0, "cad_detected": 0, "strict": 0, "broad": 0, "diff_strict": 0,
                                              "strict_on_truth_op": 0, "diff_on_truth_op": 0, "em_secs": [], "cad_secs": [],
                                              "em_req": [], "cad_req": [], "vulnerable": row["vulnerable"]})
        g["n"] += 1
        g["cad_detected"] += row["cadvapt_detected"]
        for k in ("strict", "broad", "diff_strict", "strict_on_truth_op", "diff_on_truth_op"):
            g[k] += row["em"][k]
        for key, val in (("em_secs", row["em_wall_seconds"]), ("cad_secs", row["cadvapt_seconds"]),
                         ("em_req", row["em_requests"]), ("cad_req", row["cadvapt_requests"])):
            if val is not None:
                g[key].append(val)
    for g in groups.values():
        for k in ("em_secs", "cad_secs", "em_req", "cad_req"):
            g[k] = round(statistics.mean(g[k]), 1) if g[k] else None
    return {"budget_seconds": budget, "evomaster_version": "6.2.0", "seed": SEED, "access_codes": sorted(ACCESS_CODES),
            "strict_codes": sorted(STRICT_CODES), "groups": groups, "versions": versions,
            "errors": [v["id"] for v in versions if v["em_error"]]}


def render_md(res: dict[str, Any]) -> str:
    g = res["groups"]
    vuln = [k for k, v in g.items() if v["vulnerable"]]
    clean = [k for k, v in g.items() if not v["vulnerable"]]
    n_v = sum(g[k]["n"] for k in vuln)
    def tot(keys, f):
        return sum(g[k][f] for k in keys)
    L = [f"# EvoMaster {res['evomaster_version']} (black-box, security oracles) vs CAD-VAPT, equal budget",
         "", f"EvoMaster search budget: **{res['budget_seconds']} s per version** (`--maxTime`), seed {res['seed']}, same "
         "identities/tokens as the scanner, loopback only. CAD-VAPT numbers are its own recorded wall time per version "
         "(`scan_seconds` in `data/authz/study/rows`). EvoMaster wall time includes its minimisation, security phase and test writing.",
         "", "Access-control fault codes: strict = " + ", ".join(f"{c} {FAULT_NAMES[c]}" for c in res["strict_codes"]) +
         "; broad adds 304 EXISTENCE_LEAKAGE and 305 NOT_RECOGNIZED_AUTHENTICATED. `diff` = strict faults not already present "
         "in EvoMaster's own v0 run of the same app (0 by definition on v0). `on-op` = reported on an operation named in the ground truth.", "",
         "## Headline", "", "| Version class | n | CAD-VAPT detected / flagged | EM strict | EM broad | EM diff-vs-v0 | EM strict on truth op |",
         "|---|---|---|---|---|---|---|"]
    for k in [k for k in SUBSET_LABEL if k in g]:
        x = g[k]
        L.append(f"| {SUBSET_LABEL[k]} | {x['n']} | {x['cad_detected']} | {x['strict']} | {x['broad']} | {x['diff_strict']} | {x['strict_on_truth_op']} |")
    L += ["", f"Vulnerable versions: {n_v}; CAD-VAPT detected {tot(vuln, 'cad_detected')}, EvoMaster strict {tot(vuln, 'strict')}, "
          f"broad {tot(vuln, 'broad')}, diff-vs-v0 {tot(vuln, 'diff_strict')}.",
          f"False alarms on clean versions (v0 + benign controls, n={sum(g[k]['n'] for k in clean)}): CAD-VAPT "
          f"{tot(clean, 'cad_detected')}, EvoMaster strict {tot(clean, 'strict')}, broad {tot(clean, 'broad')}, diff {tot(clean, 'diff_strict')}.",
          "", "## Cost (mean per version)", "", "| Class | EM wall s | CAD-VAPT scan s | EM requests | CAD-VAPT requests |", "|---|---|---|---|---|"]
    for k in [k for k in SUBSET_LABEL if k in g]:
        x = g[k]
        L.append(f"| {SUBSET_LABEL[k]} | {x['em_secs']} | {x['cad_secs']} | {x['em_req']} | {x['cad_req']} |")
    L += ["", "## v0 false alarms (EvoMaster)", ""]
    for v in res["versions"]:
        if v["subset"] == "v0" and not v["em_error"]:
            f = {op: [FAULT_NAMES.get(c, c) for c in cs if c in ACCESS_CODES] for op, cs in v["em_faults"].items()}
            f = {op: cs for op, cs in f.items() if cs}
            L.append(f"- {v['id']}: " + (json.dumps(f) if f else "none"))
    if res["errors"]:
        L += ["", "## Runs that failed (excluded from every count)", ""] + [f"- {i}" for i in res["errors"]]
    L += ["", "Detection is version-level, as in the CAD-VAPT study. One seed per version; no variance estimate.", ""]
    return "\n".join(L)


# --------------------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--budget", type=int, default=60, help="EvoMaster search seconds per version (default 60)")
    ap.add_argument("--apps", nargs="*", help="restrict to these apps (a1..a4)")
    ap.add_argument("--limit", type=int, help="only the first N versions (smoke test)")
    ap.add_argument("--force", action="store_true", help="re-run versions that have a cached summary")
    ap.add_argument("--report-only", action="store_true", help="re-score cached runs without running EvoMaster")
    args = ap.parse_args(argv)
    if not args.report_only and not JAR.exists():
        raise SystemExit(f"{JAR} not found")
    corpus = build_corpus(args.apps)
    if args.limit:
        corpus = corpus[: args.limit]
    runs: dict[str, dict[str, Any]] = {}
    for i, entry in enumerate(corpus, 1):
        if args.report_only:
            p = RUNS / entry["id"] / "summary.json"
            if p.exists():
                runs[entry["id"]] = json.loads(p.read_text(encoding="utf-8"))
            continue
        print(f"[{i}/{len(corpus)}] {entry['id']} ({entry['subset']})", flush=True)
        runs[entry["id"]] = run_version(entry, args.budget, args.force)
        print("   ", {k: runs[entry["id"]].get(k) for k in ("em_wall_seconds", "requests", "error")}, flush=True)
    res = assemble(corpus, runs, args.budget)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "results.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    (OUT / "results.md").write_text(render_md(res), encoding="utf-8")
    print(render_md(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
