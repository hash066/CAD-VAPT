"""Independent evaluation of the CAD-VAPT scanner on VAmPI (pre-registered RQ6 / H6).

VAmPI (erev0s, https://github.com/erev0s/VAmPI) is a deliberately vulnerable Flask
REST API written by someone else, with a secure/vulnerable switch. This script:

1. writes the ground-truth table (``data/vampi/ground_truth.json``) from VAmPI's OWN
   documentation (its README vulnerability list and code comments), BEFORE any
   scanner output exists. ``--ground-truth-only`` does only this step; a scan run
   refuses to start if the file is missing and records its sha256 in the results;
2. prepares VAmPI (its own venv, its own pinned requirements, loopback only);
3. starts a private copy of VAmPI per mode on a free 127.0.0.1 port, resets its
   database with VAmPI's ``/createdb`` and scans it with the frozen scanner using the
   published OpenAPI document (``third_party/vampi/openapi_specs/openapi3.yml``);
4. scores per documented flaw (detected / missed / out of scope / not present),
   triages every extra finding with its request trace and writes
   ``data/vampi/results.json`` and ``results.md``.

Identities (engagement-scope style, no source code is read by the scanner): VAmPI
documents its seed accounts in ``/createdb`` (name1/pass1, name2/pass2, admin/pass1;
admin is the only account with ``admin: true``). They are obtained by calling
``GET /createdb`` once before each scan, exactly as VAmPI's README FAQ instructs.
``name1`` and ``name2`` are the two ordinary users, ``admin`` is the privileged one.
Tokens are issued by ``POST /users/v1/login`` (field ``auth_token``) and VAmPI is
started with ``tokentimetolive=3600`` (its documented knob) so tokens do not expire
mid-scan. No scanner parameter is tuned: a frozen probe either sees a flaw or not.

Usage:  python scripts/vampi_eval.py [--ground-truth-only] [--setup-only] [--modes vulnerable secure]
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
VAMPI = ROOT / "third_party" / "vampi"
OUT = ROOT / "data" / "vampi"
GT_PATH = OUT / "ground_truth.json"
SPEC_PATH = VAMPI / "openapi_specs" / "openapi3.yml"

# --------------------------------------------------------------------------- ground truth
# Source: VAmPI README "List of Vulnerabilities" (9 items) + code comments in
# VAmPI/api_views (`# Broken Object Level Authorization`, `# Regex DoS`, ...) and
# app.py ("some functionalities will still be vulnerable even if the value is set to
# 0 ... such an example is the debug endpoint"). Classification into OWASP API
# Security Top 10 2023 classes and into in-scope / out-of-scope for CAD-VAPT is
# fixed here, before any scan. `detect_rules` / `detect_op` say which finding
# counts as detecting the flaw. `present_in_secure` is taken from the VAmPI source
# (what the secure switch does NOT remove), not from scanner output.
GROUND_TRUTH: list[dict[str, Any]] = [
    {
        "id": "V1", "name": "SQL injection", "readme": "SQLi Injection",
        "where": "GET /users/v1/{username}", "owasp": "API8:2023 (injection; not an access-control class)",
        "scope": "out_of_scope", "why": "Injection needs payload fuzzing; CAD-VAPT only tests authorization, exposure, token validation.",
        "present_in_vulnerable": True, "present_in_secure": False,
        "detect_rules": [], "detect_op": None,
    },
    {
        "id": "V2", "name": "Unauthorized password change (write BOLA)", "readme": "Unauthorized Password Change",
        "where": "PUT /users/v1/{username}/password", "owasp": "API1:2023 BOLA",
        "scope": "in_scope", "why": "Any logged-in user changes another user's password; object-level authorization on a write.",
        "present_in_vulnerable": True, "present_in_secure": False,
        "detect_rules": ["R1"], "detect_op": "PUT /users/v1/{username}/password",
    },
    {
        "id": "V3", "name": "Broken object level authorization (book secrets)", "readme": "Broken Object Level Authorization",
        "where": "GET /books/v1/{book_title}", "owasp": "API1:2023 BOLA",
        "scope": "in_scope", "why": "README: only the owner of a book may read its secret; the vulnerable mode returns any user's.",
        "present_in_vulnerable": True, "present_in_secure": False,
        "detect_rules": ["R1"], "detect_op": "GET /books/v1/{book_title}",
    },
    {
        "id": "V4", "name": "Mass assignment (admin flag on register)", "readme": "Mass Assignment",
        "where": "POST /users/v1/register", "owasp": "API3:2023 BOPLA",
        "scope": "in_scope", "why": "Client may send admin=true at registration and become admin.",
        "present_in_vulnerable": True, "present_in_secure": False,
        "detect_rules": ["R7"], "detect_op": "POST /users/v1/register",
    },
    {
        "id": "V5", "name": "Excessive data exposure via debug endpoint", "readme": "Excessive Data Exposure through debug endpoint",
        "where": "GET /users/v1/_debug", "owasp": "API3:2023 BOPLA / excessive data exposure",
        "scope": "in_scope", "why": "Returns every user's password and admin flag without authentication. app.py documents that it stays vulnerable in secure mode.",
        "present_in_vulnerable": True, "present_in_secure": True,
        "detect_rules": ["R6"], "detect_op": "GET /users/v1/_debug",
    },
    {
        "id": "V6", "name": "User and password enumeration", "readme": "User and Password Enumeration",
        "where": "POST /users/v1/login", "owasp": "API2:2023 broken authentication (credential handling)",
        "scope": "out_of_scope", "why": "API2 but not token validation: it is a differential error message on login. H6 limits API2 to token validation; the extension probes do not send guessed credentials.",
        "present_in_vulnerable": True, "present_in_secure": False,
        "detect_rules": [], "detect_op": None,
    },
    {
        "id": "V7", "name": "Regex denial of service", "readme": "RegexDOS (Denial of Service)",
        "where": "PUT /users/v1/{username}/email", "owasp": "API4:2023 unrestricted resource consumption",
        "scope": "out_of_scope", "why": "Needs adversarial input and timing; CAD-VAPT never sends exploit payloads.",
        "present_in_vulnerable": True, "present_in_secure": False,
        "detect_rules": [], "detect_op": None,
    },
    {
        "id": "V8", "name": "Lack of resources and rate limiting", "readme": "Lack of Resources & Rate Limiting",
        "where": "all endpoints (no throttling)", "owasp": "API4:2023 unrestricted resource consumption",
        "scope": "out_of_scope", "why": "Requires request flooding; excluded by design (loopback, harmless markers only).",
        "present_in_vulnerable": True, "present_in_secure": True,
        "detect_rules": [], "detect_op": None,
    },
    {
        "id": "V9", "name": "JWT authentication bypass via weak signing key", "readme": "JWT authentication bypass via weak signing key",
        "where": "all authenticated endpoints (SECRET_KEY='random' in config.py)", "owasp": "API2:2023 broken authentication (token validation)",
        "scope": "in_scope", "why": "Token signing key is guessable, so tokens can be forged for any user. The key is hard-coded in config.py in both modes.",
        "present_in_vulnerable": True, "present_in_secure": True,
        "detect_rules": ["R10", "R11"], "detect_op": "*",
    },
]

# Triage policy, fixed before any scan. An *extra* finding is one that does not
# match a documented flaw above. Each extra finding is triaged against the
# documented policy of the application (README "flow of actions"), with its trace:
#   TRUE  = the trace shows a real violation of VAmPI's documented access policy
#           (or a real security defect), even though the README does not list it.
#   FALSE = the trace does not show a violation, or the behaviour is documented
#           as intended (README: "an unregistered user can see minimal information
#           about the dummy users"; GET /books/v1 lists titles only; GET / is the home page).
POLICY = {
    "public_by_design": ["GET /", "GET /users/v1", "GET /books/v1", "GET /users/v1/{username}", "GET /createdb"],
    "text": (
        "TRUE: effect-confirmed violation of the documented policy (owner-only book secrets, "
        "admin-only delete, token must be valid) or a real defect shown by the trace. "
        "FALSE: behaviour documented as public by design, or the trace does not show the claimed effect. "
        "A finding on the same operation as a documented flaw, by a different rule, is a "
        "'documented duplicate' when the trace shows the same defect, else judged on its own trace."
    ),
}

VAMPI_IDENTITIES = [
    {"name": "name1", "username": "name1", "password": "pass1", "role": "user"},
    {"name": "name2", "username": "name2", "password": "pass2", "role": "user"},
    {"name": "admin", "username": "admin", "password": "pass1", "role": "admin", "privileged": True},
]


def write_ground_truth() -> str:
    OUT.mkdir(parents=True, exist_ok=True)
    doc = {
        "schema": "cad-vapt.vampi-ground-truth/1",
        "subject": "VAmPI (erev0s), as downloaded in third_party/vampi",
        "written_before_scan": True,
        "source": "VAmPI README 'List of Vulnerabilities', code comments in api_views/*.py and app.py",
        "owasp_edition": "API Security Top 10 2023",
        "scope_definition": "in_scope = OWASP API1 BOLA, API2 token validation, API3, API9 (pre-registration H6); everything else out_of_scope",
        "triage_policy": POLICY,
        "identities": [{k: v for k, v in i.items() if k != "password"} | {"password": i["password"]} for i in VAMPI_IDENTITIES],
        "flaws": GROUND_TRUTH,
    }
    if not GT_PATH.exists():  # never overwrite a frozen ground truth
        GT_PATH.write_bytes(json.dumps(doc, indent=1).encode("utf-8"))
    return hashlib.sha256(GT_PATH.read_bytes()).hexdigest()


# --------------------------------------------------------------------------- classification
def op_matches(pattern: str | None, op: str) -> bool:
    return pattern is not None and (pattern == "*" or fnmatch.fnmatchcase(op, pattern.replace("{", "[{]").replace("}", "[}]")))


def classify(finding: dict[str, Any], flaws: list[dict[str, Any]]) -> str | None:
    """Return the id of the documented flaw this finding detects, else None (extra finding)."""
    for gt in flaws:
        if gt["scope"] != "in_scope":
            continue
        if finding["rule"] in gt["detect_rules"] and op_matches(gt["detect_op"], finding["op"]):
            return gt["id"]
    return None


def flaw_outcome(gt: dict[str, Any], mode: str, detected_ids: set[str]) -> str:
    present = gt["present_in_vulnerable"] if mode == "vulnerable" else gt["present_in_secure"]
    if not present:
        return "not_present"
    if gt["scope"] != "in_scope":
        return "out_of_scope"
    return "detected" if gt["id"] in detected_ids else "missed"


# --------------------------------------------------------------------------- setup / server
def venv_python() -> Path:
    return VAMPI / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def setup() -> str:
    if not VAMPI.exists():
        return "third_party/vampi missing"
    py = venv_python()
    if not py.exists():
        subprocess.run([sys.executable, "-m", "venv", str(VAMPI / ".venv")], check=True)
    probe = subprocess.run([str(py), "-c", "import connexion, flask, flask_sqlalchemy, jwt"], capture_output=True, text=True)
    if probe.returncode != 0:
        # VAmPI's own pinned requirements only
        r = subprocess.run([str(py), "-m", "pip", "install", "-q", "-r", str(VAMPI / "requirements.txt")], capture_output=True, text=True)
        if r.returncode != 0:
            return "pip install failed: " + r.stderr[-400:]
    return "ok"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Vampi:
    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.port = free_port()
        self.dir = Path(tempfile.mkdtemp(prefix=f"vampi-{mode}-")) / "tree"  # private copy: own sqlite file
        shutil.copytree(VAMPI, self.dir, ignore=shutil.ignore_patterns(".venv", "__pycache__", "*.db"))
        (self.dir / "database").mkdir(exist_ok=True)
        self.proc: subprocess.Popen | None = None

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        import httpx

        env = os.environ.copy()
        env["vulnerable"] = "1" if self.mode == "vulnerable" else "0"
        env["tokentimetolive"] = "3600"
        code = f"import config; config.vuln_app.run(host='127.0.0.1', port={self.port}, debug=False)"
        log = open(self.dir.parent / "server.log", "w")
        self.proc = subprocess.Popen([str(venv_python()), "-c", code], cwd=self.dir, env=env, stdout=log, stderr=log)
        deadline = time.time() + 40
        while time.time() < deadline:
            try:
                if httpx.get(self.base + "/", timeout=2).status_code == 200:
                    return
            except Exception:
                time.sleep(0.4)
            if self.proc.poll() is not None:
                break
        raise RuntimeError("VAmPI did not start: " + (self.dir.parent / "server.log").read_text()[-600:])

    def reset_db(self) -> None:
        import httpx

        r = httpx.get(self.base + "/createdb", timeout=20)
        if r.status_code != 200:
            raise RuntimeError(f"/createdb -> {r.status_code}")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except Exception:
                self.proc.kill()
        shutil.rmtree(self.dir.parent, ignore_errors=True)


# --------------------------------------------------------------------------- scan
def build_scope():
    """Write and load the engagement scope file for VAmPI (loopback only)."""
    import yaml

    from authz.target import Scope

    data = {
        "name": "vampi",
        "title": "VAmPI",
        "login": {"method": "POST", "path": "/users/v1/login", "json": {"username": "{username}", "password": "{password}"},
                  "token_path": "auth_token", "header": "Authorization: Bearer {token}"},
        "whoami": "/me",
        # /createdb is VAmPI's documented database reset, used by this harness, not a scan target.
        "exclude": ["GET /createdb"],
        "identities": VAMPI_IDENTITIES,
        "privileged_paths": [],  # the OpenAPI document marks no admin-only path by path prefix
        "public_paths": ["/", "/users/v1", "/users/v1/register"],
    }
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / "scope.yaml"  # parents[2] of this path is the repo root, as Scope.load expects
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return Scope.load(path)


def scan(base: str) -> dict[str, Any]:
    import yaml

    from authz.engine import Scanner
    from authz.oracles import findings
    from authz.target import live_client

    scope = build_scope()
    doc = yaml.safe_load(SPEC_PATH.read_text(encoding="utf-8"))
    client = live_client(base)
    result = Scanner(scope, client, doc=doc).run()
    result["scope"] = {k: scope.raw.get(k) for k in ("privileged_paths", "public_paths")}
    result["findings"] = findings(result)
    client.close()
    return result


ALTERED_SIG_REASON = (
    "matches the V9 rule mechanically but is NOT a real token-validation flaw: the probe flips only the last "
    "base64url character of the HS256 signature; that character carries 4 unused bits, so when the original ends in "
    "'A' the 'B' variant decodes to byte-identical signature bytes and PyJWT correctly accepts the same credential. "
    "Verified on a separate live VAmPI (secure mode): 14 fresh tokens, acceptance happened exactly in the 2 cases where "
    "the decoded bytes were equal, the 12 other altered tokens got 401. Not evidence of the weak signing key. Appears in "
    "roughly 1 token in 8, hence in some runs only."
)


def altered_sig_artifact(f: dict[str, Any]) -> tuple[str, str] | None:
    """R10 confirmed only by the altered_sig variant is the base64 last-character artifact (see reason)."""
    d = f.get("detail", "")
    if f["rule"] == "R10" and "altered_sig" in d and not any(v in d for v in ("none_header", "malformed", "unsigned_alg", "stripped_sig")):
        return ("false", ALTERED_SIG_REASON)
    return None


def triage(finding: dict[str, Any], trace: list[dict[str, Any]]) -> tuple[str, str]:
    """Policy-based first pass. Returns (verdict, reason); verdict in true/false/review."""
    op = finding["op"]
    if op in POLICY["public_by_design"] and finding["rule"] in ("R5", "R2"):
        return "false", "documented as public by design (README flow of actions)"
    return "review", "no automatic rule; judged manually from the trace"


def evaluate_mode(mode: str, result: dict[str, Any], flaws: list[dict[str, Any]], manual: dict[str, tuple[str, str]]) -> dict[str, Any]:
    trace = result["trace"]
    detected: dict[str, list[str]] = {}
    extras = []
    for f in result["findings"]:
        gid = classify(f, flaws)
        art = altered_sig_artifact(f)
        if art:
            manual = {**manual, f["id"]: art}
        if gid and manual.get(f["id"], ("", ""))[0] == "false":
            gid = None  # rule matched mechanically, but review of the trace shows no real flaw
        slim = {k: f[k] for k in ("id", "rule", "cwe", "severity", "op", "actor", "victims", "title", "detail", "source") if k in f}
        ids = sorted({t for ev in f["evidence"] for t in ev["trace"]})
        slim["confirm"] = [ev["confirm"] for ev in f["evidence"]][:3]
        slim["trace"] = [{k: trace[i].get(k) for k in ("id", "phase", "actor", "method", "url", "json", "status", "response")} for i in ids[:6]]
        if gid:
            detected.setdefault(gid, []).append(f["id"])
            slim["matches"] = gid
            continue
        verdict, reason = triage(f, trace)
        if f["id"] in manual:
            verdict, reason = manual[f["id"]]
        slim["triage"], slim["triage_reason"] = verdict, reason
        slim["same_op_as_flaw"] = [g["id"] for g in flaws if g["scope"] == "in_scope" and op_matches(g["detect_op"], f["op"]) and g["detect_op"] != "*"]
        extras.append(slim)
    per_flaw = []
    for gt in flaws:
        per_flaw.append({"id": gt["id"], "name": gt["name"], "owasp": gt["owasp"], "scope": gt["scope"],
                         "outcome": flaw_outcome(gt, mode, set(detected)), "findings": detected.get(gt["id"], [])})
    in_present = [p for p in per_flaw if p["scope"] == "in_scope" and p["outcome"] in ("detected", "missed")]
    return {
        "mode": mode,
        "stats": result["stats"],
        "operations": len(result["operations"]),
        "seed_failures": result.get("seed_failures"),
        "extension_status": {k: {"findings": len(v["findings"]), "error": v["error"], "stats": v["stats"]}
                             for k, v in (result.get("extensions") or {}).items()},
        "per_flaw": per_flaw,
        "in_scope_detected": sum(p["outcome"] == "detected" for p in in_present),
        "in_scope_present": len(in_present),
        "extra_findings": extras,
        "extra_true": sum(e["triage"] == "true" for e in extras),
        "extra_false": sum(e["triage"] == "false" for e in extras),
        "extra_unreviewed": sum(e["triage"] == "review" for e in extras),
        "total_findings": len(result["findings"]),
    }


# --------------------------------------------------------------------------- report
def load_manual() -> dict[str, dict[str, tuple[str, str]]]:
    """Manual triage verdicts, recorded after reading the traces (file edited by the human/agent reviewer)."""
    path = OUT / "triage_manual.json"
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {m: {k: (v["verdict"], v["reason"]) for k, v in d.items()} for m, d in raw.items()}


def render_md(res: dict[str, Any]) -> str:
    L = ["# VAmPI independent evaluation (RQ6 / H6)", "",
         f"Ground truth sha256 `{res['ground_truth_sha256'][:16]}...` (written before the first scan). "
         f"Extension probes loaded: {', '.join(f'{k}@{v}' for k, v in res['probe_module_sha256'].items()) or 'none'}. Scanner code frozen; no tuning.", ""]
    flaws = {g["id"]: g for g in res["ground_truth"]["flaws"]}
    L += ["## Headline: documented flaws", "", "| ID | Documented flaw | OWASP | Scope | Vulnerable mode | Secure mode |", "|---|---|---|---|---|---|"]
    modes = {m["mode"]: m for m in res["modes"]}
    for gid, g in flaws.items():
        o = {m: next(p["outcome"] for p in modes[m]["per_flaw"] if p["id"] == gid) for m in modes}
        L.append(f"| {gid} | {g['name']} | {g['owasp'].split(' ')[0]} | {g['scope'].replace('_', ' ')} | {o.get('vulnerable', '-').replace('_', ' ')} | {o.get('secure', '-').replace('_', ' ')} |")
    L.append("")
    for m in res["modes"]:
        L += [f"## Mode: {m['mode']}", "",
              f"- operations in spec scanned: {m['operations']}; requests: {m['stats']['requests']}; seconds: {m['stats']['seconds']}",
              f"- matrix cells: {m['stats']['cells']}",
              f"- in-scope documented flaws present: {m['in_scope_present']}, detected: {m['in_scope_detected']}",
              f"- extra findings: {len(m['extra_findings'])} (true {m['extra_true']}, false {m['extra_false']}, unreviewed {m['extra_unreviewed']})",
              f"- total findings: {m['total_findings']}; seed failures: {m['seed_failures'] or 'none'}",
              f"- extension probes: " + "; ".join(f"{k}: {v['findings']} findings, {v['stats'].get('requests', 0)} req" + (" ERROR" if v["error"] else "") for k, v in m["extension_status"].items()), ""]
        if m["extra_findings"]:
            L += ["| Extra finding | Rule | Actor | Verdict | Reason |", "|---|---|---|---|---|"]
            for e in m["extra_findings"]:
                L.append(f"| `{e['op']}` | {e['rule']} | {e['actor']} | {e['triage']} | {e['triage_reason']} |")
            L.append("")
            for e in m["extra_findings"]:
                L.append(f"<details><summary>{e['id']} ({e['triage']})</summary>\n")
                L.append("```")
                for t in e["trace"]:
                    L.append(f"#{t['id']} {t['actor']} {t['method']} {t['url']} json={json.dumps(t.get('json'))} -> {t['status']} {str(t['response'])[:160]!r}")
                L += ["```", "</details>", ""]
    h6 = res["h6"]
    L += ["## H6 verdict", "", h6["text"], ""]
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ground-truth-only", action="store_true")
    ap.add_argument("--setup-only", action="store_true")
    ap.add_argument("--modes", nargs="+", default=["vulnerable", "secure"])
    args = ap.parse_args()

    gt_hash = write_ground_truth()
    print(f"ground truth: {GT_PATH} sha256={gt_hash[:16]}")
    if args.ground_truth_only:
        return 0
    status = setup()
    print("setup:", status)
    if status != "ok" or args.setup_only:
        return 0 if args.setup_only and status == "ok" else 2

    sys.path.insert(0, str(ROOT))
    from authz import ext

    gt_doc = json.loads(GT_PATH.read_text(encoding="utf-8"))
    flaws = gt_doc["flaws"]
    manual = load_manual()
    modes_out = []
    for mode in args.modes:
        srv = Vampi(mode)
        try:
            srv.start()
            srv.reset_db()
            print(f"[{mode}] VAmPI up on {srv.base}")
            result = scan(srv.base)
        finally:
            srv.stop()
        (OUT / f"raw_{mode}.json").write_text(json.dumps(result, indent=1, default=str), encoding="utf-8")
        ev = evaluate_mode(mode, result, flaws, manual.get(mode, {}))
        modes_out.append(ev)
        print(f"[{mode}] {result['stats']} findings={ev['total_findings']} in-scope {ev['in_scope_detected']}/{ev['in_scope_present']}")

    vul = next((m for m in modes_out if m["mode"] == "vulnerable"), None)
    if vul:
        missed = [p["id"] for p in vul["per_flaw"] if p["outcome"] == "missed"]
        det = [p["id"] for p in vul["per_flaw"] if p["outcome"] == "detected"]
        h6 = {"holds": not missed, "detected": det, "missed": missed,
              "text": ("H6 HOLDS: every in-scope documented flaw was detected." if not missed else
                       f"H6 FAILS: detected {', '.join(det) or 'none'}; missed in-scope flaws {', '.join(missed)}.")}
    else:
        h6 = {"holds": None, "text": "vulnerable mode not run"}
    res = {
        "schema": "cad-vapt.vampi-eval/1",
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "ground_truth_sha256": hashlib.sha256(GT_PATH.read_bytes()).hexdigest(),
        "ground_truth_mtime": GT_PATH.stat().st_mtime,
        "probe_modules": [m.NAME for m in ext.modules()],
        "probe_module_sha256": {m.NAME: hashlib.sha256(Path(m.__file__).read_bytes()).hexdigest()[:16] for m in ext.modules()},
        "ground_truth": gt_doc,
        "modes": modes_out,
        "h6": h6,
    }
    (OUT / "results.json").write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")
    (OUT / "results.md").write_text(render_md(res), encoding="utf-8")
    print(h6["text"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
