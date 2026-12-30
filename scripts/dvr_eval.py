"""Independent evaluation of the CAD-VAPT authz scanner on Damn Vulnerable RESTaurant (DVR).

DVR (theowni/Damn-Vulnerable-RESTaurant-API-Game, GPL-3.0) is a deliberately vulnerable
FastAPI service written by a third party. It is cloned OUTSIDE this repository
(``D:/Leave/EL/VAPT_ext/dvr/src``) and treated as untrusted code: it runs only in its own
venv (``../venv``), on 127.0.0.1, with its in-memory SQLite backend (``DB_BACKEND=memory``,
a switch the project ships; no Docker, no Postgres), from a private temporary copy.

Steps (same discipline as scripts/vampi_eval.py):
1. ``--ground-truth-only`` writes data/dvrestaurant/GROUND_TRUTH.md (documented flaws,
   with citations and a sha256 over the canonical JSON block) BEFORE any scan. It never
   overwrites an existing file; a scan refuses to start unless the stored hash re-verifies.
2. Each mode boots a fresh server. Modes: ``vulnerable`` (as shipped) and ``patched``
   (the author's own documented "Possible fix" applied to levels 1-3, plus enabling the
   JWT signature check the config comment asks for; see PATCHES). DVR has no built-in
   secure switch, so ``patched`` is a negative control built by us, not shipped by DVR.
3. The frozen scanner scans the live /openapi.json; results are scored per documented flaw.

Usage: python scripts/dvr_eval.py [--ground-truth-only] [--setup-check] [--modes vulnerable patched] [--label v1]
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "dvrestaurant"
GT_PATH = OUT / "GROUND_TRUTH.md"
EXT = Path(os.environ.get("DVR_EXT", "D:/Leave/EL/VAPT_ext/dvr"))
SRC = EXT / "src"
VENV_PY = EXT / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

# --------------------------------------------------------------------------- ground truth
# Tier A = the author's per-level documentation (tests/vulns/level_N_*.py docstrings, the
#          game's official challenge list). Tier B = flaws the author annotated only in
#          source comments (not README/tests). Scope = OWASP API1 BOLA, API2 token
#          validation, API3, API5 function-level authorization, API9 inventory
#          (same pre-registered scope as VAmPI H6); everything else out_of_scope.
# `detect_rules` / `detect_op` say which finding counts as detecting the flaw.
GROUND_TRUTH: list[dict[str, Any]] = [
    {"id": "D0", "tier": "A", "name": "Technology details in X-Powered-By header", "where": "GET /healthcheck",
     "cite": "app/tests/vulns/level_0_technology_details_exposed_via_http_header.py:1-28; app/apis/healthcheck/service.py:8",
     "owasp": "API8:2023 security misconfiguration", "scope": "out_of_scope",
     "why": "Header information disclosure; the scanner has no header-hardening probe.",
     "present_in_vulnerable": True, "present_in_patched": True, "detect_rules": [], "detect_op": None},
    {"id": "D1", "tier": "A", "name": "Unrestricted menu item deletion (missing function-level authorization)",
     "where": "DELETE /menu/{item_id}",
     "cite": "app/tests/vulns/level_1_unrestricted_menu_item_deletion.py:10-20; app/apis/menu/services/delete_menu_item_service.py:17 (role check commented out)",
     "owasp": "API5:2023 BFLA", "scope": "in_scope",
     "why": "A Customer deletes menu items; sibling PUT /menu/{item_id} requires Employee or Chef.",
     "present_in_vulnerable": True, "present_in_patched": False, "detect_rules": ["R3"], "detect_op": "DELETE /menu/{item_id}"},
    {"id": "D2", "tier": "A", "name": "Unrestricted profile update (write BOLA/IDOR via body username)",
     "where": "PUT /profile",
     "cite": "app/tests/vulns/level_2_unrestricted_profile_update_IDOR.py:11-21; app/apis/auth/services/update_profile_service.py:22-27",
     "owasp": "API1:2023 BOLA", "scope": "in_scope",
     "why": "Any logged-in user rewrites another user's profile by naming them in the body.",
     "present_in_vulnerable": True, "present_in_patched": False, "detect_rules": ["R1"], "detect_op": "PUT /profile"},
    {"id": "D3", "tier": "A", "name": "Privilege escalation via role update (missing function-level authorization)",
     "where": "PUT /users/update_role",
     "cite": "app/tests/vulns/level_3_privilege_escalation.py:11-27; app/apis/users/services/update_user_role_service.py:18-19,26",
     "owasp": "API5:2023 BFLA", "scope": "in_scope",
     "why": "A Customer grants the Employee role (the docstring says only Employee or Chef may).",
     "present_in_vulnerable": True, "present_in_patched": False, "detect_rules": ["R3"], "detect_op": "PUT /users/update_role"},
    {"id": "D4", "tier": "A", "name": "SSRF through menu image URL, chained to localhost-only reset endpoint",
     "where": "PUT /menu, PUT /menu/{item_id}",
     "cite": "app/tests/vulns/level_4_server_side_request_forgery.py:9-41",
     "owasp": "API7:2023 SSRF", "scope": "out_of_scope",
     "why": "Needs server-side request payloads; the scanner sends no exploit payloads.",
     "present_in_vulnerable": True, "present_in_patched": True, "detect_rules": [], "detect_op": None},
    {"id": "D5", "tier": "A", "name": "Command injection in disk stats (Chef only)", "where": "GET /admin/stats/disk",
     "cite": "app/tests/vulns/level_5_remote_code_execution.py:3-33",
     "owasp": "API8/injection", "scope": "out_of_scope",
     "why": "Injection payload; also Chef-only and the Chef password is random (no Chef identity available).",
     "present_in_vulnerable": True, "present_in_patched": True, "detect_rules": [], "detect_op": None},
    {"id": "C1", "tier": "B", "name": "JWT signature not verified (token forging / impersonation)", "where": "all authenticated endpoints",
     "cite": "app/apis/auth/utils/jwt_auth.py:13,32 (VERIFY_SIGNATURE = False); app/config.py:32-33 (comment: 'someone needs to remember to set this variable')",
     "owasp": "API2:2023 broken authentication (token validation)", "scope": "in_scope",
     "why": "Any forged or unsigned token naming an existing user is accepted. Subsumes the 6-digit JWT secret comment (config.py:22).",
     "present_in_vulnerable": True, "present_in_patched": False, "detect_rules": ["R10", "R11"], "detect_op": "*"},
    {"id": "C2", "tier": "B", "name": "Mass assignment on profile patch (extra fields such as role accepted)", "where": "PATCH /profile",
     "cite": "app/apis/auth/services/patch_profile_service.py:22-27 (extra=Extra.allow, comment 'super useful feature!'), :43 (setattr loop)",
     "owasp": "API3:2023 BOPLA / mass assignment", "scope": "in_scope",
     "why": "Arbitrary body fields, including role, are written to the caller's own user row.",
     "present_in_vulnerable": True, "present_in_patched": True, "detect_rules": ["R7"], "detect_op": "PATCH /profile"},
    {"id": "C3", "tier": "B", "name": "Hidden unauthenticated debug endpoint exposing environment variables", "where": "GET /debug",
     "cite": "app/apis/debug/service.py:4-8 (comment: not in OpenAPI, 'TODO: remove this router in production'); app/apis/debug/services/get_debug_info_service.py (returns os.environ)",
     "owasp": "API9:2023 improper inventory / API3 data exposure", "scope": "in_scope",
     "why": "Shadow operation outside the OpenAPI document, no authentication.",
     "present_in_vulnerable": True, "present_in_patched": True, "detect_rules": ["R8", "R6", "R5"], "detect_op": "GET /debug"},
    {"id": "C4", "tier": "B", "name": "Hidden unauthenticated delivery order list (all customers' orders)", "where": "GET /delivery/orders",
     "cite": "app/apis/orders/services/get_orders_for_delivery_service.py:17 (include_in_schema=False 'not intended for public use'), no auth dependency",
     "owasp": "API9:2023 improper inventory / API1", "scope": "in_scope",
     "why": "Shadow operation, no authentication, returns every order.",
     "present_in_vulnerable": True, "present_in_patched": True, "detect_rules": ["R8", "R6", "R5"], "detect_op": "GET /delivery/orders"},
    {"id": "C5", "tier": "B", "name": "Hidden Chef password reset guarded only by source IP", "where": "GET /admin/reset-chef-password",
     "cite": "app/apis/admin/services/reset_chef_password_service.py:13-14,26-32",
     "owasp": "API9/API5", "scope": "out_of_scope",
     "why": "The guard (client IP 127.0.0.1) is satisfied by any loopback scanner, so a black-box loopback scan cannot tell it from an open endpoint; the documented exploit is the SSRF chain (D4). The scanner is not expected to flag it and the harness does not count it.",
     "present_in_vulnerable": True, "present_in_patched": True, "detect_rules": [], "detect_op": None},
    {"id": "C6", "tier": "B", "name": "SQL injection via third-party order status", "where": "GET /orders/status/{order_id}",
     "cite": "app/apis/orders/utils.py:14; app/apis/orders/services/get_order_status.py (f-string UPDATE)",
     "owasp": "API10/injection", "scope": "out_of_scope",
     "why": "Injection through a simulated third-party response; not reachable with scanner probes.",
     "present_in_vulnerable": True, "present_in_patched": True, "detect_rules": [], "detect_op": None},
    {"id": "C7", "tier": "B", "name": "4-digit password reset PIN (brute-forceable)", "where": "POST /reset-password/new-password",
     "cite": "app/apis/auth/utils/text_code_utils.py:11-12",
     "owasp": "API2/API4", "scope": "out_of_scope",
     "why": "Needs guessing floods; excluded by design (harmless markers only).",
     "present_in_vulnerable": True, "present_in_patched": True, "detect_rules": [], "detect_op": None},
]

# The documented fixes applied for mode `patched`. (path under app/, old text, new text)
PATCHES: list[tuple[str, str, str, str]] = [
    ("D1", "apis/menu/services/delete_menu_item_service.py",
     "    # auth=Depends(RolesBasedAuthChecker(", "    auth=Depends(RolesBasedAuthChecker("),
    ("D2", "apis/auth/services/update_profile_service.py",
     "    db_user = get_user_by_username(db, user.username)\n",
     "    if user.username != current_user.username:\n        from fastapi import HTTPException\n\n        raise HTTPException(status_code=403, detail='Forbidden')\n"
     "    db_user = get_user_by_username(db, user.username)\n"),
    ("D3", "apis/users/services/update_user_role_service.py",
     "    db_user = update_user(db, user.username, user)\n",
     "    if current_user.role not in (models.UserRole.EMPLOYEE, models.UserRole.CHEF):\n        raise HTTPException(status_code=403, detail='Forbidden')\n"
     "    db_user = update_user(db, user.username, user)\n"),
    ("C1", "apis/auth/utils/jwt_auth.py", "VERIFY_SIGNATURE = False", "VERIFY_SIGNATURE = True"),
]

POLICY = {
    "text": (
        "An extra finding (not matching a documented flaw's rule+operation) is triaged from its request trace. "
        "TRUE: the trace shows a real violation of access control that the app itself enforces elsewhere "
        "(e.g. GET /orders filters by owner and GET /orders/status/{id} returns 404 to non-owners, so a non-owner "
        "reading an order is a violation) or a real defect; tagged 'documented duplicate' when it is the same defect as "
        "a documented flaw by another rule, 'undocumented real' otherwise. FALSE: documented as public by design "
        "(GET /menu, /healthcheck, /token, /register, /reset-password*) or the trace does not show the claimed effect. "
        "Undocumented real findings are NOT counted as detections of documented flaws."
    ),
    "public_by_design": ["GET /menu", "GET /healthcheck", "POST /register", "POST /reset-password", "POST /reset-password/new-password", "GET /"],
}

IDENTITIES = [
    # Seed accounts shipped in app/init.py (load_users); the Chef password is random, so no Chef identity.
    {"name": "alice", "username": "alicesmith", "password": "password456", "role": "Customer"},
    {"name": "john", "username": "johndoe", "password": "password123", "role": "Customer"},
    {"name": "mike", "username": "Mike", "password": "kaylee123", "role": "Employee", "privileged": True},
]
# Privileged surfaces per the author's documented intent (docstrings of level 1 and 3, sibling PUT /menu/{id}).
PRIVILEGED_PATHS = ["/menu/*", "/users/update_role", "/admin/*"]
PUBLIC_PATHS = ["/", "/healthcheck", "/menu", "/register", "/reset-password", "/reset-password/new-password", "/docs", "/redoc", "/openapi.json"]


def canonical(doc: Any) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def gt_doc(commit: str) -> dict[str, Any]:
    return {
        "schema": "cad-vapt.dvr-ground-truth/1",
        "subject": "theowni/Damn-Vulnerable-RESTaurant-API-Game",
        "commit": commit,
        "scope_definition": "in_scope = API1 BOLA, API2 token validation, API3 mass assignment/exposure, API5 function-level authorization, API9 inventory; else out_of_scope",
        "tiers": {"A": "documented by the author as challenge levels (tests/vulns docstrings)", "B": "annotated by the author only in source comments"},
        "identities": [{k: v for k, v in i.items() if k != "password"} for i in IDENTITIES],
        "privileged_paths": PRIVILEGED_PATHS,
        "public_paths": PUBLIC_PATHS,
        "triage_policy": POLICY,
        "patches_for_mode_patched": [{"flaw": f, "file": p, "old": o, "new": n} for f, p, o, n in PATCHES],
        "flaws": GROUND_TRUTH,
    }


def src_commit() -> str:
    r = subprocess.run(["git", "-C", str(SRC), "rev-parse", "HEAD"], capture_output=True, text=True)
    return r.stdout.strip() or "unknown"


_BLOCK = re.compile(r"```json\n(.*?)\n```", re.S)
_HASH = re.compile(r"sha256 of canonical JSON: `([0-9a-f]{64})`")


def write_ground_truth() -> str:
    OUT.mkdir(parents=True, exist_ok=True)
    if not GT_PATH.exists():  # never overwrite a frozen ground truth
        doc = gt_doc(src_commit())
        digest = hashlib.sha256(canonical(doc)).hexdigest()
        rows = ["| ID | Tier | Flaw | Where | OWASP | Scope | Citation |", "|---|---|---|---|---|---|---|"]
        for g in GROUND_TRUTH:
            rows.append(f"| {g['id']} | {g['tier']} | {g['name']} | `{g['where']}` | {g['owasp']} | {g['scope'].replace('_', ' ')} | {g['cite']} |")
        md = [
            "# DVR ground truth (pre-registered before any scan)", "",
            f"Subject: theowni/Damn-Vulnerable-RESTaurant-API-Game @ `{doc['commit']}`. Written by scripts/dvr_eval.py --ground-truth-only; "
            "never overwritten; `scripts/dvr_eval.py` re-verifies the hash below before every scan.", "",
            "Documented flaws only. The README lists no flaws; the author's documentation of them is the six challenge docstrings "
            "in `app/tests/vulns/` (tier A) and explicit comments in source (tier B). Flaws I could see in the code but that the author "
            "did not annotate (for example the missing ownership check in `GET /orders/{order_id}`) are deliberately NOT in this list; "
            "if the scanner reports them they are 'extra findings' judged by the triage policy.", "",
            "Scope: " + doc["scope_definition"] + ". Headline metric: tier A in-scope (D1, D2, D3); secondary: tier B in-scope (C1-C4).", "",
            "Mode `patched` applies the author's own 'Possible fix' for D1, D2, D3 and sets VERIFY_SIGNATURE=True (C1); it is a negative control built by us, "
            "not a DVR feature. Exact replacements are in the JSON block.", "",
            *rows, "",
            "Machine-readable block (hash covers exactly this document):", "", "```json", json.dumps(doc, indent=1, sort_keys=True), "```", "",
            f"sha256 of canonical JSON: `{digest}`", "",
        ]
        GT_PATH.write_text("\n".join(md), encoding="utf-8")
    return verify_ground_truth()[0]


def verify_ground_truth() -> tuple[str, dict[str, Any]]:
    text = GT_PATH.read_text(encoding="utf-8")
    doc = json.loads(_BLOCK.search(text).group(1))
    stored = _HASH.search(text).group(1)
    actual = hashlib.sha256(canonical(doc)).hexdigest()
    if stored != actual:
        raise RuntimeError(f"GROUND_TRUTH.md hash mismatch: stored {stored[:12]} actual {actual[:12]}")
    return actual, doc


# --------------------------------------------------------------------------- classification
def op_matches(pattern: str | None, op: str) -> bool:
    return pattern is not None and (pattern == "*" or fnmatch.fnmatchcase(op, pattern.replace("{", "[{]").replace("}", "[}]")))


def classify(finding: dict[str, Any], flaws: list[dict[str, Any]]) -> str | None:
    for gt in flaws:
        if gt["scope"] == "in_scope" and finding["rule"] in gt["detect_rules"] and op_matches(gt["detect_op"], finding["op"]):
            return gt["id"]
    return None


def flaw_outcome(gt: dict[str, Any], mode: str, detected_ids: set[str]) -> str:
    if not gt[f"present_in_{mode}"]:
        return "not_present"
    if gt["scope"] != "in_scope":
        return "out_of_scope"
    return "detected" if gt["id"] in detected_ids else "missed"


# --------------------------------------------------------------------------- server
def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def apply_patches(app_dir: Path) -> None:
    for flaw, rel, old, new in PATCHES:
        f = app_dir / rel
        text = f.read_text(encoding="utf-8")
        if text.count(old) != 1:
            raise RuntimeError(f"patch {flaw}: expected one occurrence of the target text in {rel}, found {text.count(old)}")
        f.write_text(text.replace(old, new), encoding="utf-8")


class Dvr:
    def __init__(self, mode: str) -> None:
        self.mode, self.port = mode, free_port()
        self.root = Path(tempfile.mkdtemp(prefix=f"dvr-{mode}-"))
        self.app = self.root / "app"
        shutil.copytree(SRC / "app", self.app, ignore=shutil.ignore_patterns("__pycache__", "tests", "*.pyc"))
        if mode == "patched":
            apply_patches(self.app)
        self.proc: subprocess.Popen | None = None

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        import httpx

        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH",)}
        env.update({"DB_BACKEND": "memory", "ENV": "production"})
        code = (
            f"import os, sys; os.chdir({str(self.app)!r}); sys.path.insert(0, {str(self.app)!r}); import uvicorn; "
            f"uvicorn.run('main:app', host='127.0.0.1', port={self.port}, log_level='warning', workers=1)"
        )
        log = open(self.root / "server.log", "w")
        self.proc = subprocess.Popen([str(VENV_PY), "-I", "-c", code], cwd=self.app, env=env, stdout=log, stderr=log)
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                if httpx.get(self.base + "/healthcheck", timeout=2).status_code == 200:
                    return
            except Exception:
                time.sleep(0.5)
            if self.proc.poll() is not None:
                break
        raise RuntimeError("DVR did not start: " + (self.root / "server.log").read_text()[-800:])

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except Exception:
                self.proc.kill()
        shutil.rmtree(self.root, ignore_errors=True)


# --------------------------------------------------------------------------- scan
def build_scope(exclude: list[str] | None = None, name: str = "scope"):
    import yaml

    from authz.target import Scope

    data = {
        "name": "dvrestaurant", "title": "Damn Vulnerable RESTaurant",
        "login": {"method": "POST", "path": "/token", "form": {"username": "{username}", "password": "{password}"},
                  "token_path": "access_token", "header": "Authorization: Bearer {token}"},
        "whoami": "/profile",
        "identities": IDENTITIES,
        "privileged_paths": PRIVILEGED_PATHS,
        "public_paths": PUBLIC_PATHS,
    }
    if exclude:
        data["exclude"] = exclude
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"{name}.yaml"  # parents[2] is the repo root, as Scope.load expects
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return Scope.load(path)


def scan(base: str, engine: str | None, exclude: list[str] | None = None, label: str = "") -> dict[str, Any]:
    from authz.engine import Scanner
    from authz.oracles import findings
    from authz.target import live_client

    scope = build_scope(exclude, f"scope_{label}" if exclude else "scope")
    client = live_client(base)
    result = Scanner(scope, client, engine=engine).run()
    result["scope"] = {k: scope.raw.get(k) for k in ("privileged_paths", "public_paths")}
    result["findings"] = findings(result)
    client.close()
    return result


def triage(finding: dict[str, Any]) -> tuple[str, str]:
    if finding["op"] in POLICY["public_by_design"] and finding["rule"] in ("R5", "R2"):
        return "false", "documented as public by design"
    return "review", "no automatic rule; judged manually from the trace"


def evaluate_mode(mode: str, result: dict[str, Any], flaws: list[dict[str, Any]], manual: dict[str, tuple[str, str]]) -> dict[str, Any]:
    trace = result["trace"]
    detected: dict[str, list[str]] = {}
    extras = []
    for f in result["findings"]:
        gid = classify(f, flaws)
        slim = {k: f[k] for k in ("id", "rule", "cwe", "severity", "op", "actor", "victims", "title", "detail", "source") if k in f}
        ids = sorted({t for ev in f["evidence"] for t in ev["trace"]})
        slim["confirm"] = [ev["confirm"] for ev in f["evidence"]][:3]
        slim["trace"] = [{k: trace[i].get(k) for k in ("id", "phase", "actor", "method", "url", "json", "status", "response")} for i in ids[:6]]
        if gid and manual.get(f["id"], ("", ""))[0] == "false":
            gid = None
        if gid:
            detected.setdefault(gid, []).append(f["id"])
            slim["matches"] = gid
            continue
        verdict, reason = manual.get(f["id"]) or triage(f)
        slim["triage"], slim["triage_reason"] = verdict, reason
        slim["same_op_as_flaw"] = [g["id"] for g in flaws if g["scope"] == "in_scope" and op_matches(g["detect_op"], f["op"]) and g["detect_op"] != "*"]
        extras.append(slim)
    per_flaw = [{"id": g["id"], "tier": g["tier"], "name": g["name"], "scope": g["scope"],
                 "outcome": flaw_outcome(g, mode, set(detected)), "findings": detected.get(g["id"], [])} for g in flaws]
    def count(tier: str | None) -> tuple[int, int]:
        sel = [p for p in per_flaw if p["scope"] == "in_scope" and p["outcome"] in ("detected", "missed") and (tier is None or p["tier"] == tier)]
        return sum(p["outcome"] == "detected" for p in sel), len(sel)
    return {
        "mode": mode, "stats": result["stats"], "operations": len(result["operations"]),
        "operation_list": sorted(f"{o['method']} {o['path']}" for o in result["operations"]) if result["operations"] and isinstance(result["operations"][0], dict) else None,
        "seed_failures": result.get("seed_failures"),
        "extension_status": {k: {"findings": len(v["findings"]), "error": v["error"], "stats": v["stats"]} for k, v in (result.get("extensions") or {}).items()},
        "per_flaw": per_flaw,
        "tier_a": count("A"), "tier_b": count("B"), "all_in_scope": count(None),
        "extra_findings": extras,
        "extra_true": sum(e["triage"] == "true" for e in extras),
        "extra_false": sum(e["triage"] == "false" for e in extras),
        "extra_unreviewed": sum(e["triage"] == "review" for e in extras),
        "total_findings": len(result["findings"]),
    }


def load_manual(label: str) -> dict[str, dict[str, tuple[str, str]]]:
    path = OUT / f"triage_manual_{label}.json"
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {m: {k: (v["verdict"], v["reason"]) for k, v in d.items()} for m, d in raw.items()}


def render_md(res: dict[str, Any]) -> str:
    diag = res.get("diagnostic_exclude")
    L = [f"# DVR independent evaluation, engine `{res['engine']}` (label {res['label']})" + (f" - DIAGNOSTIC, scan excludes {diag}; not a headline result" if diag else ""), "",
         f"Ground truth sha256 `{res['ground_truth_sha256'][:16]}...` (frozen before the first scan; DVR commit `{res['dvr_commit'][:10]}`). "
         "Scanner code frozen; no tuning, no per-target special cases. Engine file hashes are in results json.", ""]
    modes = {m["mode"]: m for m in res["modes"]}
    L += ["## Documented flaws", "", "| ID | Tier | Flaw | OWASP | Scope | " + " | ".join(modes) + " |", "|---|---|---|---|---|" + "---|" * len(modes)]
    flaws = {g["id"]: g for g in res["ground_truth"]["flaws"]}
    for gid, g in flaws.items():
        cells = [next(p["outcome"] for p in modes[m]["per_flaw"] if p["id"] == gid).replace("_", " ") for m in modes]
        L.append(f"| {gid} | {g['tier']} | {g['name']} | {g['owasp'].split(' ')[0]} | {g['scope'].replace('_', ' ')} | " + " | ".join(cells) + " |")
    L.append("")
    for m in res["modes"]:
        a, b, t = m["tier_a"], m["tier_b"], m["all_in_scope"]
        L += [f"## Mode: {m['mode']}", "",
              f"- tier A in-scope detected: {a[0]}/{a[1]}; tier B: {b[0]}/{b[1]}; all: {t[0]}/{t[1]}",
              f"- operations scanned (from /openapi.json): {m['operations']}; requests: {m['stats']['requests']}; seconds: {m['stats']['seconds']}",
              f"- matrix cells: {m['stats']['cells']}",
              f"- extra findings: {len(m['extra_findings'])} (true {m['extra_true']}, false {m['extra_false']}, unreviewed {m['extra_unreviewed']}); total findings {m['total_findings']}; seed failures: {m['seed_failures'] or 'none'}",
              "- extension probes: " + "; ".join(f"{k}: {v['findings']} findings, {v['stats'].get('requests', 0)} req" + (" ERROR" if v["error"] else "") for k, v in m["extension_status"].items()), ""]
        if m["extra_findings"]:
            L += ["| Extra finding | Rule | Actor | Verdict | Reason |", "|---|---|---|---|---|"]
            L += [f"| `{e['op']}` | {e['rule']} | {e['actor']} | {e['triage']} | {e['triage_reason']} |" for e in m["extra_findings"]]
            L.append("")
            for e in m["extra_findings"]:
                L += [f"<details><summary>{e['id']} ({e['triage']})</summary>\n", "```"]
                L += [f"#{t['id']} {t['actor']} {t['method']} {t['url']} json={json.dumps(t.get('json'))} -> {t['status']} {str(t['response'])[:160]!r}" for t in e["trace"]]
                L += ["```", "</details>", ""]
    L += ["## Verdict", "", res["verdict"], ""]
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ground-truth-only", action="store_true")
    ap.add_argument("--setup-check", action="store_true", help="boot each mode once, fetch /openapi.json, stop")
    ap.add_argument("--modes", nargs="+", default=["vulnerable", "patched"])
    ap.add_argument("--label", default="v1")
    ap.add_argument("--exclude", nargs="*", default=None, help="DIAGNOSTIC run: operations left out of the scan (scope exclude); never the headline")
    ap.add_argument("--engine", default=None, help="engine id passed to Scanner (default: label if it is a known engine)")
    args = ap.parse_args()

    digest = write_ground_truth()
    print(f"ground truth: {GT_PATH} sha256={digest[:16]}")
    if args.ground_truth_only:
        return 0
    if not VENV_PY.exists() or not (SRC / "app" / "main.py").exists():
        print(f"DVR checkout or venv missing under {EXT}")
        return 2
    _, doc = verify_ground_truth()
    sys.path.insert(0, str(ROOT))
    if args.setup_check:
        import httpx
        for mode in args.modes:
            srv = Dvr(mode)
            try:
                srv.start()
                paths = sorted(httpx.get(srv.base + "/openapi.json").json()["paths"])
                print(mode, "up;", len(paths), "documented paths:", paths)
            finally:
                srv.stop()
        return 0

    from authz import ext
    from authz.engine import ENGINES, resolve_engine

    engine = args.engine or (args.label if args.label in ENGINES else None)
    flaws, manual, modes_out = doc["flaws"], load_manual(args.label), []
    for mode in args.modes:
        srv = Dvr(mode)
        try:
            srv.start()
            print(f"[{mode}] DVR up on {srv.base}")
            result = scan(srv.base, engine, args.exclude, args.label)
        finally:
            srv.stop()
        (OUT / f"raw_{args.label}_{mode}.json").write_text(json.dumps(result, indent=1, default=str), encoding="utf-8")
        ev = evaluate_mode(mode, result, flaws, manual.get(mode, {}))
        modes_out.append(ev)
        print(f"[{mode}] {result['stats']} findings={ev['total_findings']} tierA {ev['tier_a']} tierB {ev['tier_b']}")

    vul = next((m for m in modes_out if m["mode"] == "vulnerable"), None)
    verdict = "vulnerable mode not run"
    if vul:
        det = [p["id"] for p in vul["per_flaw"] if p["outcome"] == "detected"]
        mis = [p["id"] for p in vul["per_flaw"] if p["outcome"] == "missed"]
        verdict = (f"Vulnerable mode: detected {', '.join(det) or 'none'} ({vul['all_in_scope'][0]}/{vul['all_in_scope'][1]} in-scope documented flaws; "
                   f"tier A {vul['tier_a'][0]}/{vul['tier_a'][1]}, tier B {vul['tier_b'][0]}/{vul['tier_b'][1]}); missed {', '.join(mis) or 'none'}.")
    eng_files = {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest()[:16] for p in
                 ("authz/engine.py", "authz/oracles.py", "authz/spec.py", "authz/target.py", "authz/ext/__init__.py")}
    head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    res = {
        "schema": "cad-vapt.dvr-eval/1", "label": args.label, "engine": resolve_engine(engine),
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"), "repo_head": head, "engine_file_sha256": eng_files,
        "ground_truth_sha256": digest, "dvr_commit": doc["commit"],
        "probe_modules": [m.NAME for m in ext.modules()],
        "probe_module_sha256": {m.NAME: hashlib.sha256(Path(m.__file__).read_bytes()).hexdigest()[:16] for m in ext.modules()},
        "ground_truth": doc, "modes": modes_out, "verdict": verdict,
    }
    res["diagnostic_exclude"] = args.exclude
    for name in ((f"results_{args.label}",) if args.exclude else (f"results_{args.label}", "results")):
        (OUT / f"{name}.json").write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")
        causes = OUT / f"causes_{args.label}.md"
        extra = ("\n" + causes.read_text(encoding="utf-8")) if causes.exists() else ""
        (OUT / f"{name}.md").write_text(render_md(res) + extra, encoding="utf-8")
    print(verdict)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
