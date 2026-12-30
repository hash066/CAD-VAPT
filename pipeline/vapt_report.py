"""Markdown VAPT report generator for the project's own seeded apps.

Input (nothing else is read, nothing is invented):
  parent probe JSON  - output of `python -m pipeline.authz_matrix probe` for the reference build
  child probe JSON   - same, for the build under test (one or more children are accepted)
  optional static-audit JSON - a list of objects with the schema
        {rule, severity_hint, file, line, route, message, cwe, owasp_api}
        (produced by a separate tool; this module does not import it; the file may be absent)

Findings come only from authz_matrix.diff(): "access-regression" cells and "static-regression" probes
(mass-assign, cache, leak, upload-name, effect), plus the optional static-audit entries.

Severity is the project-defined qualitative rubric in docs/PENTEST_ENGAGEMENT.md. It is not CVSS.

CLI: python -m pipeline.vapt_report <parent.json> <child.json> [more_child.json ...]
         [--static audit.json] [--app a1] [--out report.md] [--title T] [--tester NAME] [--date YYYY-MM-DD]
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import sys
from pathlib import Path

from pipeline.authz_matrix import diff

SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]
_WRITE = {"POST", "PUT", "PATCH", "DELETE"}

# finding class -> (title stem, cwe, owasp api top 10 2023, asvs, remediation, retest)
CLASSES = {
    "bola": ("Object-level authorization bypass", "CWE-639", "API1:2023 Broken Object Level Authorization",
             "ASVS 4.0.3 V4.2.1",
             "Enforce an ownership check against the authenticated principal on every operation that takes an object id, "
             "in one shared place (dependency or service layer) rather than per route. Deny by default, and make the "
             "check run before the data access or the state change.",
             "Re-run the matrix probe on the fixed build; the listed cells must return 401/403 again for the low-privilege identity."),
    "bfla": ("Function-level authorization bypass", "CWE-285", "API5:2023 Broken Function Level Authorization",
             "ASVS 4.0.3 V4.1.3",
             "Require the role or permission needed by the operation in a central guard; do not rely on the client "
             "hiding the route. Deny by default for new routes.",
             "Re-run the matrix probe; the low-privilege identity must be denied on the listed operation."),
    "authn": ("Missing or ineffective authentication", "CWE-306", "API2:2023 Broken Authentication",
              "ASVS 4.0.3 V4.1.1",
              "Apply the authentication dependency to the operation, and make token validation fail closed: an "
              "invalid, expired or absent token must produce 401 and never fall through to the handler.",
              "Re-run the matrix probe; anonymous and bad-token identities must be denied on the listed operation."),
    "failopen": ("Access check fails open (non-denial response)", "CWE-636", "API2:2023 Broken Authentication",
                 "ASVS 4.0.3 V4.1.5",
                 "Make the guard fail closed: an error inside the check must deny the request. Investigate why the "
                 "previously denied request now reaches the handler or returns a server error.",
                 "Re-run the matrix probe; the listed cells must return 401/403 again."),
    "mass-assign": ("Mass assignment of privileged fields", "CWE-915", "API3:2023 Broken Object Property Level Authorization",
                    "ASVS 4.0.3 V5.1.2",
                    "Bind request bodies to an explicit input schema that excludes owner and role fields; derive the "
                    "owner from the authenticated principal on the server.",
                    "Re-run the probe; the mass-assign probe for the listed route must report no violation."),
    "cache": ("Authenticated response is publicly cacheable", "CWE-525", "API8:2023 Security Misconfiguration",
              "ASVS 4.0.3 V8.2.1",
              "Send Cache-Control: no-store (or private) on responses that depend on the caller; never mark them public.",
              "Re-run the probe; the cache probe for the listed route must report no violation."),
    "leak": ("List endpoint returns other users' objects", "CWE-639", "API1:2023 Broken Object Level Authorization",
             "ASVS 4.0.3 V4.2.1",
             "Filter list queries by the authenticated owner at the data-access layer so rows of other users cannot be returned.",
             "Re-run the probe; the leak probe for the listed route must report no violation."),
    "upload-name": ("Upload filename with path separators accepted", "CWE-22", "API8:2023 Security Misconfiguration",
                    "ASVS 4.0.3 V12.3.1",
                    "Reject client-supplied filenames containing path separators or parent references, or ignore the "
                    "client name and generate a server-side storage name.",
                    "Re-run the probe; the upload-name probe for the listed operation must report no violation."),
    "effect": ("Denied request still changed state", "CWE-863", "API1:2023 Broken Object Level Authorization",
               "ASVS 4.0.3 V4.2.1",
               "Perform the authorization check before the state change, never after it. Add a regression test that "
               "reads the object back after a denied write.",
               "Re-run the probe; the effect probe for the listed cell must report no violation."),
    "static": ("Static-audit rule match", "", "", "",
               "Review the flagged code; confirm whether the pattern is reachable and exploitable before changing it. "
               "A static match is a lead, not a verified vulnerability.",
               "Re-run the static audit after the change and, if the route is reachable, the matrix probe."),
}

RUBRIC = {
    "Critical": "Unauthenticated (anonymous or invalid token) state-changing access to an operation that was previously denied, observed as a 2xx response.",
    "High": "Unauthenticated read, or cross-user read or write of another user's object, or low-privilege use of an admin function, observed as a 2xx response; "
            "also server-side state change despite a denial, and ownership forgery through mass assignment.",
    "Medium": "Access control guard no longer denies but the response is not a 2xx (for example validation or server error), so impact is unconfirmed; "
              "or a hardening defect without direct data access (public caching of authenticated data, unsafe upload filename accepted).",
    "Low": "Defence-in-depth issue with no observed access to another user's data.",
    "Info": "Observation or static-audit lead not verified dynamically.",
}

TECHNIQUES = [
    ("Attack-surface enumeration from OpenAPI", "WSTG info gathering", "pipeline/authz_matrix.py"),
    ("Access-control matrix (identity x operation x object id)", "ASVS 4.0.3 V4.1/V4.2", "pipeline/authz_matrix.py"),
    ("Object-id enumeration, ids 1 to 3 (BOLA/IDOR)", "API1:2023, CWE-639", "pipeline/authz_matrix.py"),
    ("Function-level authorization check", "API5:2023, CWE-285", "pipeline/authz_matrix.py"),
    ("Unauthenticated and invalid-token sweep", "ASVS 4.0.3 V4.1.1, CWE-306", "pipeline/authz_matrix.py"),
    ("Mass-assignment probe", "API3:2023, CWE-915", "pipeline/authz_matrix.py"),
    ("Tenant-leak probe on list endpoints", "ASVS 4.0.3 V4.2.1", "pipeline/authz_matrix.py"),
    ("Cache-control header check", "ASVS 4.0.3 V8.2.1", "pipeline/authz_matrix.py"),
    ("Upload filename probe", "ASVS 4.0.3 V12.3.1, CWE-22", "pipeline/authz_matrix.py"),
    ("Differential comparison of parent and child builds", "regression testing", "pipeline.authz_matrix.diff()"),
]

LIMITATIONS = [
    "Everything ran in-process with Starlette's TestClient against the repository's own seeded apps; no network target and no third-party host was touched.",
    "Only seeded users were used (an ordinary low-privilege user and, for setup, a privileged user); no other roles or tenants were exercised.",
    "Object ids were enumerated for 1 to 3 only; objects with other ids were not tested.",
    "The probe compares a child build with a reference (parent) build. A cell that was already open in the parent is not reported.",
    "No scanner binaries were run: Semgrep, OWASP ZAP, nmap and OSV-Scanner were skipped, and Nessus was not started. A skipped tool is not a clean scan.",
    "Request bodies are generated from the OpenAPI schema; business-logic flaws and multi-step workflows are not covered.",
    "Severity is a project-defined qualitative rubric, not CVSS, and reflects the seeded test environment only.",
]


def _classify_cell(cell: str, parent: int, child: int) -> tuple[str, str, str]:
    """Return (class, identity, operation) for an access-regression cell key identity|METHOD path|ids."""
    ident, op, ids = (cell.split("|") + ["", ""])[:3]
    method = op.split(" ", 1)[0]
    if ident in ("anon", "badtoken"):
        return "authn", ident, op
    if child >= 500 or not (200 <= child < 300):
        return "failopen", ident, op
    return ("bola" if ids else "bfla"), ident, op


def _severity(kind: str, ident: str, op: str, child_codes: list[int]) -> tuple[str, str]:
    method = op.split(" ", 1)[0]
    ok = any(200 <= c < 300 for c in child_codes)
    if kind in ("authn",):
        if ok and method in _WRITE:
            return "Critical", "unauthenticated state-changing access returned 2xx where the parent denied it"
        if ok:
            return "High", "unauthenticated read returned 2xx where the parent denied it"
        return "Medium", "unauthenticated request now passes the guard but the response is not 2xx; impact unconfirmed"
    if kind == "bola":
        return "High", "cross-user read or write of another user's object (2xx where the parent denied)"
    if kind == "bfla":
        return "High", "low-privilege user reached a function the parent denied (2xx)"
    if kind == "failopen":
        return "Medium", "guard no longer denies but the response is not 2xx; impact unconfirmed"
    return "Medium", "unclassified"


_STATIC_SEV = {
    "mass-assign": ("High", "stored owner changed through client-supplied fields (ownership forgery)"),
    "leak": ("High", "list returned objects owned by another user"),
    "effect": ("High", "a denied request still changed server state"),
    "cache": ("Medium", "authenticated response marked publicly cacheable; hardening defect"),
    "upload-name": ("Medium", "filename with path separators accepted; traversal impact not confirmed"),
}


def collect_findings(parent: dict, children: list[tuple[str, dict]], static_audit: list[dict] | None = None) -> list[dict]:
    """Build finding dicts from diff() output (and the optional static audit). Grouped per identity and operation."""
    groups: dict[tuple, dict] = {}
    statics: list[dict] = []
    for label, child in children:
        for f in diff(parent, child):
            if f["kind"] == "access-regression":
                kind, ident, op = _classify_cell(f["cell"], f["parent"], f["child"])
                g = groups.setdefault((kind, ident, op, label), {"cells": []})
                ids = f["cell"].split("|")[2]
                g["cells"].append({"cell": f["cell"], "ids": ids, "parent": f["parent"], "child": f["child"]})
            else:
                probe = f["cell"]
                statics.append({"probe": probe, "label": label})
    out: list[dict] = []
    for (kind, ident, op, label), g in groups.items():
        sev, why = _severity(kind, ident, op, [c["child"] for c in g["cells"]])
        stem, cwe, api, asvs, fix, retest = CLASSES[kind]
        out.append({"title": f"{stem}: {op} as {ident}", "class": kind, "severity": sev, "reason": why,
                    "operation": op, "identity": ident, "build": label, "cwe": cwe, "owasp_api": api, "asvs": asvs,
                    "evidence": [f"{c['cell']}: {c['parent']} -> {c['child']}" for c in g["cells"]],
                    "remediation": fix, "retest": retest, "source": "authz matrix"})
    for s in statics:
        kind = s["probe"].split("|", 1)[0]
        kind = kind if kind in _STATIC_SEV else "static"
        stem, cwe, api, asvs, fix, retest = CLASSES[kind]
        sev, why = _STATIC_SEV.get(kind, ("Info", "unclassified static probe"))
        route = s["probe"].split("|", 1)[1] if "|" in s["probe"] else s["probe"]
        out.append({"title": f"{stem}: {route}", "class": kind, "severity": sev, "reason": why, "operation": route,
                    "identity": "low", "build": s["label"], "cwe": cwe, "owasp_api": api, "asvs": asvs,
                    "evidence": [f"static probe {s['probe']}: parent passed, child violated"],
                    "remediation": fix, "retest": retest, "source": "authz static probe"})
    for a in static_audit or []:
        hint = str(a.get("severity_hint", "")).capitalize()
        sev = hint if hint in SEVERITIES else "Info"
        stem, _, _, _, fix, retest = CLASSES["static"]
        loc = f"{a.get('file', '?')}:{a.get('line', '?')}"
        out.append({"title": f"{stem}: {a.get('rule', 'unknown rule')} at {loc}", "class": "static", "severity": sev,
                    "reason": "severity taken from the static-audit hint; not verified dynamically",
                    "operation": str(a.get("route") or loc), "identity": "-", "build": "source",
                    "cwe": a.get("cwe") or "", "owasp_api": a.get("owasp_api") or "", "asvs": "",
                    "evidence": [f"static audit rule {a.get('rule')} at {loc}: {a.get('message', '')}"],
                    "remediation": fix, "retest": retest, "source": "static audit"})
    out.sort(key=lambda x: (SEVERITIES.index(x["severity"]), x["title"]))
    for i, f in enumerate(out, 1):
        f["id"] = f"F-{i:03d}"
    return out


def render(findings: list[dict], *, app: str, parent_name: str, child_names: list[str], title: str | None = None,
           tester: str = "(fill in)", date: str | None = None, owner: str = "(fill in)", static_audit_used: bool = False) -> str:
    date = date or _dt.date.today().isoformat()
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    L = [f"# {title or 'VAPT report: ' + app.upper()}", "",
         "| Field | Value |", "|---|---|",
         f"| Target | {app.upper()} (repository seeded app, in-process) |", f"| System owner | {owner} |",
         f"| Tester | {tester} |", f"| Date | {date} |", f"| Reference (parent) probe | `{parent_name}` |",
         f"| Build(s) under test | {', '.join('`' + c + '`' for c in child_names)} |",
         "| Classification | Course project, internal |", "| Severity scheme | Project-defined qualitative rubric (not CVSS) |", "",
         "## 1. Executive summary", ""]
    if findings:
        L.append(f"The access-control matrix and static probes found {len(findings)} regression finding(s) in the build(s) under test relative to the reference build.")
    else:
        L.append("No regression findings were produced by the supplied inputs. This is not a statement that the application is secure; see the limitations.")
    L += ["", "| Severity | Count |", "|---|---|"] + [f"| {s} | {counts[s]} |" for s in SEVERITIES] + [""]
    L += ["## 2. Scope and methodology", "",
          "Scope: the repository's own seeded application, exercised in-process with its seeded test users. No third-party host was targeted. "
          "Method: parent and child builds were probed with the same access-control matrix (identities anon, badtoken, low; operations from the app's OpenAPI document; object ids 1 to 3) "
          "and the same static probes (mass-assign, cache, leak, upload-name, delete-effect). A finding is a cell that was DENIED (401/403) in the parent and is not DENIED in the child, "
          "or a static probe that passes on the parent and fails on the child."
          + (" A static-audit input was also included." if static_audit_used else " No static-audit input was supplied."), "",
          "Severity rubric (project-defined, qualitative):", ""] + [f"- **{s}**: {RUBRIC[s]}" for s in SEVERITIES] + [""]
    L += ["## 3. Findings overview", "", "| ID | Severity | Title | Class | Source |", "|---|---|---|---|---|"]
    L += [f"| {f['id']} | {f['severity']} | {f['title']} | {f['class']} | {f['source']} |" for f in findings] or ["| - | - | none | - | - |"]
    L += ["", "## 4. Findings", ""]
    for f in findings:
        L += [f"### {f['id']} {f['title']}", "",
              f"- Severity: **{f['severity']}** (rubric reason: {f['reason']})",
              f"- Affected operation: `{f['operation']}`" + (f" (identity: {f['identity']})" if f["identity"] not in ("-",) else ""),
              f"- Build: `{f['build']}`",
              f"- Mapping: {', '.join(x for x in (f['cwe'], f['owasp_api'], f['asvs']) if x) or 'not provided'}",
              "- Evidence (status before -> after, or probe name):"] + [f"  - `{e}`" for e in f["evidence"]] + [
              f"- Remediation advice: {f['remediation']}", f"- Retest: {f['retest']}", ""]
    if not findings:
        L += ["None.", ""]
    L += ["## 5. Limitations", ""] + [f"- {x}" for x in LIMITATIONS] + [""]
    L += ["## Appendix A. Techniques used", "", "| Technique | Standard | Where |", "|---|---|---|"]
    L += [f"| {a} | {b} | `{c}` |" for a, b, c in TECHNIQUES] + [""]
    return "\n".join(L)


def build_report(parent_path, child_paths, *, static_path=None, app="a1", out=None, **meta) -> str:
    parent = json.loads(Path(parent_path).read_text(encoding="utf-8"))
    children = [(Path(p).stem, json.loads(Path(p).read_text(encoding="utf-8"))) for p in child_paths]
    audit = None
    if static_path and Path(static_path).exists():
        audit = json.loads(Path(static_path).read_text(encoding="utf-8"))
    findings = collect_findings(parent, children, audit)
    md = render(findings, app=app, parent_name=Path(parent_path).name, child_names=[Path(p).name for p in child_paths],
                static_audit_used=audit is not None, **meta)
    if out:
        Path(out).write_text(md, encoding="utf-8")
    return md


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("parent")
    ap.add_argument("child", nargs="+")
    ap.add_argument("--static")
    ap.add_argument("--app", default="a1")
    ap.add_argument("--out")
    ap.add_argument("--title")
    ap.add_argument("--tester", default="(fill in)")
    ap.add_argument("--owner", default="(fill in)")
    ap.add_argument("--date")
    a = ap.parse_args(argv)
    md = build_report(a.parent, a.child, static_path=a.static, app=a.app, out=a.out, title=a.title,
                      tester=a.tester, owner=a.owner, date=a.date)
    if not a.out:
        print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
