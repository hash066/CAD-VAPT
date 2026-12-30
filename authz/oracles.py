"""Oracles over access-control matrices.

Single-version oracle (needs no prior version, catches routes born broken):

* **R1 BOLA**: a non-privileged identity has *confirmed* access to an object
  canary owned by another identity (CWE-639).
* **R2 Unauthenticated object access**: the anonymous identity has confirmed
  access to any canary (CWE-306).
* **R3 Function-level authorization**: a non-privileged identity gets 2xx on a
  privileged surface declared in the scope file (CWE-285).
* **R4 Cross-tenant listing**: a collection/search response returned to a
  non-privileged identity contains another identity's persistent canary (CWE-639).
* **R5 Missing authentication**: anonymous 2xx on an operation the OpenAPI
  document declares as secured, or that is not a declared public path (CWE-306).

Differential oracle (two versions): matrix cells that move from a non-ALLOW
state to confirmed ALLOW are *privilege escalations introduced by the change*.
"""

from __future__ import annotations

import fnmatch
import json
import shlex
from typing import Any

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _ident_map(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {i["name"]: i for i in result["identities"]}


def _matches(path: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(path, p) for p in patterns)


def curl(entry: dict[str, Any], base_url: str = "http://127.0.0.1:8000") -> str:
    parts = ["curl", "-i", "-X", entry["method"], shlex.quote(base_url + entry["url"])]
    if entry.get("actor") != "anonymous":
        # double quotes so the shell expands the token variable
        parts += ["-H", f'"Authorization: Bearer $TOKEN_{entry["actor"].upper()}"']
    if entry.get("json") is not None:
        parts += ["-H", "'Content-Type: application/json'", "-d", shlex.quote(json.dumps(entry["json"]))]
    for k, v in (entry.get("form") or {}).items():
        parts += ["-F", shlex.quote(f"{k}={v}")]
    for k, v in (entry.get("files") or {}).items():
        parts += ["-F", shlex.quote(f"{k}=@{v};type=image/png")]
    params = entry.get("params") or {}
    if params:
        qs = "&".join(f"{k}={v}" for k, v in params.items())
        parts[4] = shlex.quote(base_url + entry["url"] + "?" + qs)
    return " ".join(parts)


def findings(result: dict[str, Any], scope_raw: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    scope_raw = scope_raw or result.get("scope", {})
    privileged_paths = scope_raw.get("privileged_paths", [])
    public_paths = scope_raw.get("public_paths", [])
    idents = _ident_map(result)
    ops = {o["key"]: o for o in result["operations"]}
    trace = result["trace"]
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add(rule: str, cwe: str, sev: str, cell: dict[str, Any], title: str, detail: str) -> None:
        key = (rule, cell["op"], cell["actor"])
        f = grouped.get(key)
        if f is None:
            f = {
                "id": f"{rule}:{cell['op']}:{cell['actor']}",
                "rule": rule,
                "cwe": cwe,
                "severity": sev,
                "op": cell["op"],
                "actor": cell["actor"],
                "victims": [],
                "title": title,
                "detail": detail,
                "evidence": [],
                "poc": curl(trace[cell["trace"][0]]) if cell["trace"] else "",
            }
            grouped[key] = f
        victim = cell["owner"] if cell["owner"] != "-" else None
        for v in ([victim] if victim else []) + cell.get("exposes", []):
            if v and v not in f["victims"]:
                f["victims"].append(v)
        f["evidence"].append({"owner": cell["owner"], "confirm": cell["confirm"], "trace": cell["trace"]})

    for cell in result["cells"]:
        if cell["state"] != "ALLOW":
            continue
        op = ops.get(cell["op"])
        if op is None:
            continue
        actor = idents.get(cell["actor"], {})
        path, method = op["path"], op["method"]
        write = method != "GET"
        if cell["owner"] != "-":
            owner = cell["owner"]
            if actor.get("anonymous"):
                add("R2", "CWE-306", "critical", cell, f"Unauthenticated {method} {path} on {owner}'s {op['kind']}",
                    f"An anonymous request reached {owner}'s {op['kind']} canary ({cell['confirm']}).")
            elif not actor.get("privileged") and owner != cell["actor"]:
                add("R1", "CWE-639", "critical" if write else "high", cell,
                    f"BOLA: {cell['actor']} can {method} {path} on {owner}'s {op['kind']}",
                    f"{cell['actor']} ({actor.get('role')}) {('modified' if write else 'read')} an object owned by {owner}: {cell['confirm']}.")
            if not actor.get("privileged") and not actor.get("anonymous") and _matches(path, privileged_paths):
                add("R3", "CWE-285", "high", cell, f"Privileged operation {method} {path} reachable by {cell['actor']}",
                    f"{path} is a privileged surface in scope; {cell['actor']} ({actor.get('role')}) got {cell['status']}.")
            continue
        # collection-level operation
        if actor.get("anonymous"):
            if op.get("secured") or not _matches(path, public_paths):
                add("R5", "CWE-306", "critical" if cell.get("exposes") else "high", cell,
                    f"Missing authentication on {method} {path}",
                    f"Anonymous request returned {cell['status']}." + (" Response exposed canaries of " + ", ".join(cell["exposes"]) if cell.get("exposes") else ""))
            continue
        if not actor.get("privileged") and _matches(path, privileged_paths):
            add("R3", "CWE-285", "high", cell, f"Privileged operation {method} {path} reachable by {cell['actor']}",
                f"{path} is a privileged surface in scope; {cell['actor']} ({actor.get('role')}) got {cell['status']}.")
        elif not actor.get("privileged") and cell.get("exposes"):
            add("R4", "CWE-639", "high", cell, f"Cross-tenant data in {method} {path} for {cell['actor']}",
                f"Response to {cell['actor']} contained objects owned by {', '.join(cell['exposes'])}.")
    # extension probes (authz/ext): already effect-confirmed by the probe itself
    for name, ext in (result.get("extensions") or {}).items():
        for e in ext.get("findings", []):
            cell = {"op": e["op"], "actor": e["actor"], "owner": e.get("owner", "-"), "confirm": e.get("confirm", ""),
                    "trace": e.get("trace", [])}
            add(e["rule"], e["cwe"], e["severity"], cell, e["title"], e["detail"])
            f = grouped[(e["rule"], e["op"], e["actor"])]
            f["source"] = name
            f["owasp"] = e.get("owasp")
    out = sorted(grouped.values(), key=lambda f: (SEV_ORDER[f["severity"]], f["op"], f["actor"]))
    return out


def cell_index(result: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    return {(c["op"], c["actor"], c["owner"]): c for c in result["cells"]}


def diff(parent: dict[str, Any], child: dict[str, Any], scope_raw: dict[str, Any] | None = None) -> dict[str, Any]:
    pidx, cidx = cell_index(parent), cell_index(child)
    pops = {o["key"] for o in parent["operations"]}
    cops = {o["key"] for o in child["operations"]}
    escalations, revocations = [], []
    for key, c in cidx.items():
        p = pidx.get(key)
        if p is None:
            continue
        if c["state"] == "ALLOW" and p["state"] != "ALLOW":
            escalations.append({"op": key[0], "actor": key[1], "owner": key[2], "from": p["state"], "to": c["state"],
                                "status": [p.get("status"), c.get("status")], "confirm": c["confirm"]})
        elif p["state"] == "ALLOW" and c["state"] in ("DENY", "INVALID", "ERROR"):
            revocations.append({"op": key[0], "actor": key[1], "owner": key[2], "from": p["state"], "to": c["state"]})
    pf = {f["id"] for f in findings(parent, scope_raw)}
    cf = findings(child, scope_raw)
    for f in cf:
        f["delta"] = "persisting" if f["id"] in pf else "new"
    new = [f for f in cf if f["delta"] == "new"]
    return {
        "added_ops": sorted(cops - pops),
        "removed_ops": sorted(pops - cops),
        "escalations": escalations,
        "revocations": revocations,
        "findings": cf,
        "new_findings": new,
        "verdict": "REGRESSION" if new else "CLEAN",
    }
