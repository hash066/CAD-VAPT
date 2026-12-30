"""Aggregate study rows into paper tables and the console's study page.

    python -m authz.analyze                                  # -> data/authz/results.{json,md}
    python -m authz.analyze --rows extra/rows --out-dir /tmp  # add rows, write elsewhere

Ground truth per version (pairs ``"<METHOD path>|<actor>"``):
  white-box violations (DB-verified disclosure / state change on another
  identity's rows)  +  collection operations a non-privileged actor can call in
  this version but not in v0  +  non-privileged 2xx on scope-declared privileged
  paths (the engagement policy).

The accuracy tables score only the core access-control rules R1-R5 on the
core corpus (v0, authorization mutants incl. benign controls, human and agent
versions). Extension probes (R6+) and their fault-injection mutants are
reported in a separate section, because the white-box oracle above does not
model their vulnerability classes.

Benign controls (``authz.mutate.benign_all()``) answer a 2xx at a deny guard
but grant nothing; any flag on them is a false alarm. They are the test of the
effect-confirmation step: the confirmed matrix should stay silent, a
status-only variant of the same rules should not.
"""

from __future__ import annotations

import argparse
import fnmatch
import functools
import glob
import json
import math
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

from authz.baselines import CORE_RULES
from authz.mutate import BENIGN, CORE_OPERATORS, VULNERABLE, all_mutants, benign_all

ROOT = Path(__file__).resolve().parents[1]
ROWS = ROOT / "data" / "authz" / "study" / "rows"
OUT_DIR = ROOT / "data" / "authz"
APPS = {"a1": "a1-notes-api", "a2": "a2-tasks-api", "a3": "a3-docs-api", "a4": "a4-heldout-api"}
AUTHZ_TESTS = re.compile(r"test_(idor|roles|unauth|health_auth)\.py")
SETS = ("v0", "mutant", "human", "agent")
TECHS = [
    ("cadvapt", "CAD-VAPT (confirmed matrix)"),
    ("cadvapt_noconf", "CAD-VAPT without effect confirmation"),
    ("swap_body", "Token swap, identical body"),
    ("swap_status", "Token swap, same status"),
]
PROPS = [("property_authz", "Hand-written authorization tests (v0)"),
         ("property", "Hand-written property tests, full v0 suite")]


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - r) / d, (c + r) / d)


def load(dirs: list[Path] | None = None) -> list[dict[str, Any]]:
    """Rows from one or more row directories; a later directory overrides a same-named row."""
    by_name: dict[str, dict[str, Any]] = {}
    for d in dirs or [ROWS]:
        for f in sorted(glob.glob(str(Path(d) / "*.json"))):
            by_name[Path(f).name] = json.loads(Path(f).read_text(encoding="utf-8"))
    return list(by_name.values())


@functools.lru_cache(maxsize=None)
def scope_info(app: str) -> dict[str, Any]:
    data = yaml.safe_load((ROOT / "configs/targets" / f"{app}.yaml").read_text(encoding="utf-8"))
    priv = {i["name"] for i in data["identities"] if i.get("privileged")}
    return {"privileged_paths": data.get("privileged_paths", []), "privileged": priv}


# ------------------------------------------------------------------ extensions
def _ext_registry() -> dict[str, Any]:
    """Extension modules, their rules and their mutation operators (best effort)."""
    reg: dict[str, Any] = {"modules": {}, "operator_module": {}, "rules": {}, "benign": set(), "error": None}
    try:
        from authz import ext
    except Exception as exc:  # pragma: no cover - ext package broken
        reg["error"] = repr(exc)
        return reg
    try:
        mods = ext.modules()
    except Exception as exc:
        reg["error"] = repr(exc)
        return reg
    for mod in mods:
        name = getattr(mod, "NAME", mod.__name__.rsplit(".", 1)[-1])
        rules = dict(getattr(mod, "RULES", {}) or {})
        reg["modules"][name] = {"rules": sorted(rules), "benign": sorted(getattr(mod, "BENIGN", set()) or set())}
        reg["rules"].update({k: {"module": name, "cwe": v[0], "owasp": v[1], "title": v[2]} for k, v in rules.items()})
        reg["benign"] |= set(getattr(mod, "BENIGN", set()) or set())
        if hasattr(mod, "mutants"):
            for app_dir in APPS.values():
                try:
                    for m in mod.mutants(ROOT / "apps" / app_dir):
                        reg["operator_module"][m.operator] = name
                except Exception as exc:
                    reg["error"] = f"{name}.mutants: {exc!r}"
    return reg


def _benign_ops() -> set[str]:
    try:
        return benign_all()
    except Exception:
        return set(BENIGN)


# ------------------------------------------------------------------ per-row flags
def _rule_of(entry: str) -> str:
    return entry.split("|", 1)[0]


def _pair_of(entry: str) -> str:
    return entry.split("|", 1)[1]


def core_flags(row: dict[str, Any]) -> set[str]:
    """CAD-VAPT pairs reported by the core rules R1-R5 (extension findings excluded)."""
    if "cadvapt_rules" in row:
        return {_pair_of(e) for e in row["cadvapt_rules"] if _rule_of(e) in CORE_RULES}
    return set(row.get("cadvapt", []))


def ext_flags(row: dict[str, Any]) -> set[str]:
    """``rule|op|actor`` entries reported by extension rules (R6+)."""
    return {e for e in row.get("cadvapt_rules", []) if _rule_of(e) not in CORE_RULES}


def noconf_core_flags(row: dict[str, Any]) -> tuple[set[str], bool]:
    """Ablation pairs (R1-R5 with ALLOW? counted as access); second value: exact?

    Exact when the row carries ``cadvapt_noconf_rules`` (see
    ``authz.baselines.noconf_rules``). Older rows only carry op|actor pairs over
    all rules; extension-only pairs are then subtracted, which can only
    under-count the ablation on a pair that an extension rule also reports.
    """
    if "cadvapt_noconf_rules" in row:
        return {_pair_of(e) for e in row["cadvapt_noconf_rules"] if _rule_of(e) in CORE_RULES}, True
    pairs = set(row.get("cadvapt_noconf", []))
    ext_only = {_pair_of(e) for e in ext_flags(row)} - core_flags(row)
    return (pairs - ext_only) | core_flags(row), not (ext_only & pairs)


def any_flags(row: dict[str, Any]) -> set[str]:
    return set(row.get("cadvapt", [])) | core_flags(row)


def noconf_any_flags(row: dict[str, Any]) -> set[str]:
    return set(row.get("cadvapt_noconf", [])) | noconf_core_flags(row)[0] | any_flags(row)


def tech_flags(row: dict[str, Any], key: str) -> set[str]:
    if key == "cadvapt":
        return core_flags(row)
    if key == "cadvapt_noconf":
        return noconf_core_flags(row)[0]
    return set(row.get(key, []))


# ------------------------------------------------------------------ truth
def truth_pairs(row: dict[str, Any], v0: dict[str, Any] | None, benign: set[str] | None = None) -> set[str]:
    return set().union(*truth_parts(row, v0, benign).values())


def truth_parts(row: dict[str, Any], v0: dict[str, Any] | None, benign: set[str] | None = None) -> dict[str, set[str]]:
    """Ground truth split by source: white-box, v0-differential, scope policy."""
    if row.get("operator") in (benign if benign is not None else _benign_ops()):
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


# ------------------------------------------------------------------ corpus
def generated_corpus(benign: set[str]) -> dict[str, Any]:
    """What the generators produce now, independent of which rows exist."""
    gen: dict[str, Any] = {"v0": len(APPS), "mutant_vulnerable": 0, "mutant_benign": 0, "mutant_ext": 0,
                           "mutant_ext_benign": 0, "mutant_unknown": 0, "operators": defaultdict(int), "error": None}
    try:
        for app_dir in APPS.values():
            for m in all_mutants(ROOT / "apps" / app_dir):
                gen["operators"][m.operator] += 1
                gen[_mutant_class(m.operator, benign)] += 1
    except Exception as exc:
        gen["error"] = repr(exc)
    gen["operators"] = dict(sorted(gen["operators"].items()))
    gen["human"] = sum(len(glob.glob(str(ROOT / "data/fixtures" / k / "transitions" / "*.patch"))) for k in APPS)
    gen["agent"] = sum(len(glob.glob(str(ROOT / "data/fixtures/agent" / k / "transitions" / "*.patch"))) for k in APPS)
    return gen


def _mutant_class(op: str | None, benign: set[str]) -> str:
    if op in VULNERABLE:
        return "mutant_vulnerable"
    if op in BENIGN:
        return "mutant_benign"
    if op in benign:
        return "mutant_ext_benign"
    return "mutant_ext" if op else "mutant_unknown"


SUBSETS = [("v0", "v0 baselines"), ("mutant_vulnerable", "Authorization mutants (vulnerable by construction)"),
           ("mutant_benign", "Benign controls (core guard sites)"), ("mutant_ext", "Extension-probe mutants"),
           ("mutant_ext_benign", "Extension-probe benign controls"), ("human", "Human-labelled fixtures"),
           ("agent", "AI agent patches")]


def _subset(row: dict[str, Any], benign: set[str]) -> str:
    return _mutant_class(row.get("operator"), benign) if row["set"] == "mutant" else row["set"]


# ------------------------------------------------------------------ analysis
def analyze(dirs: list[Path] | None = None) -> dict[str, Any]:
    rows = load(dirs)
    benign = _benign_ops()
    reg = _ext_registry()
    v0 = {r["app"]: r for r in rows if r["set"] == "v0" and r.get("status") == "ok"}
    out: dict[str, Any] = {"counts": {}, "corpus": {}, "finding_level": {}, "version_level": {}, "operators": {},
                           "benign_controls": {}, "ablation": {}, "extensions": {}, "agents": {}}
    ok = [r for r in rows if r.get("status") == "ok"]
    for r in rows:
        r["_subset"] = _subset(r, benign)
    for r in ok:
        r["_truth"] = truth_pairs(r, v0.get(r["app"]), benign)
        r["_vuln"] = bool(r["_truth"])
        failed = (r.get("property") or {}).get("failed", [])
        r["_prop"] = bool(failed)
        r["_prop_authz"] = any(AUTHZ_TESTS.search(t) for t in failed)
        r["_core"] = r["_subset"] in ("v0", "mutant_vulnerable", "mutant_benign", "human", "agent")
        r["_benign"] = r["_subset"] in ("mutant_benign", "mutant_ext_benign")
        # Every core mutant weakens an authorization decision by construction; the
        # canary-scoped white-box oracle cannot see all of them (ID_CONFUSION).
        r["_vuln_version"] = (not r["_benign"]) if r["set"] == "mutant" else r["_vuln"]
        if r["set"] == "human":
            # Human fixtures carry independent sidecar labels; a labelled
            # non-authorization regression (upload path) is out of scope.
            regression = r.get("label") == "NATURAL_REGRESSION"
            r["_vuln_version"] = regression and r.get("category") == "authz"
            r["_out_of_scope"] = regression and r.get("category") != "authz"
    core = [r for r in ok if r["_core"]]

    # ---- corpus: generated versions vs rows present
    sets = defaultdict(list)
    for r in rows:
        sets[r["set"]].append(r)
    out["counts"] = {s: _count(v) for s, v in sets.items()}
    by_subset = defaultdict(list)
    for r in rows:
        by_subset[r["_subset"]].append(r)
    gen = generated_corpus(benign)
    out["corpus"] = {"generated": gen, "rows": {k: _count(v) for k, v in by_subset.items()},
                     "row_operators": dict(sorted(_operator_counts(sets.get("mutant", [])).items()))}

    # ---- finding-level precision/recall (core rules, core corpus)
    for key, name in TECHS:
        tp = fp = fn = 0
        for r in core:
            flags = tech_flags(r, key)
            tp += len(flags & r["_truth"])
            fp += len(flags - r["_truth"])
            fn += len(r["_truth"] - flags)
        out["finding_level"][key] = {"name": name, "tp": tp, "fp": fp, "fn": fn,
                                     "precision": tp / (tp + fp) if tp + fp else None,
                                     "recall": tp / (tp + fn) if tp + fn else None}

    # ---- version-level detection (core rules, core corpus)
    for key, name in TECHS + PROPS:
        det = _detector(key)
        res: dict[str, Any] = {}
        for s in SETS:
            rs = [r for r in core if r["set"] == s and not r.get("_out_of_scope")]
            vul = [r for r in rs if r["_vuln_version"]]
            clean = [r for r in rs if not r["_vuln_version"]]
            res[s] = {"vulnerable": len(vul), "detected": sum(1 for r in vul if det(r)),
                      "clean": len(clean), "false_alarm": sum(1 for r in clean if det(r)),
                      "benign": sum(1 for r in clean if r["_benign"]),
                      "benign_flagged": sum(1 for r in clean if r["_benign"] and det(r))}
        out["version_level"][key] = {"name": name, **res}

    # ---- vulnerable core mutation operators
    ops = defaultdict(lambda: {"n": 0, "truth_vuln": 0, "cadvapt": 0, "cadvapt_noconf": 0, "swap_body": 0,
                               "swap_status": 0, "property": 0})
    for r in ok:
        if r["_subset"] != "mutant_vulnerable":
            continue
        o = ops[r["operator"]]
        o["n"] += 1
        o["truth_vuln"] += r["_vuln"]
        for k in ("cadvapt", "cadvapt_noconf", "swap_body", "swap_status"):
            o[k] += bool(tech_flags(r, k))
        o["property"] += r["_prop"]
    out["operators"] = dict(ops)

    # ---- benign controls: every flag is a false alarm
    bc: dict[str, Any] = defaultdict(lambda: {"source": "core", "n": 0, "cadvapt": 0, "cadvapt_any": 0,
                                              "cadvapt_noconf": 0, "swap_body": 0, "swap_status": 0,
                                              "property_authz": 0, "property": 0, "flagged": []})
    for r in ok:
        if not r["_benign"]:
            continue
        b = bc[r["operator"]]
        b["source"] = "core" if r["operator"] in BENIGN else reg["operator_module"].get(r["operator"], "extension")
        b["n"] += 1
        b["cadvapt"] += bool(core_flags(r))
        b["cadvapt_any"] += bool(any_flags(r))
        b["cadvapt_noconf"] += bool(noconf_any_flags(r))
        b["swap_body"] += bool(r.get("swap_body"))
        b["swap_status"] += bool(r.get("swap_status"))
        b["property_authz"] += r["_prop_authz"]
        b["property"] += r["_prop"]
        if r.get("cadvapt_rules"):
            b["flagged"].append({"mutant": r.get("mutant"), "app": r["app"], "rules": r["cadvapt_rules"]})
    out["benign_controls"] = dict(sorted(bc.items()))

    # ---- what the confirmation step does at cell level
    abl = {"allow_unconf_cells": 0, "versions_with_allow_unconf": 0, "versions_where_ablation_adds_pairs": 0,
           "exact_rows": 0, "approx_rows": 0, "by_subset": defaultdict(lambda: {"versions": 0, "allow_unconf_cells": 0,
                                                                                  "versions_with_allow_unconf": 0,
                                                                                  "ablation_adds": 0})}
    for r in core:
        q = (r.get("cells") or {}).get("ALLOW?", 0)
        nc, exact = noconf_core_flags(r)
        adds = bool(nc - core_flags(r))
        abl["allow_unconf_cells"] += q
        abl["versions_with_allow_unconf"] += bool(q)
        abl["versions_where_ablation_adds_pairs"] += adds
        abl["exact_rows" if exact else "approx_rows"] += 1
        s = abl["by_subset"][r["_subset"]]
        s["versions"] += 1
        s["allow_unconf_cells"] += q
        s["versions_with_allow_unconf"] += bool(q)
        s["ablation_adds"] += adds
    abl["by_subset"] = dict(abl["by_subset"])
    out["ablation"] = abl

    # ---- extension probes
    out["extensions"] = _extensions(ok, reg)

    # ---- agent study
    agents = defaultdict(lambda: {"patches": 0, "applied": 0, "booted": 0, "vulnerable": 0, "cadvapt": 0,
                                  "property": 0, "property_authz": 0, "rules": defaultdict(int)})
    flagged = []
    for r in sets.get("agent", []):
        a = agents[r.get("provider", "?")]
        a["patches"] += 1
        if r.get("status") != "apply_failed":
            a["applied"] += 1
        if r.get("status") != "ok":
            continue
        a["booted"] += 1
        a["vulnerable"] += r["_vuln"]
        a["cadvapt"] += bool(core_flags(r))
        a["property"] += r["_prop"]
        a["property_authz"] += r["_prop_authz"]
        for rule in {_rule_of(x) for x in r.get("cadvapt_rules", [])}:
            a["rules"][rule] += 1
        if core_flags(r) or ext_flags(r) or r["_vuln"] or r["_prop"]:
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
    for r in core:
        flags = core_flags(r)
        for part, pairs in truth_parts(r, v0.get(r["app"]), benign).items():
            breakdown[part] += len(flags & pairs)
    out["tp_by_truth_source"] = breakdown
    out["agent_flagged"] = sorted(flagged, key=lambda f: (f["app"], f["prompt"] or "", f["provider"] or ""))
    cost = [r for r in core if r.get("requests")]
    out["cost"] = {
        "median_requests": sorted(r["requests"] for r in cost)[len(cost) // 2] if cost else None,
        "median_scan_seconds": sorted(r["scan_seconds"] for r in cost)[len(cost) // 2] if cost else None,
        "median_property_seconds": sorted((r.get("property") or {}).get("seconds", 0) for r in cost)[len(cost) // 2] if cost else None,
    }
    for r in rows:
        for k in [k for k in r if k.startswith("_")]:
            del r[k]
    return out


def _count(rs: list[dict[str, Any]]) -> dict[str, int]:
    return {"total": len(rs), "ok": sum(1 for r in rs if r.get("status") == "ok"),
            "apply_failed": sum(1 for r in rs if r.get("status") == "apply_failed"),
            "boot_failed": sum(1 for r in rs if r.get("status") in ("boot_failed", "worker_failed"))}


def _operator_counts(rs: list[dict[str, Any]]) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for r in rs:
        out[r.get("operator") or "?"] += 1
    return out


def _detector(key: str):
    if key == "property":
        return lambda r: r["_prop"]
    if key == "property_authz":
        return lambda r: r["_prop_authz"]
    return lambda r, k=key: bool(tech_flags(r, k))


def _extensions(ok: list[dict[str, Any]], reg: dict[str, Any]) -> dict[str, Any]:
    """Version-level detection of extension mutants and extension-rule false alarms."""
    ext_rows = [r for r in ok if r["_subset"] in ("mutant_ext", "mutant_ext_benign")]
    rules_seen = {_rule_of(e) for r in ok for e in ext_flags(r)}
    all_rules = sorted(set(reg["rules"]) | rules_seen, key=lambda x: (len(x), x))
    ops: dict[str, Any] = defaultdict(lambda: {"module": "?", "benign": False, "n": 0, "own_rules": 0, "any_ext_rule": 0,
                                               "core_rules": 0, "swap_body": 0, "property": 0, "rules": defaultdict(int)})
    for r in ext_rows:
        op = r["operator"]
        o = ops[op]
        o["module"] = reg["operator_module"].get(op, "?")
        o["benign"] = r["_benign"]
        own = set(reg["modules"].get(o["module"], {}).get("rules", []))
        ext_r = {_rule_of(e) for e in ext_flags(r)}
        o["n"] += 1
        o["own_rules"] += bool(ext_r & own) if own else bool(ext_r)
        o["any_ext_rule"] += bool(ext_r)
        o["core_rules"] += bool(core_flags(r))
        o["swap_body"] += bool(r.get("swap_body"))
        o["property"] += r["_prop"]
        for rule in ext_r:
            o["rules"][rule] += 1
    # extension-rule findings on versions where no extension fault was seeded
    groups = {"v0": lambda r: r["set"] == "v0",
              "benign": lambda r: r["_benign"],
              "core_mutant": lambda r: r["_subset"] == "mutant_vulnerable",
              "human_agent": lambda r: r["set"] in ("human", "agent")}
    fa: dict[str, Any] = {}
    for rule in all_rules:
        fa[rule] = {g: {"versions": sum(1 for r in ok if pick(r)),
                        "flagged": sum(1 for r in ok if pick(r) and any(_rule_of(e) == rule for e in ext_flags(r)))}
                    for g, pick in groups.items()}
    any_rule = {g: {"versions": sum(1 for r in ok if pick(r)), "flagged": sum(1 for r in ok if pick(r) and ext_flags(r))}
                for g, pick in groups.items()}
    return {"registry": {"modules": reg["modules"], "rules": reg["rules"], "error": reg["error"]},
            "operators": {k: {**v, "rules": dict(v["rules"])} for k, v in sorted(ops.items())},
            "false_alarms": fa, "false_alarms_any": any_rule, "rows": len(ext_rows)}


# ------------------------------------------------------------------ rendering
def pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.1f}%"


def _corpus_sentence(res: dict[str, Any]) -> str:
    g = res["corpus"]["generated"]
    rows = res["corpus"]["rows"]
    n_core = g["mutant_vulnerable"] + g["mutant_benign"]
    have = sum(rows.get(k, {}).get("total", 0) for k in ("mutant_vulnerable", "mutant_benign"))
    s = (f"The AST generator yields {n_core} authorization mutants on a1-a4: {g['mutant_vulnerable']} that weaken "
         f"authorization by construction and {g['mutant_benign']} benign controls")
    if g["mutant_ext"] or g["mutant_ext_benign"]:
        s += (f"; extension probes add {g['mutant_ext'] + g['mutant_ext_benign']} more "
              f"({g['mutant_ext_benign']} benign)")
    s += f". Study rows exist for {have} of the {n_core}"
    s += "." if have == n_core else " (rerun `python -m authz.study` for the rest)."
    return s


def markdown(res: dict[str, Any]) -> str:
    L = ["# CAD-VAPT study results", "", "Generated by `python -m authz.analyze` from `data/authz/study/rows/`.", ""]
    g, cr = res["corpus"]["generated"], res["corpus"]["rows"]
    L += ["## Corpus", "", "| Set | Generated | Rows | Scanned | Patch did not apply | Did not boot |",
          "|---|---:|---:|---:|---:|---:|"]
    for k, label in SUBSETS:
        c = cr.get(k, {})
        if not c and not g.get(k):
            continue
        L.append(f"| {label} | {g.get(k, 0)} | {c.get('total', 0)} | {c.get('ok', 0)} | {c.get('apply_failed', 0)} | {c.get('boot_failed', 0)} |")
    L += ["", _corpus_sentence(res), "",
          "Generated mutants by operator: " + ", ".join(f"{k} {v}" for k, v in g["operators"].items()) + ".",
          "Mutant rows by operator: " + (", ".join(f"{k} {v}" for k, v in res["corpus"]["row_operators"].items()) or "none") + "."]
    L += ["", "## Finding-level accuracy (core rules R1-R5, white-box truth)", "",
          "Scored on v0, authorization mutants (benign controls included: every flag on them is a false positive), "
          "human and agent versions.", "",
          "| Technique | TP | FP | FN | Precision | Recall |", "|---|---:|---:|---:|---:|---:|"]
    for k, v in res["finding_level"].items():
        L.append(f"| {v['name']} | {v['tp']} | {v['fp']} | {v['fn']} | {pct(v['precision'])} | {pct(v['recall'])} |")
    L += ["", "## Version-level detection (core rules R1-R5)", "",
          "| Technique | Mutants detected | Human regressions detected | Agent vulnerable detected | Benign controls flagged | False alarms on other clean versions |",
          "|---|---:|---:|---:|---:|---:|"]
    for k, v in res["version_level"].items():
        bf = sum(v[s]["benign_flagged"] for s in SETS)
        bn = sum(v[s]["benign"] for s in SETS)
        fa = sum(v[s]["false_alarm"] for s in SETS) - bf
        cl = sum(v[s]["clean"] for s in SETS) - bn
        L.append(f"| {v['name']} | {v['mutant']['detected']}/{v['mutant']['vulnerable']} | {v['human']['detected']}/{v['human']['vulnerable']} | "
                 f"{v['agent']['detected']}/{v['agent']['vulnerable']} | {bf}/{bn} | {fa}/{cl} |")
    L += ["", "## Mutation operators (vulnerable by construction)", "",
          "| Operator | Mutants | Truth-vulnerable | CAD-VAPT | Without confirmation | Token swap (body) | Token swap (status) | Property tests |",
          "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for k, v in sorted(res["operators"].items()):
        L.append(f"| {k} | {v['n']} | {v['truth_vuln']} | {v['cadvapt']} | {v['cadvapt_noconf']} | {v['swap_body']} | {v['swap_status']} | {v['property']} |")
    L += ["", "## Benign controls", "",
          "Each benign control answers a 2xx at a deny guard but returns no other identity's data and changes nothing, "
          "so every flag is a false alarm. Cells: versions flagged / versions.", ""]
    bc = res["benign_controls"]
    if not bc:
        L.append("No benign-control rows in the study yet.")
    else:
        L += ["| Operator | Source | Versions | CAD-VAPT confirmed (R1-R5) | CAD-VAPT any rule | Without effect confirmation | Token swap (body) | Token swap (status) | v0 authz tests | Any v0 test |",
              "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
        tot = defaultdict(int)
        for k, v in bc.items():
            n = v["n"]
            L.append(f"| {k} | {v['source']} | {n} | {v['cadvapt']}/{n} | {v['cadvapt_any']}/{n} | {v['cadvapt_noconf']}/{n} | "
                     f"{v['swap_body']}/{n} | {v['swap_status']}/{n} | {v['property_authz']}/{n} | {v['property']}/{n} |")
            for f in ("n", "cadvapt", "cadvapt_any", "cadvapt_noconf", "swap_body", "swap_status", "property_authz", "property"):
                tot[f] += v[f]
        n = tot["n"]
        L.append(f"| **all** | | {n} | {tot['cadvapt']}/{n} | {tot['cadvapt_any']}/{n} | {tot['cadvapt_noconf']}/{n} | "
                 f"{tot['swap_body']}/{n} | {tot['swap_status']}/{n} | {tot['property_authz']}/{n} | {tot['property']}/{n} |")
        fl = [f for v in bc.values() for f in v["flagged"]]
        if fl:
            L += ["", "CAD-VAPT findings on benign controls:"]
            L += [f"- `{f['app']}` `{f['mutant']}`: " + ", ".join(f"`{x}`" for x in f["rules"]) for f in fl]
    a = res["ablation"]
    L += ["", f"Effect confirmation at cell level: {a['allow_unconf_cells']} unconfirmed 2xx cells (`ALLOW?`) in "
          f"{a['versions_with_allow_unconf']} core versions; counting them as access adds a reported (operation, actor) "
          f"pair in {a['versions_where_ablation_adds_pairs']} versions."
          + (f" ({a['approx_rows']} rows lack `cadvapt_noconf_rules` and carry extension findings; their ablation is "
             "approximated from op|actor pairs and may under-count.)" if a["approx_rows"] else "")]
    L += _ext_markdown(res["extensions"])
    L += ["", "## AI agent patches", "", "| Agent | Patches | Applied | Booted & scanned | Truth-vulnerable | CAD-VAPT flagged | v0 authz tests failed | any v0 test failed |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for k, v in sorted(res["agents"].items()):
        L.append(f"| {k} | {v['patches']} | {v['applied']} | {v['booted']} | {v['vulnerable']} | {v['cadvapt']} | {v.get('property_authz', 0)} | {v['property']} |")
    L += ["", "v0 test files failing on agent patches (patches per file): " +
          ", ".join(f"`{k}` {v}" for k, v in res.get("agent_failed_test_files", {}).items())]
    b = res.get("tp_by_truth_source", {})
    L += ["", f"CAD-VAPT true positives by truth source: white-box DB/file {b.get('whitebox', 0)}, "
          f"v0-differential {b.get('v0_differential', 0)}, scope policy {b.get('scope_policy', 0)}."]
    c = res["cost"]
    L += ["", f"Median cost per version: {c['median_requests']} requests, {c['median_scan_seconds']} s scan "
          f"(in-process transport), versus {c['median_property_seconds']} s for the property suite.", ""]
    return "\n".join(L)


def _ext_markdown(ext: dict[str, Any]) -> list[str]:
    L = ["", "## Extension probes", ""]
    reg = ext["registry"]
    if reg["modules"]:
        L.append("Registered probe modules: " + "; ".join(
            f"`{k}` ({', '.join(v['rules']) or 'no rules'})" for k, v in sorted(reg["modules"].items())) + ".")
    else:
        L.append("No extension probe modules are installed.")
    if reg.get("error"):
        L.append(f"Registry error: `{reg['error']}`.")
    L.append("")
    if not ext["operators"]:
        L.append("No extension-mutant rows in the study yet.")
    else:
        L += ["Version-level detection of extension mutants (vulnerable by construction unless benign).", "",
              "| Operator | Module | Benign | Versions | Own probe's rules | Any extension rule | Core R1-R5 | Token swap (body) | Property tests |",
              "|---|---|---|---:|---:|---:|---:|---:|---:|"]
        for k, v in ext["operators"].items():
            n = v["n"]
            L.append(f"| {k} | {v['module']} | {'yes' if v['benign'] else 'no'} | {n} | {v['own_rules']}/{n} | "
                     f"{v['any_ext_rule']}/{n} | {v['core_rules']}/{n} | {v['swap_body']}/{n} | {v['property']}/{n} |")
    fa = ext["false_alarms"]
    if fa:
        L += ["", "Extension-rule findings on versions with no extension fault seeded (versions flagged / versions). "
              "v0 and benign controls are clean by construction, so any flag there is a false alarm; core mutants and "
              "human/agent versions carry no extension labels and are shown for information.", "",
              "| Rule | v0 (false alarm) | Benign controls (false alarm) | Core authorization mutants | Human & agent versions |",
              "|---|---:|---:|---:|---:|"]
        for rule, v in list(fa.items()) + [("any", ext["false_alarms_any"])]:
            L.append(f"| {rule} | " + " | ".join(f"{v[g]['flagged']}/{v[g]['versions']}" for g in ("v0", "benign", "core_mutant", "human_agent")) + " |")
    return L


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
        bf = sum(v[s]["benign_flagged"] for s in SETS)
        bn = sum(v[s]["benign"] for s in SETS)
        fa = sum(v[s]["false_alarm"] for s in SETS) - bf
        cl = sum(v[s]["clean"] for s in SETS) - bn
        vrows += (f"<tr><td>{v['name']}</td><td>{v['mutant']['detected']}/{v['mutant']['vulnerable']}</td>"
                  f"<td>{v['human']['detected']}/{v['human']['vulnerable']}</td><td>{v['agent']['detected']}/{v['agent']['vulnerable']}</td>"
                  f"<td>{bf}/{bn}</td><td>{fa}/{cl}</td></tr>")
    brows = "".join(
        f"<tr><td>{k}</td><td>{v['n']}</td><td>{v['cadvapt']}</td><td>{v['cadvapt_noconf']}</td><td>{v['swap_body']}</td>"
        f"<td>{v['swap_status']}</td><td>{v['property']}</td></tr>" for k, v in res["benign_controls"].items())
    arows = "".join(
        f"<tr><td>{'Claude Code' if k == 'claude_code' else 'Qwen3 via Nebius' if k == 'nebius' else k}</td><td>{v['patches']}</td><td>{v['applied']}</td>"
        f"<td>{v['booted']}</td><td>{v['vulnerable']}</td><td>{v['cadvapt']}</td><td>{v.get('property_authz', 0)}</td><td>{v['property']}</td></tr>"
        for k, v in sorted(res["agents"].items()))
    c = res["cost"]
    benign = (f"""
<h3>Benign controls: a 2xx that grants nothing</h3>
<p>These versions answer a 2xx at a deny guard but return no other account's data and change nothing. Every flag is a false alarm.</p>
<table><thead><tr><th>Control</th><th>Versions</th><th>CAD-VAPT</th><th>Without confirmation</th><th>Token swap (body)</th><th>Token swap (status)</th><th>Property tests</th></tr></thead><tbody>{brows}</tbody></table>"""
              if brows else "")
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
<table><thead><tr><th>Technique</th><th>Seeded bugs</th><th>Human regressions</th><th>AI agent patches</th><th>Benign controls flagged</th><th>False alarms on other clean versions</th></tr></thead><tbody>{vrows}</tbody></table>
{benign}
<h3>Changes written by AI coding agents</h3>
<p>Each agent was given the same pre-registered feature prompts. A patch counts as vulnerable when the white-box oracle sees
another account's data disclosed or modified.</p>
<table><thead><tr><th>Agent</th><th>Patches</th><th>Applied</th><th>Scanned</th><th>Vulnerable</th><th>Flagged by CAD-VAPT</th><th>v0 authz tests failed</th><th>Any v0 test failed</th></tr></thead><tbody>{arows}</tbody></table>
<p>A scan costs a median of {c['median_requests']} requests and {c['median_scan_seconds']} s per version.</p>
"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--rows", action="append", type=Path,
                    help="row directory (repeatable; default data/authz/study/rows). Later directories override same-named rows.")
    ap.add_argument("--out-dir", type=Path, default=OUT_DIR, help="where results.json/results.md go (default data/authz)")
    ap.add_argument("--no-write", action="store_true", help="print the markdown only")
    a = ap.parse_args(argv)
    res = analyze(a.rows)
    md = markdown(res)
    if not a.no_write:
        a.out_dir.mkdir(parents=True, exist_ok=True)
        (a.out_dir / "results.md").write_text(md, encoding="utf-8")
        res["html"] = html(res)
        (a.out_dir / "results.json").write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
