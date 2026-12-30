"""Extension probes: more OWASP API classes on the same canary + effect-confirmation design.

The core engine (``authz.engine``) builds the access-control matrix for API1/API5.
Extension probes run *after* it, on the same seeded canaries, and must follow the
same discipline: a finding is reported only when its effect is observed, never
from a status code alone.

Contract for a probe module ``authz/ext/<name>.py``::

    NAME = "<name>"
    RULES = {"R6": ("CWE-213", "API3:2023", "one-line description"), ...}

    def run(scanner) -> dict:
        # scanner is a finished authz.engine.Scanner: identities logged in,
        # canaries seeded, matrix probed. Send requests ONLY via
        # scanner._send(actor, method, url, phase="<name>", **httpx_kwargs)
        # so they are traced and counted.
        return {"findings": [ExtFinding, ...], "stats": {...}}

    # optional: fault-injection operators for the study (ground truth)
    def mutants(app_dir: Path) -> list[authz.mutate.Mutant]: ...
    BENIGN = {"<OPERATOR>", ...}   # benign control operators (not vulnerable)

``ExtFinding`` is a dict with keys:
``rule, cwe, owasp, severity (critical|high|medium|low), op ("METHOD /path"),
actor, owner ("-" if none), title, detail, confirm (how the effect was observed),
trace (list of indices into scanner.trace)``.

A probe that raises is recorded as an error and does not break the scan.
Rule ids are reserved per module: exposure R6, massassign R7, inventory R8/R9,
authn R10/R11, references R12/R13.
"""

from __future__ import annotations

import importlib
import time
import traceback
from pathlib import Path
from typing import Any

PROBE_MODULES = ("exposure", "massassign", "inventory", "authn", "controls", "references")
V3_ONLY = {"references"}  # skipped by engines v1 and v2


def _load(name: str):
    try:
        return importlib.import_module(f"authz.ext.{name}")
    except ModuleNotFoundError as exc:
        if exc.name == f"authz.ext.{name}":
            return None  # probe not written yet
        raise


def modules() -> list:
    return [m for m in (_load(n) for n in PROBE_MODULES) if m is not None]


def run_all(scanner) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for mod in modules():
        if mod.NAME in V3_ONLY and scanner.engine != "v3":
            continue
        t0 = time.perf_counter()
        n0 = len(scanner.trace)
        try:
            res = mod.run(scanner) or {}
            out[mod.NAME] = {"findings": res.get("findings", []), "stats": res.get("stats", {}), "error": None}
        except Exception as exc:  # a broken probe must not break the matrix
            out[mod.NAME] = {"findings": [], "stats": {}, "error": f"{exc!r}\n{traceback.format_exc()[-1500:]}"}
        out[mod.NAME]["stats"]["requests"] = len(scanner.trace) - n0
        out[mod.NAME]["stats"]["seconds"] = round(time.perf_counter() - t0, 2)
    return out


def find_mutants(app_dir: Path) -> list:
    out: list = []
    for mod in modules():
        if hasattr(mod, "mutants"):
            out.extend(mod.mutants(Path(app_dir)))
    return out


def benign() -> set[str]:
    out: set[str] = set()
    for mod in modules():
        out |= set(getattr(mod, "BENIGN", set()))
    return out


def rules() -> dict[str, tuple[str, str, str]]:
    out: dict[str, tuple[str, str, str]] = {}
    for mod in modules():
        out.update(getattr(mod, "RULES", {}))
    return out
