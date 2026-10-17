"""Finding normaliser stub. Dedup and tool adapters land in Weeks 5–7."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.schemas import Delta, Finding


def evidence_hash(tool: str, cwe: str, route: str, param: str | None, extra: str = "") -> str:
    blob = f"{tool}|{cwe}|{route}|{param or ''}|{extra}"
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def finding_from_dict(raw: dict[str, Any]) -> Finding:
    route = str(raw.get("route") or raw.get("path") or "unknown")
    cwe = str(raw.get("cwe") or "CWE-000")
    tool = str(raw.get("tool") or "unknown")
    param = raw.get("param")
    return Finding(
        tool=tool,
        cwe=cwe,
        route=route,
        param=None if param is None else str(param),
        evidence_hash=str(raw.get("evidence_hash") or evidence_hash(tool, cwe, route, param)),
        severity=raw.get("severity") or "medium",
    )


def normalise(raw_findings: list[dict[str, Any]]) -> list[Finding]:
    """Map heterogeneous tool dicts into Finding. Dedup is a no-op stub (identity)."""
    return [finding_from_dict(item) for item in raw_findings]


def empty_delta() -> Delta:
    return Delta()


def dump_findings(findings: list[Finding]) -> str:
    return json.dumps([f.model_dump() for f in findings], indent=2)
