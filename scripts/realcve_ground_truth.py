"""Freeze the ground truth of the real-advisory benchmark (docs/PREREG_REALCVE.md).

Input: GitHub reviewed advisories saved as data/realcve/adv_<cwe>.json. No package is downloaded.
Output: data/realcve/ground_truth.json, never overwritten; its sha256 is checked before a scan.
"""

from __future__ import annotations

import collections
import glob
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "realcve" / "ground_truth.json"
PACKAGES = ("open-webui", "praisonai-platform", "langflow")
OPERATION = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE)\b[\s`*\"']{1,4}(?:https?://[^/\s]+)?(/[A-Za-z0-9_\-/{}<>:.$]+)")


def normalise(path: str) -> str:
    """Path template with every parameter written ``{}`` so advisory and OpenAPI names compare equal."""
    parts = []
    for seg in path.rstrip("/.:").split("/"):
        is_param = bool(re.search(r"[{}<>$]", seg) or seg.startswith(":") or re.fullmatch(r"[0-9a-f\-]{8,}|\d+", seg))
        parts.append("{}" if is_param else seg)
    return "/".join(parts)


def load_advisories() -> dict[str, dict]:
    found: dict[str, dict] = {}
    for name in sorted(glob.glob(str(ROOT / "data" / "realcve" / "adv_*.json"))):
        for adv in json.loads(Path(name).read_text(encoding="utf-8")):
            found[adv["ghsa_id"]] = adv
    return found


def entry(adv: dict, package: str) -> dict:
    vuln = next(v for v in adv["vulnerabilities"] if v["package"]["name"].lower() == package)
    ops = sorted({f"{m} {normalise(p)}" for m, p in OPERATION.findall(adv.get("description") or "")})
    text = adv["summary"].lower()
    reason = None
    if adv.get("withdrawn_at") or text.startswith(("withdrawn", "duplicate")):
        reason = "withdrawn or duplicate"
    elif not vuln["first_patched_version"]:
        reason = "no patched version"
    elif not ops:
        reason = "advisory names no HTTP operation"
    return {"ghsa": adv["ghsa_id"], "cve": adv.get("cve_id"), "package": package, "published": adv["published_at"][:10],
            "severity": adv["severity"], "cwes": [c["cwe_id"] for c in adv["cwes"]], "range": vuln["vulnerable_version_range"],
            "patched": vuln["first_patched_version"], "summary": adv["summary"], "operations": ops,
            "in_scope": reason is None, "excluded_because": reason}


def main() -> int:
    if OUT.exists():
        print("exists, not overwritten:", OUT)
    else:
        rows = [entry(a, p) for a in load_advisories().values() for p in PACKAGES
                if any(v["package"]["name"].lower() == p for v in a["vulnerabilities"])]
        rows.sort(key=lambda r: (r["package"], r["published"], r["ghsa"]))
        OUT.write_text(json.dumps(rows, indent=1), encoding="utf-8", newline="\n")
    rows = json.loads(OUT.read_text(encoding="utf-8"))
    print("sha256", hashlib.sha256(OUT.read_bytes()).hexdigest())
    print(collections.Counter((r["package"], r["in_scope"], r["excluded_because"]) for r in rows))
    pairs = collections.Counter((r["package"], r["patched"]) for r in rows if r["in_scope"])
    print("patched versions:", sorted(pairs.items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
