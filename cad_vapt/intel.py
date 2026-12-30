"""Real vulnerability intelligence for a project's own dependencies: NVD CVE API 2.0 and the CISA Known Exploited list.

    python -m cad_vapt.intel refresh [START END]        # download (default 2026-10-01 .. 2026-10-31), writes cad_vapt/data/cve_snapshot.json
    python -m cad_vapt.intel match --app-root path      # which snapshot CVEs affect the versions pinned in requirements

Nothing is hand-written: every record carries its NVD id, published date, CVSS (when NVD gives one), and the CPE version range NVD
publishes. A CVE is attached to a project only when its PINNED version falls inside that range (not a banner guess). The report says
what that does and does not prove: a version match means the package is in an affected range, not that the vulnerable code is reachable.
Only public vulnerability data is downloaded; nothing about the project is sent anywhere (the keyword is the package name).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

SNAPSHOT = Path(__file__).with_name("data") / "cve_snapshot.json"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# Packages a small Python web service typically pins. NVD keyword search is run once per name.
WATCH = ["fastapi", "starlette", "pyjwt", "uvicorn", "pydantic", "jinja2", "werkzeug", "flask", "django", "requests", "urllib3",
         "aiohttp", "cryptography", "sqlalchemy", "python-multipart", "httpx", "gunicorn", "pillow", "lxml", "pyyaml", "h11", "anyio",
         "setuptools", "pip", "certifi", "idna", "orjson", "itsdangerous", "click"]


def _get(url: str, timeout: int = 60) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "cad-vapt-intel/0.3 (public vulnerability data only)"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https endpoints above)
        return json.loads(r.read().decode("utf-8"))


def _cvss(metrics: dict) -> tuple[float | None, str]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, []):
            d = m.get("cvssData", {})
            if "baseScore" in d:
                return float(d["baseScore"]), d.get("baseSeverity") or m.get("baseSeverity", "")
    return None, ""


def _ranges(configs: list) -> list[dict]:
    out = []

    def walk(nodes):
        for n in nodes:
            for cm in n.get("cpeMatch", []):
                if not cm.get("vulnerable"):
                    continue
                parts = cm.get("criteria", "").split(":")
                if len(parts) < 6:
                    continue
                rng = {k: cm[k] for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding") if k in cm}
                out.append({"vendor": parts[3], "product": parts[4], "version": parts[5], **rng})
            walk(n.get("children", []))
    for c in configs:
        walk(c.get("nodes", []))
    return out


def refresh(start: str = "2026-10-01", end: str = "2026-10-31", out: Path = SNAPSHOT, log=print) -> dict:
    kev = _get(KEV)
    kev_in = [{"id": v["cveID"], "vendor": v.get("vendorProject"), "product": v.get("product"), "name": v.get("vulnerabilityName"),
               "added": v.get("dateAdded"), "ransomware": v.get("knownRansomwareCampaignUse")}
              for v in kev.get("vulnerabilities", []) if start <= v.get("dateAdded", "") <= end]
    kev_ids = {k["id"] for k in kev_in}
    log(f"CISA KEV: {len(kev_in)} entries added {start}..{end}")
    cves: dict[str, dict] = {}
    for i, kw in enumerate(WATCH):
        q = urllib.parse.urlencode({"keywordSearch": kw, "pubStartDate": f"{start}T00:00:00.000", "pubEndDate": f"{end}T23:59:59.999", "resultsPerPage": 200})
        for attempt in range(3):
            try:
                data = _get(f"{NVD}?{q}")
                break
            except Exception as exc:  # NVD rate-limits anonymous clients: back off and retry
                log(f"  {kw}: retry after {exc!r}")
                time.sleep(12)
        else:
            continue
        n = 0
        for item in data.get("vulnerabilities", []):
            c = item["cve"]
            ranges = [r for r in _ranges(c.get("configurations", [])) if r["product"].replace("_", "-") in (kw, kw.replace("python-", ""))]
            if not ranges:
                continue
            score, sev = _cvss(c.get("metrics", {}))
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            cves[c["id"]] = {"id": c["id"], "published": c.get("published", "")[:10], "package": kw, "cvss": score, "severity": sev, "summary": desc[:400],
                             "ranges": ranges, "in_kev": c["id"] in kev_ids, "url": f"https://nvd.nist.gov/vuln/detail/{c['id']}"}
            n += 1
        log(f"  {kw}: {data.get('totalResults', 0)} keyword hits, {n} with a CPE range for the package")
        time.sleep(6.5)
    snap = {"source": {"nvd": NVD, "kev": KEV}, "window": [start, end], "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "watch": WATCH, "kev_added": kev_in, "cves": sorted(cves.values(), key=lambda c: (-(c["cvss"] or 0), c["id"]))}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(snap, indent=1), encoding="utf-8")
    log(f"wrote {out}: {len(snap['cves'])} CVEs for watched packages, {len(kev_in)} KEV entries")
    return snap


def load(path: Path = SNAPSHOT) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _norm(n: str) -> str:
    return re.sub(r"[-_.]+", "-", n).lower()


def version_in(version: str, r: dict) -> bool:
    from packaging.version import InvalidVersion, Version

    try:
        v = Version(version)
        if r.get("version") not in ("*", "-", "") and "versionEndExcluding" not in r and "versionEndIncluding" not in r and "versionStartIncluding" not in r:
            return Version(r["version"]) == v
        if "versionStartIncluding" in r and v < Version(r["versionStartIncluding"]):
            return False
        if "versionStartExcluding" in r and v <= Version(r["versionStartExcluding"]):
            return False
        if "versionEndIncluding" in r and v > Version(r["versionEndIncluding"]):
            return False
        if "versionEndExcluding" in r and v >= Version(r["versionEndExcluding"]):
            return False
        return True
    except (InvalidVersion, KeyError):
        return False


def match(deps: dict[str, str], snap: dict | None = None) -> list[dict]:
    """deps: normalised package name -> pinned version ('' if not pinned). One finding per package, listing its worst CVEs."""
    snap = snap if snap is not None else load()
    by_pkg: dict[str, list[dict]] = {}
    for c in snap.get("cves", []):
        pkg = _norm(c["package"])
        ver = deps.get(pkg, "")
        if ver and any(version_in(ver, r) for r in c["ranges"]):
            by_pkg.setdefault(pkg, []).append(c)
    out = []
    for pkg, cs in by_pkg.items():
        ver = deps[pkg]
        cs.sort(key=lambda c: (not c.get("in_kev"), -(c.get("cvss") or 0), c["id"]))
        worst = cs[0]
        score = worst.get("cvss") or 0
        kev = any(c.get("in_kev") for c in cs)
        sev = "critical" if kev or score >= 9 else "high" if score >= 7 else "medium"
        fixes = []
        for c in cs:
            for r in c["ranges"]:
                if version_in(ver, r) and r.get("versionEndExcluding"):
                    fixes.append(r["versionEndExcluding"])
        fixed = max(fixes, key=lambda v: _vkey(v)) if fixes else "see NVD"
        top = "; ".join(f"{c['id']} (CVSS {c.get('cvss')})" for c in cs[:4])
        out.append({
            "kind": "cve-intel", "severity": sev, "key": f"cve:{pkg}=={ver}:{len(cs)}:{worst['id']}", "fixed": fixed, "cves": [c["id"] for c in cs],
            "title": f"{pkg}=={ver} is in the affected range of {len(cs)} CVE(s) published {snap.get('window', ['', ''])[0][:7]}" + (" incl. CISA KEV" if kev else ""),
            "detail": f"Worst: {top}. Upgrade to {fixed} or later clears the ones NVD ranges by version. A version match means the package is in an "
                      f"affected range, not that the vulnerable code is reachable from this app. Source: NVD CVE API 2.0.",
            "sources": [{"url": c["url"], "verified": True} for c in cs[:3]],
        })
    return out


def _vkey(v: str):
    from packaging.version import InvalidVersion, Version

    try:
        return Version(v)
    except InvalidVersion:
        return Version("0")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cad_vapt.intel")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("refresh")
    r.add_argument("start", nargs="?", default="2026-10-01")
    r.add_argument("end", nargs="?", default="2026-10-31")
    m = sub.add_parser("match")
    m.add_argument("--app-root", type=Path, default=Path.cwd())
    a = ap.parse_args(argv)
    if a.cmd == "refresh":
        refresh(a.start, a.end)
        return 0
    from cad_vapt.supply import parse_requirements

    snap = load()
    deps = parse_requirements(a.app_root)
    found = match(deps, snap)
    print(f"snapshot {snap.get('window')} fetched {snap.get('fetched_at')}: {len(snap.get('cves', []))} CVEs, {len(snap.get('kev_added', []))} KEV additions")
    print(f"{len(deps)} dependencies read from {a.app_root}; {len(found)} match")
    for f in found:
        print(f"  {f['severity'].upper():8} {f['title']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
