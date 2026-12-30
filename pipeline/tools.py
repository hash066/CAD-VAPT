"""Optional Semgrep / OSV / ZAP runners. Skip if missing. Loopback ZAP only."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
A1_HEALTH = "http://127.0.0.1:8000/health"
ZAP_TARGET = "http://127.0.0.1:8000"


WhichFn = Callable[[str], str | None]
RunFn = Callable[..., subprocess.CompletedProcess[str]]
HealthFn = Callable[[str], bool]


@dataclass
class ToolResult:
    name: str
    available: bool
    skipped: bool
    reason: str
    duration_s: float
    finding_count: int
    raw_path: str | None

    def as_dict(self) -> dict:
        return asdict(self)


def _which(name: str) -> str | None:
    return shutil.which(name)


def _which_any(names: list[str], which_fn: WhichFn = _which) -> str | None:
    for name in names:
        found = which_fn(name)
        if found:
            return found
    return None


def _run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: float | None = 120.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


_HTTP_URL_RE = re.compile(r"https?://[^\s\"']+", re.IGNORECASE)


def _is_loopback_url(url: str) -> bool:
    if any(ord(ch) < 32 for ch in url):
        return False
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    return host in LOOPBACK_HOSTS


def zap_yaml_targets_ok(yaml_text: str) -> bool:
    """Every http(s) URL in the automation YAML must be loopback."""
    urls = _HTTP_URL_RE.findall(yaml_text)
    if not urls:
        return False
    return all(_is_loopback_url(u.rstrip("',")) for u in urls)


def a1_is_up(url: str = A1_HEALTH, health_fn: HealthFn | None = None) -> bool:
    if not _is_loopback_url(url):
        return False
    if health_fn is not None:
        return health_fn(url)
    try:
        with urllib.request.urlopen(url, timeout=2) as response:
            return 200 <= int(response.status) < 300
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return False


def _write_raw(path: Path, payload) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(payload, (dict, list)):
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    else:
        path.write_text(str(payload), encoding="utf-8")
    return str(path)


def _skipped(name: str, reason: str, *, available: bool = False, duration_s: float = 0.0) -> ToolResult:
    return ToolResult(
        name=name,
        available=available,
        skipped=True,
        reason=reason,
        duration_s=duration_s,
        finding_count=0,
        raw_path=None,
    )


def run_semgrep(
    app_root: Path,
    *,
    repo: Path,
    out_dir: Path,
    which_fn: WhichFn = _which,
    run_fn: RunFn = _run,
) -> ToolResult:
    name = "semgrep"
    binary = _which_any(["semgrep"], which_fn)
    if not binary:
        return _skipped(name, "semgrep not on PATH")
    rules = repo / "configs" / "semgrep" / "a1.yaml"
    if not rules.is_file():
        return _skipped(name, f"local ruleset missing: {rules}", available=True)
    raw = out_dir / "semgrep_a1.json"
    cmd = [
        binary,
        "--offline",
        "--metrics=off",
        "--disable-version-check",
        "--quiet",
        "--json",
        "--config",
        str(rules),
        str(app_root),
    ]
    t0 = time.perf_counter()
    try:
        version = run_fn([binary, "--version"], timeout=30.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _skipped(name, f"semgrep --version failed: {exc}", available=True)
    if version.returncode != 0:
        return _skipped(name, "semgrep --version failed", available=True)
    try:
        proc = run_fn(cmd, cwd=repo, timeout=180.0)
    except subprocess.TimeoutExpired:
        duration = time.perf_counter() - t0
        return _skipped(name, "semgrep timed out (offline local rules only)", available=True, duration_s=duration)
    except OSError as exc:
        duration = time.perf_counter() - t0
        return _skipped(name, f"semgrep scan failed to start: {exc}", available=True, duration_s=duration)
    duration = time.perf_counter() - t0
    payload: dict = {}
    stdout = proc.stdout or ""
    try:
        payload = json.loads(stdout) if stdout.strip() else {"returncode": proc.returncode, "stderr": proc.stderr}
    except json.JSONDecodeError:
        payload = {"returncode": proc.returncode, "stdout": stdout, "stderr": proc.stderr}
    findings = payload.get("results") if isinstance(payload, dict) else None
    count = len(findings) if isinstance(findings, list) else 0
    path = _write_raw(raw, payload)
    reason = "ok"
    if proc.returncode not in (0, 1):
        reason = (proc.stderr or "semgrep non-zero exit").strip()[:400] or f"exit {proc.returncode}"
    return ToolResult(
        name=name,
        available=True,
        skipped=False,
        reason=reason,
        duration_s=duration,
        finding_count=count,
        raw_path=path,
    )


def _osv_finding_count(payload) -> int:
    if not isinstance(payload, dict):
        return 0
    results = payload.get("results")
    if isinstance(results, list):
        total = 0
        for item in results:
            if not isinstance(item, dict):
                continue
            packages = item.get("packages") or []
            if isinstance(packages, list):
                for pkg in packages:
                    vulns = pkg.get("vulnerabilities") if isinstance(pkg, dict) else None
                    if isinstance(vulns, list):
                        total += len(vulns)
            vulns = item.get("vulnerabilities") or item.get("vulns")
            if isinstance(vulns, list):
                total += len(vulns)
        if total:
            return total
    vulns = payload.get("vulnerabilities") or payload.get("vulns")
    if isinstance(vulns, list):
        return len(vulns)
    return 0


def run_osv_scanner(
    app_root: Path,
    *,
    out_dir: Path,
    which_fn: WhichFn = _which,
    run_fn: RunFn = _run,
) -> ToolResult:
    name = "osv-scanner"
    binary = _which_any(["osv-scanner", "osv-scanner.exe"], which_fn)
    if not binary:
        return _skipped(name, "osv-scanner not on PATH")
    lockfile = None
    for candidate in ("requirements.txt", "poetry.lock", "Pipfile.lock"):
        path = app_root / candidate
        if path.is_file():
            lockfile = path
            break
    if lockfile is None:
        return _skipped(name, "no requirements.txt / lockfile under app-root", available=True)
    raw = out_dir / "osv_a1.json"
    t0 = time.perf_counter()
    try:
        version = run_fn([binary, "--version"], timeout=30.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _skipped(name, f"osv-scanner --version failed: {exc}", available=True)
    if version.returncode != 0:
        return _skipped(name, "osv-scanner --version failed", available=True)
    cmd = [binary, "--lockfile", str(lockfile), "--format", "json"]
    try:
        proc = run_fn(cmd, cwd=app_root, timeout=180.0)
    except subprocess.TimeoutExpired:
        duration = time.perf_counter() - t0
        return _skipped(name, "osv-scanner timed out", available=True, duration_s=duration)
    except OSError as exc:
        duration = time.perf_counter() - t0
        return _skipped(name, f"osv-scanner failed to start: {exc}", available=True, duration_s=duration)
    duration = time.perf_counter() - t0
    payload: dict | str
    stdout = proc.stdout or ""
    try:
        payload = json.loads(stdout) if stdout.strip() else {"returncode": proc.returncode, "stderr": proc.stderr}
    except json.JSONDecodeError:
        payload = {"returncode": proc.returncode, "stdout": stdout, "stderr": proc.stderr}
    count = _osv_finding_count(payload)
    path = _write_raw(raw, payload)
    # osv-scanner exits 1 when vulns exist; treat as ran.
    reason = "ok"
    if proc.returncode not in (0, 1):
        reason = (proc.stderr or f"exit {proc.returncode}").strip()[:400]
    return ToolResult(
        name=name,
        available=True,
        skipped=False,
        reason=reason,
        duration_s=duration,
        finding_count=count,
        raw_path=path,
    )


def run_zap(
    *,
    repo: Path,
    out_dir: Path,
    which_fn: WhichFn = _which,
    run_fn: RunFn = _run,
    health_fn: HealthFn | None = None,
    yaml_path: Path | None = None,
) -> ToolResult:
    name = "zap"
    binary = _which_any(["zap.bat", "zap.sh", "zap"], which_fn)
    if not binary:
        return _skipped(name, "zap.sh / zap.bat not on PATH")
    yaml_path = yaml_path or (repo / "configs" / "zap" / "a1-automation.yaml")
    if not yaml_path.is_file():
        return _skipped(name, f"ZAP yaml missing: {yaml_path}", available=True)
    yaml_text = yaml_path.read_text(encoding="utf-8")
    if not zap_yaml_targets_ok(yaml_text):
        return _skipped(name, "ZAP yaml is not pinned to 127.0.0.1/localhost", available=True)
    if not _is_loopback_url(ZAP_TARGET):
        return _skipped(name, "refusing non-loopback ZAP target", available=True)
    if not a1_is_up(A1_HEALTH, health_fn=health_fn):
        return _skipped(
            name,
            "A1 not listening on 127.0.0.1:8000/health (will not start ZAP)",
            available=True,
        )
    raw = out_dir / "zap_a1.json"
    cmd = [binary, "-cmd", "-autorun", str(yaml_path)]
    t0 = time.perf_counter()
    try:
        proc = run_fn(cmd, cwd=repo, timeout=300.0)
    except subprocess.TimeoutExpired:
        duration = time.perf_counter() - t0
        return _skipped(name, "ZAP timed out", available=True, duration_s=duration)
    except OSError as exc:
        duration = time.perf_counter() - t0
        return _skipped(name, f"ZAP failed to start: {exc}", available=True, duration_s=duration)
    duration = time.perf_counter() - t0
    payload = {
        "returncode": proc.returncode,
        "stdout": (proc.stdout or "")[-8000:],
        "stderr": (proc.stderr or "")[-4000:],
        "target": ZAP_TARGET,
    }
    report = None
    for candidate in (
        out_dir / "zap-retest.json",
        yaml_path.parent / "zap-retest.json",
    ):
        if candidate.is_file():
            report = candidate
            break
    count = 0
    if report is not None and report.is_file():
        try:
            parsed = json.loads(report.read_text(encoding="utf-8"))
            payload["report"] = parsed
            sites = parsed.get("site") if isinstance(parsed, dict) else None
            if isinstance(sites, list):
                for site in sites:
                    alerts = site.get("alerts") if isinstance(site, dict) else None
                    if isinstance(alerts, list):
                        count += len(alerts)
        except json.JSONDecodeError:
            payload["report_path"] = str(report)
    path = _write_raw(raw, payload)
    reason = "ok" if proc.returncode == 0 else (proc.stderr or f"exit {proc.returncode}").strip()[:400]
    return ToolResult(
        name=name,
        available=True,
        skipped=False,
        reason=reason or "ok",
        duration_s=duration,
        finding_count=count,
        raw_path=path,
    )


def run_optional_tools(
    *,
    app_root: Path,
    repo: Path | None = None,
    out_path: Path | None = None,
    which_fn: WhichFn = _which,
    run_fn: RunFn = _run,
    health_fn: HealthFn | None = None,
) -> dict:
    repo = (repo or _ROOT).resolve()
    app_root = app_root.resolve()
    out_path = out_path or (repo / "data" / "runs" / "tools_a1.json")
    out_dir = out_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    results = [
        run_semgrep(app_root, repo=repo, out_dir=out_dir, which_fn=which_fn, run_fn=run_fn),
        run_osv_scanner(app_root, out_dir=out_dir, which_fn=which_fn, run_fn=run_fn),
        run_zap(repo=repo, out_dir=out_dir, which_fn=which_fn, run_fn=run_fn, health_fn=health_fn),
    ]
    payload = {
        "app_root": str(app_root),
        "ethics": "ZAP only against 127.0.0.1:8000; Semgrep uses local configs/semgrep/a1.yaml offline; no internet scans.",
        "tools": [item.as_dict() for item in results],
    }
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    sidecar = out_path if out_path.name == "a1_tools.json" else (out_path.parent / "a1_tools.json")
    if sidecar.resolve() != out_path.resolve():
        sidecar.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    payload["out_path"] = str(out_path)
    payload["sidecar"] = str(sidecar)
    return payload


def write_tools_sidecar(payload: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Optional Semgrep/OSV/ZAP; skip if missing. Loopback only.")
    parser.add_argument("--app-root", type=Path, default=_ROOT / "apps" / "a1-notes-api")
    parser.add_argument("--repo", type=Path, default=_ROOT)
    parser.add_argument("--out", type=Path, default=_ROOT / "data" / "runs" / "tools_a1.json")
    args = parser.parse_args()
    payload = run_optional_tools(app_root=args.app_root, repo=args.repo.resolve(), out_path=args.out)
    print(f"wrote {args.out}")
    for item in payload["tools"]:
        state = "skipped" if item["skipped"] else "ran"
        print(f"{item['name']}: {state} ({item['reason']}) findings={item['finding_count']}")


if __name__ == "__main__":
    main()
