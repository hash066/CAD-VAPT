"""Command line: scan one version, diff two versions, or serve a target.

    python -m authz scan --target configs/targets/a1.yaml --out out.json
    python -m authz scan --target configs/targets/a1.yaml --base-url http://127.0.0.1:8000
    python -m authz diff --target configs/targets/a1.yaml --patch data/fixtures/a1/transitions/01-a1-p1-share.patch
    python -m authz serve-target --target configs/targets/a1.yaml --patch <file> --port 8000
    python -m authz ui --port 8765
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from authz.patches import apply_patch
from authz.target import Scope

ROOT = Path(__file__).resolve().parents[1]
_IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache", "*.db", "uploads")


def materialize(scope: Scope, patch: str | None, mutant: str | None = None) -> Path:
    """Copy the app tree to a temp dir and apply a patch or mutant."""
    dest = Path(tempfile.mkdtemp(prefix=f"cadvapt-{scope.name}-")) / "app-tree"
    shutil.copytree(scope.app_dir, dest, ignore=_IGNORE)
    if patch:
        ok, err = apply_patch(Path(patch), dest)
        if not ok:
            raise RuntimeError(f"patch does not apply: {err[:300]}")
    if mutant:
        from authz.mutate import apply_mutant

        apply_mutant(dest, mutant)
    return dest


def scan_inproc(scope: Scope, app_dir: Path) -> dict[str, Any]:
    from authz.engine import Scanner
    from authz.oracles import findings
    from authz.target import boot_inproc

    client, _app = boot_inproc(scope, app_dir)
    doc = _app.openapi()
    result = Scanner(scope, client, doc=doc).run()
    result["scope"] = {k: scope.raw.get(k) for k in ("privileged_paths", "public_paths")}
    result["findings"] = findings(result)
    return result


def scan_subprocess(target: str, app_dir: Path | None = None, patch: str | None = None, mutant: str | None = None,
                    timeout: int = 180) -> dict[str, Any]:
    """Scan in a child process so each version imports its own `app` package."""
    out = Path(tempfile.mkdtemp(prefix="cadvapt-out-")) / "scan.json"
    cmd = [sys.executable, "-m", "authz", "scan", "--target", target, "--out", str(out), "--quiet"]
    if app_dir:
        cmd += ["--app-dir", str(app_dir)]
    if patch:
        cmd += ["--patch", patch]
    if mutant:
        cmd += ["--mutant", mutant]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0 or not out.exists():
        return {"error": (proc.stderr or proc.stdout)[-2000:], "returncode": proc.returncode}
    return json.loads(out.read_text(encoding="utf-8"))


def cmd_scan(args: argparse.Namespace) -> int:
    scope = Scope.load(args.target)
    if args.base_url:
        from authz.engine import Scanner
        from authz.oracles import findings
        from authz.target import live_client

        client = live_client(args.base_url)
        result = Scanner(scope, client).run()
        result["scope"] = {k: scope.raw.get(k) for k in ("privileged_paths", "public_paths")}
        result["findings"] = findings(result)
    else:
        app_dir = Path(args.app_dir) if args.app_dir else None
        if args.patch or args.mutant:
            app_dir = materialize(scope, args.patch, args.mutant)
        result = scan_inproc(scope, app_dir or scope.app_dir)
    result["version"] = {"patch": args.patch, "mutant": args.mutant, "base_url": args.base_url}
    text = json.dumps(result, indent=1, default=str)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    if not args.quiet:
        print_summary(result)
    return 0


def print_summary(result: dict[str, Any]) -> None:
    s = result["stats"]
    print(f"{result['title']}: {len(result['operations'])} operations, {s['requests']} requests in {s['seconds']}s")
    print("  cells:", ", ".join(f"{k}={v}" for k, v in sorted(s["cells"].items())))
    if result.get("seed_failures"):
        print("  seed failures:", result["seed_failures"])
    if not result["findings"]:
        print("  no authorization findings")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper():8}] {f['rule']} {f['cwe']}  {f['title']}  (victims: {', '.join(f['victims']) or '-'})")


def cmd_diff(args: argparse.Namespace) -> int:
    from authz.oracles import diff

    parent = scan_subprocess(args.target, patch=args.parent_patch)
    child = scan_subprocess(args.target, patch=args.patch, mutant=args.mutant)
    for name, r in (("parent", parent), ("child", child)):
        if "error" in r:
            print(f"{name} scan failed:\n{r['error']}")
            return 2
    report = diff(parent, child)
    report["parent"], report["child"] = parent, child
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    print(f"verdict: {report['verdict']}  (+{len(report['added_ops'])} ops, {len(report['escalations'])} escalated cells)")
    for f in report["findings"]:
        mark = "NEW " if f["delta"] == "new" else "    "
        print(f"  {mark}[{f['severity'].upper():8}] {f['title']}")
    return 1 if report["verdict"] == "REGRESSION" and args.fail_on_regression else 0


def cmd_serve_target(args: argparse.Namespace) -> int:
    import uvicorn

    from authz.target import boot_inproc

    scope = Scope.load(args.target)
    app_dir = materialize(scope, args.patch, args.mutant) if (args.patch or args.mutant) else scope.app_dir
    _client, application = boot_inproc(scope, app_dir)
    print(f"serving {scope.title} from {app_dir} on http://127.0.0.1:{args.port}")
    uvicorn.run(application, host="127.0.0.1", port=args.port, log_level="warning")
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    import uvicorn

    from authz.server import build_app

    print(f"CAD-VAPT console on http://127.0.0.1:{args.port}")
    uvicorn.run(build_app(), host="127.0.0.1", port=args.port, log_level="warning")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="authz", description="Differential access-control matrix testing for REST APIs")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--target", required=True)
    s.add_argument("--app-dir")
    s.add_argument("--patch")
    s.add_argument("--mutant")
    s.add_argument("--base-url")
    s.add_argument("--out")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(fn=cmd_scan)
    d = sub.add_parser("diff")
    d.add_argument("--target", required=True)
    d.add_argument("--parent-patch")
    d.add_argument("--patch")
    d.add_argument("--mutant")
    d.add_argument("--out")
    d.add_argument("--fail-on-regression", action="store_true")
    d.set_defaults(fn=cmd_diff)
    t = sub.add_parser("serve-target")
    t.add_argument("--target", required=True)
    t.add_argument("--patch")
    t.add_argument("--mutant")
    t.add_argument("--port", type=int, default=8000)
    t.set_defaults(fn=cmd_serve_target)
    u = sub.add_parser("ui")
    u.add_argument("--port", type=int, default=8765)
    u.set_defaults(fn=cmd_ui)
    args = ap.parse_args(argv)
    return args.fn(args)
