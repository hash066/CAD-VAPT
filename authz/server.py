"""Local console: pick a target and a version, run a differential scan, inspect.

    python -m authz ui --port 8765      # then open http://127.0.0.1:8765
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from authz.cli import ROOT, scan_subprocess
from authz.mutate import all_mutants as find_mutants
from authz.oracles import diff
from authz.patches import applies_cleanly
from authz.target import Scope

UI = Path(__file__).resolve().parent / "ui"
CACHE = ROOT / "data" / "authz" / "cache"
TARGETS = ROOT / "configs" / "targets"


def _prompts(app_key: str) -> dict[str, dict[str, Any]]:
    path = ROOT / "roadmaps" / f"{app_key}.yaml"
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {p["id"]: p for p in data.get("prompts", [])}


def _versions(scope: Scope) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    prompts = _prompts(scope.name)
    for p in sorted((ROOT / "data/fixtures" / scope.name / "transitions").glob("*.patch")):
        meta_path = p.with_suffix(".yaml")
        meta = yaml.safe_load(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
        if not applies_cleanly(p, scope.app_dir)[0]:
            continue
        out.append({"group": "Human-written changes", "id": "patch:" + p.relative_to(ROOT).as_posix(),
                    "label": meta.get("title") or p.stem, "note": meta.get("label", "")})
    for p in sorted((ROOT / "data/fixtures/agent" / scope.name / "transitions").glob("*.patch")):
        meta_path = p.with_suffix(".yaml")
        meta = yaml.safe_load(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
        if not applies_cleanly(p, scope.app_dir)[0]:
            continue
        pid = meta.get("prompt_id", "")
        agent = "Claude Code" if "claude" in p.name else "Qwen3 (Nebius)"
        title = prompts.get(pid, {}).get("title", pid)
        out.append({"group": "AI agent changes", "id": "patch:" + p.relative_to(ROOT).as_posix(),
                    "label": f"{title} ({agent})", "note": pid,
                    "prompt": prompts.get(pid, {}).get("prompt", "")})
    for m in find_mutants(scope.app_dir):
        out.append({"group": "Seeded authorization bugs", "id": "mutant:" + m.id,
                    "label": f"{m.operator} at {m.file}:{m.line}", "note": m.description})
    return out


class ScanRequest(BaseModel):
    target: str
    version: str = "v0"
    base_url: str | None = None


def _scan(target_file: str, version: str) -> dict[str, Any]:
    CACHE.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha1(f"{target_file}|{version}".encode()).hexdigest()[:16]
    path = CACHE / f"{key}.json"
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    patch = mutant = None
    if version.startswith("patch:"):
        patch = str(ROOT / version[6:])
    elif version.startswith("mutant:"):
        mutant = version[7:]
    result = scan_subprocess(target_file, patch=patch, mutant=mutant)
    if "error" not in result:
        path.write_text(json.dumps(result, default=str), encoding="utf-8")
    return result


def build_app() -> FastAPI:
    app = FastAPI(title="CAD-VAPT console")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(UI / "index.html")

    memo: dict[str, Any] = {}

    @app.get("/api/targets")
    def targets() -> list[dict[str, Any]]:
        if "targets" in memo:
            return memo["targets"]
        disk = CACHE / "targets.json"
        if disk.exists():
            memo["targets"] = json.loads(disk.read_text(encoding="utf-8"))
            return memo["targets"]
        out = []
        for f in sorted(TARGETS.glob("*.yaml")):
            scope = Scope.load(f)
            out.append({"file": f.relative_to(ROOT).as_posix(), "name": scope.name, "title": scope.title,
                        "identities": [i.name for i in scope.identities], "versions": _versions(scope)})
        CACHE.mkdir(parents=True, exist_ok=True)
        disk.write_text(json.dumps(out), encoding="utf-8")
        memo["targets"] = out
        return out

    @app.post("/api/scan")
    def scan(req: ScanRequest) -> JSONResponse:
        target_file = str(ROOT / req.target)
        if req.base_url:
            from authz.engine import Scanner
            from authz.oracles import findings
            from authz.target import live_client

            scope = Scope.load(target_file)
            if not req.base_url.startswith(("http://127.0.0.1", "http://localhost")):
                raise HTTPException(400, "live scans are limited to loopback targets")
            child = Scanner(scope, live_client(req.base_url)).run()
            child["scope"] = {k: scope.raw.get(k) for k in ("privileged_paths", "public_paths")}
            child["findings"] = findings(child)
        else:
            child = _scan(target_file, req.version)
        if "error" in child:
            raise HTTPException(422, child["error"][-1200:])
        parent = _scan(target_file, "v0")
        if "error" in parent:
            raise HTTPException(422, parent["error"][-1200:])
        report = diff(parent, child)
        return JSONResponse({"parent": _slim(parent), "child": child, "diff": report, "version": req.version,
                             "live": bool(req.base_url)})

    @app.get("/api/study")
    def study() -> JSONResponse:
        path = ROOT / "data" / "authz" / "results.json"
        if not path.exists():
            raise HTTPException(404, "run `python -m authz.analyze` first")
        return JSONResponse(json.loads(path.read_text(encoding="utf-8")))

    app.mount("/static", StaticFiles(directory=UI), name="static")
    return app


def _slim(result: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in result.items() if k != "trace"}
