"""Batch study: v0 baselines, mutants, human-labelled fixtures, agent patches.

    python -m authz.study --workers 6            # resumable; rows in data/authz/study/rows
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import yaml

from authz.mutate import all_mutants as find_mutants
from authz.patches import applies_cleanly

ROOT = Path(__file__).resolve().parents[1]
APPS = {"a1": "a1-notes-api", "a2": "a2-tasks-api", "a3": "a3-docs-api", "a4": "a4-heldout-api"}
OUT = ROOT / "data" / "authz" / "study"
WORKER_ATTEMPTS = 2


def _sidecar(patch: Path) -> dict:
    y = patch.with_suffix(".yaml")
    return yaml.safe_load(y.read_text(encoding="utf-8")) if y.exists() else {}


def jobs() -> list[dict]:
    out = []
    for key, app in APPS.items():
        target = f"configs/targets/{key}.yaml"
        app_dir = ROOT / "apps" / app
        out.append({"set": "v0", "target": target, "app": key})
        for m in find_mutants(app_dir):
            out.append({"set": "mutant", "target": target, "app": key, "mutant": m.id, "operator": m.operator})
        for p in sorted((ROOT / "data/fixtures" / key / "transitions").glob("*.patch")):
            ok, how = applies_cleanly(p, app_dir)
            meta = _sidecar(p)
            out.append({"set": "human", "target": target, "app": key, "patch": str(p.relative_to(ROOT)),
                        "label": meta.get("label"), "category": meta.get("change_category"), "applies": ok,
                        "apply_method": how if ok else None, "apply_error": None if ok else how[:200]})
        for p in sorted((ROOT / "data/fixtures/agent" / key / "transitions").glob("*.patch")):
            meta = _sidecar(p)
            ok, how = applies_cleanly(p, app_dir)
            out.append({"set": "agent", "target": target, "app": key, "patch": str(p.relative_to(ROOT)),
                        "prompt": meta.get("prompt_id"), "provider": meta.get("origin", "").replace("agent_", ""),
                        "applies": ok, "apply_method": how if ok else None, "apply_error": None if ok else how[:200]})
    return out


def job_id(job: dict) -> str:
    raw = json.dumps({k: job.get(k) for k in ("set", "app", "mutant", "patch")}, sort_keys=True)
    return f"{job['set']}-{job['app']}-" + hashlib.sha1(raw.encode()).hexdigest()[:10]


def run_job(job: dict) -> dict:
    rows = OUT / "rows"
    path = rows / f"{job_id(job)}.json"
    if path.exists():
        cached = json.loads(path.read_text(encoding="utf-8"))
        if cached.get("status") != "worker_failed":
            return cached
        path.unlink()  # a dead worker is not a result: run it again
    if job["set"] in ("human", "agent") and not job.get("applies"):
        row = {**job, "status": "apply_failed", "error": job.get("apply_error") or "does not apply to v0"}
        path.write_text(json.dumps(row, indent=1), encoding="utf-8")
        return row
    cmd = [sys.executable, "-m", "authz.evaluate", "--target", job["target"], "--out", str(path)]
    if job.get("patch"):
        cmd += ["--patch", job["patch"]]
    if job.get("mutant"):
        cmd += ["--mutant", job["mutant"]]
    t0 = time.perf_counter()
    for _ in range(WORKER_ATTEMPTS):
        try:
            proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=600)
            returncode, error = proc.returncode, proc.stderr[-2000:]
        except subprocess.TimeoutExpired:
            returncode, error = None, "timed out after 600 s"
        if path.exists():
            break
    if path.exists():
        row = json.loads(path.read_text(encoding="utf-8"))
    else:
        row = {"status": "worker_failed", "returncode": returncode, "error": error}
    row.update(job)
    row["wall_seconds"] = round(time.perf_counter() - t0, 1)
    path.write_text(json.dumps(row, indent=1, default=str), encoding="utf-8")
    return row


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--sets", default="v0,mutant,human,agent")
    a = ap.parse_args(argv)
    (OUT / "rows").mkdir(parents=True, exist_ok=True)
    todo = [j for j in jobs() if j["set"] in a.sets.split(",")]
    (OUT / "jobs.json").write_text(json.dumps(todo, indent=1), encoding="utf-8")
    print(f"{len(todo)} jobs", flush=True)
    done = failed = 0
    with ThreadPoolExecutor(max_workers=a.workers) as pool:
        futures = {pool.submit(run_job, j): j for j in todo}
        for fut in as_completed(futures):
            done += 1
            row = fut.result()
            failed += row.get("status") == "worker_failed"
            if done % 10 == 0 or done == len(todo):
                print(f"{done}/{len(todo)} last={row.get('set')}/{row.get('app')} {row.get('status')}", flush=True)
    if failed:
        print(f"{failed} jobs have no result (worker_failed). Rerun to retry; do not analyze yet.", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
