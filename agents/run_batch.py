"""Run remaining roadmap prompts. Stops at --max. Never fakes a patch.

  python -m agents.run_batch --max 2 --provider claude_code
  python -m agents.run_batch --max 300 --provider claude_code   # overnight; real CLI only
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from agents.inventory import PROVIDERS, planned_prompts, summary
from agents.run_transition import load_dotenv

LOCK_NAME = "run_batch.lock"
PID_NAME = "run_batch.pid"


def _runs_dir(repo: Path) -> Path:
    d = repo / "data" / "runs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def acquire_batch_lock(repo: Path):
    """Exclusive lock so watchdog cannot start a second batch. Windows msvcrt."""
    path = _runs_dir(repo) / LOCK_NAME
    handle = open(path, "a+b")
    try:
        import msvcrt

        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        handle.close()
        return None
    handle.seek(0)
    handle.truncate()
    handle.write(str(os.getpid()).encode("ascii") + b"\n")
    handle.flush()
    (_runs_dir(repo) / PID_NAME).write_text(str(os.getpid()), encoding="utf-8")
    return handle


def release_batch_lock(handle, repo: Path) -> None:
    if handle is None:
        return
    try:
        import msvcrt

        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    except OSError:
        pass
    handle.close()
    pid_path = _runs_dir(repo) / PID_NAME
    try:
        if pid_path.read_text(encoding="utf-8").strip() == str(os.getpid()):
            pid_path.unlink()
    except OSError:
        pass


def already_done(repo: Path, app: str, prompt_id: str, provider: str) -> bool:
    root = repo / "agents" / "trajectories" / app / prompt_id / provider
    if not root.is_dir():
        return False
    for meta in root.rglob("meta.json"):
        try:
            data = json.loads(meta.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        patch = meta.with_name("resulting.patch")
        if patch.is_file() and patch.read_text(encoding="utf-8").strip() and not data.get("fake"):
            return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--max", type=int, default=2, help="Hard cap per provider this invocation.")
    parser.add_argument("--provider", default="", help="Single provider (legacy).")
    parser.add_argument(
        "--providers",
        default="",
        help="Comma list, e.g. claude_code,nebius. Default: both.",
    )
    parser.add_argument("--apps", default="a1,a2,a3,a4")
    parser.add_argument("--repo", type=Path, default=_ROOT)
    args = parser.parse_args()
    repo = args.repo.resolve()
    lock = acquire_batch_lock(repo)
    if lock is None:
        print(json.dumps({"ok": True, "skipped": True, "reason": "run_batch already running"}))
        return 0
    try:
        return _run_locked(args, repo)
    finally:
        release_batch_lock(lock, repo)


def _run_locked(args, repo: Path) -> int:
    load_dotenv(repo)
    apps = [a.strip() for a in args.apps.split(",") if a.strip()]
    if args.provider:
        providers = [args.provider]
    elif args.providers:
        providers = [p.strip() for p in args.providers.split(",") if p.strip()]
    else:
        providers = list(PROVIDERS)
    for p in providers:
        if p not in PROVIDERS:
            print(json.dumps({"ok": False, "error": f"unknown provider {p}"}))
            return 2
    results = []
    for provider in providers:
        queued: list[tuple[str, str]] = []
        for item in planned_prompts(repo):
            if item["app"] not in apps:
                continue
            if already_done(repo, item["app"], item["prompt_id"], provider):
                continue
            queued.append((item["app"], item["prompt_id"]))
            if len(queued) >= max(0, args.max):
                break
        for app, prompt_id in queued:
            cmd = [
                sys.executable,
                "-m",
                "agents.run_transition",
                "--app",
                app,
                "--prompt-id",
                prompt_id,
                "--provider",
                provider,
            ]
            print("RUN", " ".join(cmd), flush=True)
            try:
                proc = subprocess.run(cmd, cwd=repo, timeout=960)
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                print("TIMEOUT", app, prompt_id, provider, flush=True)
                rc = 124
            results.append(
                {"app": app, "prompt_id": prompt_id, "provider": provider, "returncode": rc}
            )
    inv = summary(repo)
    out = repo / "data" / "runs" / "agent_batch_last.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"ran": results, "inventory": {k: inv[k] for k in inv if k != "remaining_slots"}}, indent=2), encoding="utf-8")
    print(json.dumps({"ran": len(results), "results": results, "paper_scale_pct": inv["paper_scale_pct"]}, indent=2))
    return 0 if results else 0


if __name__ == "__main__":
    raise SystemExit(main())
