"""Bring up A1 via Docker Compose, run the property suite, write timings JSON."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
A1_DIR = ROOT / "apps" / "a1-notes-api"
DEFAULT_BASE = "http://127.0.0.1:8000"


def _run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def wait_for_health(url: str, timeout_s: float = 60.0) -> None:
    deadline = time.time() + timeout_s
    last_error = "timeout"
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = str(exc)
        time.sleep(1)
    raise RuntimeError(f"health check failed for {url}: {last_error}")


def compose_cmd() -> list[str]:
    probe = _run(["docker", "compose", "version"])
    if probe.returncode == 0:
        return ["docker", "compose"]
    return ["docker-compose"]


def orchestrate(
    *,
    parent_sha: str,
    child_sha: str,
    skip_docker: bool = False,
    keep_up: bool = False,
) -> dict:
    started = datetime.now(timezone.utc).isoformat()
    timings: dict = {
        "app": "a1-notes-api",
        "parent_sha": parent_sha,
        "child_sha": child_sha,
        "started_at": started,
        "docker_up_s": None,
        "health_wait_s": None,
        "pytest_s": None,
        "pytest_exit_code": None,
        "mode": "local-pytest" if skip_docker else "docker-compose",
    }

    env = os.environ.copy()
    env["PYTHONPATH"] = str(A1_DIR) + os.pathsep + env.get("PYTHONPATH", "")

    if not skip_docker:
        compose = compose_cmd()
        t0 = time.perf_counter()
        up = _run(compose + ["up", "-d", "--build"], cwd=A1_DIR)
        timings["docker_up_s"] = round(time.perf_counter() - t0, 3)
        timings["docker_up_stderr"] = (up.stderr or "")[-2000:]
        if up.returncode != 0:
            timings["error"] = "docker compose up failed"
            return timings
        t1 = time.perf_counter()
        wait_for_health(f"{DEFAULT_BASE}/health")
        timings["health_wait_s"] = round(time.perf_counter() - t1, 3)
        env["A1_BASE_URL"] = DEFAULT_BASE

    t2 = time.perf_counter()
    pytest_run = _run(
        [sys.executable, "-m", "pytest", "tests/property", "-q"],
        cwd=A1_DIR,
        env=env,
    )
    timings["pytest_s"] = round(time.perf_counter() - t2, 3)
    timings["pytest_exit_code"] = pytest_run.returncode
    timings["pytest_stdout"] = (pytest_run.stdout or "")[-4000:]
    timings["pytest_stderr"] = (pytest_run.stderr or "")[-2000:]

    if not skip_docker and not keep_up:
        _run(compose_cmd() + ["down"], cwd=A1_DIR)

    return timings


def main() -> None:
    parser = argparse.ArgumentParser(description="Run A1 property tests, optionally against Docker.")
    parser.add_argument("--parent", default="HEAD^")
    parser.add_argument("--child", default="HEAD")
    parser.add_argument("--skip-docker", action="store_true", help="Run pytest via TestClient (no compose).")
    parser.add_argument("--keep-up", action="store_true")
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "data" / "runs" / "last_timings.json",
    )
    args = parser.parse_args()
    timings = orchestrate(
        parent_sha=args.parent,
        child_sha=args.child,
        skip_docker=args.skip_docker,
        keep_up=args.keep_up,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(timings, indent=2), encoding="utf-8")
    print(json.dumps({k: timings[k] for k in timings if k not in {"pytest_stdout", "pytest_stderr", "docker_up_stderr"}}, indent=2))
    if timings.get("pytest_stdout"):
        print(timings["pytest_stdout"])
    raise SystemExit(timings.get("pytest_exit_code") or (1 if timings.get("error") else 0))


if __name__ == "__main__":
    main()
